use crate::{TempoExecutionData, TempoPayloadTypes};
use alloy_primitives::{B256, Bytes};
use parking_lot::Mutex;
use reth_chain_state::ExecutedBlock;
use reth_engine_tree::tree::{
    CacheWaitDurations, EngineApiTreeState, ValidationOutcome, WaitForCaches,
    error::{InsertBlockError, InsertBlockErrorKind},
    payload_validator::TreeCtx,
};
use reth_errors::ProviderResult;
use reth_ethereum::consensus::HeaderValidator;
use reth_network_p2p::full_block::SealedBlockWithAccessList;
use reth_node_api::{
    AddOnsContext, BuiltPayload, BuiltPayloadExecutedBlock, FullNodeComponents,
    InvalidPayloadAttributesError, NewPayloadError, NodeTypes, PayloadTypes, PayloadValidator,
    PrimitivesTy, TreeConfig,
};
use reth_node_builder::rpc::{EngineValidator, EngineValidatorBuilder};
use reth_payload_builder::PayloadBuilderResources;
use reth_primitives_traits::{AlloyBlockHeader as _, SealedBlock, SealedHeader};
use reth_storage_api::HeaderProvider;
use reth_storage_overlay::OverlayManager;
use std::{collections::VecDeque, sync::Arc};
use tempo_evm::consensus::validate_sidecar;
use tempo_payload_types::TempoPayloadAttributes;
use tempo_primitives::{Block, TempoHeader, TempoPrimitives};

/// Type encapsulating Tempo engine validation logic.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct TempoEngineValidator;

impl TempoEngineValidator {
    /// Creates a new [`TempoEngineValidator`] with the given chain spec.
    pub fn new() -> Self {
        Self {}
    }
}

impl PayloadValidator<TempoPayloadTypes> for TempoEngineValidator {
    type Block = Block;

    fn convert_payload_to_block(
        &self,
        payload: TempoExecutionData,
    ) -> Result<Arc<SealedBlock<Self::Block>>, NewPayloadError> {
        let TempoExecutionData { block, .. } = payload;
        Ok(Arc::new(block.into_sealed_block()))
    }

    fn validate_payload_attributes_against_header(
        &self,
        attr: &TempoPayloadAttributes,
        header: &TempoHeader,
    ) -> Result<(), InvalidPayloadAttributesError> {
        // Ensure that payload attributes timestamp is not in the past
        if attr.timestamp < header.timestamp() {
            return Err(InvalidPayloadAttributesError::InvalidTimestamp);
        }
        Ok(())
    }
}

/// Reth buffers a disconnected newPayload as a plain block, without its sidecar.
/// Keep the last few checked attachments so a reconnect can still execute in
/// parallel. Missing or evicted entries use the normal serial rebuild.
#[derive(Debug, Default)]
struct BufferedLists(VecDeque<(B256, Bytes)>);

impl BufferedLists {
    // Two optimistic windows. Entries share the received bytes; each sidecar
    // is bounded by MAX_BAL_BYTES before reaching this cache.
    const LIMIT: usize = 8;

    fn remember(&mut self, hash: B256, bytes: Bytes) {
        if self.0.iter().any(|(existing, _)| *existing == hash) {
            return;
        }
        if self.0.len() == Self::LIMIT {
            self.0.pop_front();
        }
        self.0.push_back((hash, bytes));
    }

    fn take(&mut self, hash: B256) -> Option<Bytes> {
        let index = self.0.iter().position(|(id, _)| *id == hash)?;
        self.0.remove(index).map(|(_, bytes)| bytes)
    }
}

/// Engine validator that validates the header of a block before the inner validator executes
/// the block.
///
/// The hardfork and the gas limits of an execution come from the header. reth validates the
/// header on a background thread while it executes the block.
#[derive(Debug)]
pub struct EagerHeaderValidator<V, P, C> {
    /// Executes the blocks whose header is valid.
    inner: V,
    /// Reads the parent headers that the engine does not keep in memory.
    provider: P,
    /// The consensus rules that a header must satisfy.
    consensus: C,
    /// Scoped to this engine instance, never used as evidence of validity.
    buffered: Mutex<BufferedLists>,
}

impl<V, P, C> EagerHeaderValidator<V, P, C>
where
    P: HeaderProvider<Header = TempoHeader>,
    C: HeaderValidator<TempoHeader>,
{
    /// Validates `header` on its own and against its parent.
    ///
    /// Skips the validation against the parent if the parent is unknown: the inner validator
    /// reports that without executing the block.
    fn validate_header(
        &self,
        header: &SealedHeader<TempoHeader>,
        state: &EngineApiTreeState<TempoPrimitives>,
    ) -> Result<(), InsertBlockErrorKind> {
        self.consensus.validate_header(header)?;

        let parent_hash = header.parent_hash();
        let parent = match state.tree_state().sealed_header_by_hash(&parent_hash) {
            Some(parent) => parent,
            None => match self.provider.sealed_header_by_hash(parent_hash)? {
                Some(parent) => parent,
                None => return Ok(()),
            },
        };

        self.consensus
            .validate_header_against_parent(header, &parent)?;
        Ok(())
    }
}

impl<T, V, P, C> EngineValidator<T> for EagerHeaderValidator<V, P, C>
where
    T: PayloadTypes<
            ExecutionData = TempoExecutionData,
            BuiltPayload: BuiltPayload<Primitives = TempoPrimitives>,
        >,
    V: EngineValidator<T>,
    P: HeaderProvider<Header = TempoHeader> + Send + Sync + 'static,
    C: HeaderValidator<TempoHeader> + Send + Sync + 'static,
{
    fn validate_payload_attributes_against_header(
        &self,
        attr: &T::PayloadAttributes,
        header: &TempoHeader,
    ) -> Result<(), InvalidPayloadAttributesError> {
        self.inner
            .validate_payload_attributes_against_header(attr, header)
    }

    fn convert_payload_to_block(
        &self,
        payload: TempoExecutionData,
    ) -> Result<SealedBlock<Block>, NewPayloadError> {
        // Known and buffered payloads skip validate_payload.
        validate_sidecar(
            payload.block.header(),
            payload.block_access_list.as_ref().map(AsRef::as_ref),
        )
        .map_err(NewPayloadError::other)?;
        let raw = payload.block_access_list.clone();
        let block = self.inner.convert_payload_to_block(payload)?;
        if let Some(raw) = raw {
            self.buffered.lock().remember(block.hash(), raw);
        }
        Ok(block)
    }

    fn validate_payload(
        &mut self,
        payload: TempoExecutionData,
        ctx: TreeCtx<'_, TempoPrimitives>,
    ) -> ValidationOutcome<TempoPrimitives> {
        let header = payload.block.sealed_block().sealed_header();
        if let Err(kind) = self.validate_header(header, ctx.state()) {
            let block = self.inner.convert_payload_to_block(payload)?;
            return Err(InsertBlockError::new(block, kind).into());
        }
        // Bad supplemental bytes invalidate this request, not the sealed hash. Reth caches
        // InsertBlockError against the header and would reject a corrected submission.
        validate_sidecar(
            header,
            payload.block_access_list.as_ref().map(AsRef::as_ref),
        )
        .map_err(NewPayloadError::other)?;
        if header.block_access_list_hash().is_some() && payload.block_access_list.is_none() {
            // The EL block path rebuilds a committed list even without a sidecar; the
            // payload path only builds one if the payload supplies the bytes.
            let block = self.inner.convert_payload_to_block(payload)?;
            return self.inner.validate_block(block.into(), ctx);
        }
        self.inner.validate_payload(payload, ctx)
    }

    fn validate_block(
        &mut self,
        block: SealedBlockWithAccessList<Block>,
        ctx: TreeCtx<'_, TempoPrimitives>,
    ) -> ValidationOutcome<TempoPrimitives> {
        if let Err(kind) = self.validate_header(block.block().sealed_header(), ctx.state()) {
            return Err(InsertBlockError::new(block.split().0, kind).into());
        }
        // Downloaded sidecars are optional. Rebuild a committed list by execution if
        // the attachment is unusable; post-execution validation still checks its hash.
        let block = if validate_sidecar(
            block.header(),
            block.data().as_ref().map(|bal| bal.as_raw().as_ref()),
        )
        .is_err()
        {
            SealedBlockWithAccessList::from_block(block.split().0)
        } else {
            block
        };
        // A header commitment permits parallel validation, never skipping
        // validation. Recheck against this block before handing the bytes to reth.
        let block = if block.data().is_none()
            && block.header().block_access_list_hash().is_some()
            && let Some(bytes) = self.buffered.get_mut().take(block.block().hash())
            && validate_sidecar(block.header(), Some(bytes.as_ref())).is_ok()
        {
            metrics::counter!("tempo_reconnected_bal_total").increment(1);
            reth_tracing::tracing::debug!(target: "engine::tree::bal_execution_path",
                hash = %block.block().hash(), "restored buffered access list");
            SealedBlockWithAccessList::new(block.split().0, Some(bytes.into()))
        } else {
            block
        };
        // Reth's downloaded-block path uses its default recovery iterator. A sealed Tempo block
        // without an access-list sidecar can use the same recovery and validation as a payload.
        if block.header().expiring_nonce_root.is_some()
            && block.header().block_access_list_hash().is_none()
            && block.data().is_none()
        {
            let (block, _) = block.split();
            let payload = TempoExecutionData {
                block: Arc::new(block).into(),
                block_access_list: None,
            };
            return self.inner.validate_payload(payload, ctx);
        }
        self.inner.validate_block(block, ctx)
    }

    fn on_inserted_executed_block(
        &self,
        block: BuiltPayloadExecutedBlock<TempoPrimitives>,
    ) -> ProviderResult<ExecutedBlock<TempoPrimitives>> {
        self.inner.on_inserted_executed_block(block)
    }

    fn on_canonical_head_changed(&self, hash: B256, state: &EngineApiTreeState<TempoPrimitives>) {
        self.inner.on_canonical_head_changed(hash, state)
    }

    fn payload_builder_resources(
        &self,
        parent_hash: B256,
        parent_header: &TempoHeader,
        timestamp: u64,
        state: &mut EngineApiTreeState<TempoPrimitives>,
    ) -> PayloadBuilderResources {
        self.inner
            .payload_builder_resources(parent_hash, parent_header, timestamp, state)
    }
}

impl<V, P, C> WaitForCaches for EagerHeaderValidator<V, P, C>
where
    V: WaitForCaches,
{
    fn wait_for_caches(&self) -> CacheWaitDurations {
        self.inner.wait_for_caches()
    }
}

/// Builds the engine validator of the inner builder inside an [`EagerHeaderValidator`].
#[derive(Clone, Debug, Default)]
pub struct EagerHeaderValidatorBuilder<B> {
    /// Builds the validator that executes blocks.
    inner: B,
}

impl<N, B> EngineValidatorBuilder<N> for EagerHeaderValidatorBuilder<B>
where
    N: FullNodeComponents<
        Types: NodeTypes<
            Primitives = TempoPrimitives,
            Payload: PayloadTypes<ExecutionData = TempoExecutionData>,
        >,
    >,
    B: EngineValidatorBuilder<N>,
{
    type EngineValidator = EagerHeaderValidator<B::EngineValidator, N::Provider, N::Consensus>;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, N>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<PrimitivesTy<N::Types>>,
    ) -> eyre::Result<Self::EngineValidator> {
        Ok(EagerHeaderValidator {
            inner: self
                .inner
                .build_tree_validator(ctx, tree_config, overlay_manager)
                .await?,
            provider: ctx.node.provider().clone(),
            consensus: ctx.node.consensus().clone(),
            buffered: Mutex::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffered_lists_are_bounded_and_consumed_once_by_exact_hash() {
        let mut lists = BufferedLists::default();
        let hash = |n| B256::repeat_byte(n);
        for n in 0..=BufferedLists::LIMIT as u8 {
            lists.remember(hash(n), Bytes::from(vec![n]));
            lists.remember(hash(n), Bytes::from(vec![n]));
        }
        assert_eq!(lists.take(hash(0)), None);
        assert_eq!(lists.take(hash(1)), Some(Bytes::from_static(&[1])));
        assert_eq!(lists.take(hash(1)), None);
        assert_eq!(lists.take(hash(3)), Some(Bytes::from_static(&[3])));
        assert_eq!(lists.0.len(), BufferedLists::LIMIT - 2);
    }
}
