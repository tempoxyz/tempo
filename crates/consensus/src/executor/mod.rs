//! The executor is sending fork-choice-updates to the execution layer.
use std::{future::Future, sync::Arc};

use alloy_primitives::B256;
use alloy_rpc_types_engine::{
    ForkchoiceState, ForkchoiceUpdateError, ForkchoiceUpdated, PayloadId, PayloadStatus,
    PayloadStatusEnum,
};
use commonware_consensus::{
    Reporter,
    marshal::{Identifier, core::DigestFallback},
    types::{Height, Round},
};
use commonware_cryptography::{Digested, ed25519::PublicKey};
use commonware_runtime::{Clock, Metrics, Spawner};
use reth_engine_primitives::BeaconForkChoiceUpdateError;
use reth_ethereum::{chainspec::EthChainSpec as _, rpc::eth::primitives::BlockNumHash};
use reth_node_builder::PayloadKind;
use reth_provider::{
    BlockHashReader as _, BlockReader as _, BlockSource, DatabaseProviderFactory as _,
    StageCheckpointReader as _,
};
use reth_stages_types::StageId;
use tempo_node::{TempoExecutionData, TempoFullNode};
use tempo_payload_types::{TempoBuiltPayload, TempoPayloadAttributes};
use tokio::sync::{oneshot, watch};
use tracing::warn;

mod actor;
#[cfg(any(test, feature = "dst"))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the simulation runner uses a subset of the test harness"
    )
)]
pub(crate) mod harness;
mod ingress;

pub(crate) use actor::Actor;
use eyre::{OptionExt as _, WrapErr as _};
use futures::channel::mpsc;
pub(crate) use ingress::{DeferredCeremonyOutput, Mailbox};

use crate::consensus::{Digest, block::Block};

/// The execution-layer surface the executor actor drives.
///
/// The abstraction sits at the transport level - engine-API requests and
/// canonical-chain reads - so that all of the actor's scheduling and
/// convergence logic stays on the testable side of the seam. Domain types
/// ([`Block`], [`TempoExecutionData`], [`PayloadStatus`]) are deliberately
/// not abstracted.
///
/// Implementations are cheap-clone handles: clones are moved into the
/// actor's spawned execution tasks.
pub(crate) trait ExecutionLayer: Clone + Send + Sync + 'static {
    /// The execution layer's current canonical forkchoice state.
    ///
    /// The head must be nonzero. The Engine API reserves zero as the
    /// "unset" sentinel for the safe and finalized hashes only.
    fn current_forkchoice_state(&self) -> eyre::Result<ForkchoiceState>;

    /// Reaffirms the execution layer's own current head, safe block, and finalized block through a
    /// forkchoice update without changing its canonical state, returning whether it was accepted.
    fn is_ready(&self) -> impl Future<Output = eyre::Result<bool>> + Send + 'static {
        // Carries the actual implementation so that we can instrument it.
        #[tracing::instrument(name = "is_ready", skip_all, ret, err)]
        async fn _impl<E: ExecutionLayer>(execution_node: E) -> eyre::Result<bool> {
            let forkchoice_state = execution_node
                .current_forkchoice_state()
                .wrap_err("failed to read execution layer forkchoice state")?;
            let response = execution_node
                .fork_choice_updated(forkchoice_state, None)
                .await
                .wrap_err("execution-layer readiness forkchoice update failed")?;
            if response.is_valid() {
                return Ok(true);
            }
            if response.payload_status.is_syncing() {
                return Ok(false);
            }
            Err(eyre::Report::msg(response.payload_status))
                .wrap_err("execution-layer readiness forkchoice update was not valid")
        }

        _impl(self.clone())
    }

    /// The execution layer's finalized block, falling back to genesis if no
    /// block has been explicitly finalized yet.
    fn finalized_num_hash(&self) -> BlockNumHash;

    /// The hash of the genesis block.
    fn genesis_hash(&self) -> B256;

    /// The hash of the canonical execution block at `height`, if the
    /// canonical chain covers it.
    fn canonical_block_hash(&self, height: u64) -> eyre::Result<Option<B256>>;

    /// Looks up a full block by its digest in the execution layer's stores.
    fn block_by_digest(&self, digest: Digest) -> eyre::Result<Option<Block>>;

    /// The block the execution layer durably persisted at
    /// `min(durable frontier, height)`, where the durable frontier is the
    /// highest block a crash never rolls back. The block is read from
    /// persisted storage, so it can lie on a branch that the execution layer
    /// has since reorged away from, until its next persistence run unwinds it.
    fn durable_block_at_or_below(&self, height: u64) -> eyre::Result<BlockNumHash>;

    /// Subscribes to the execution layer's persistence runs. The receiver is
    /// marked changed after every run, after which
    /// [`Self::durable_block_at_or_below`] may return a higher block. The
    /// carried value is not the durable frontier and must be ignored.
    fn subscribe_persisted_block(&self) -> watch::Receiver<Option<BlockNumHash>>;

    /// Submits a block to the execution layer via a new-payload request.
    fn new_payload(
        &self,
        payload: TempoExecutionData,
    ) -> impl Future<Output = eyre::Result<PayloadStatus>> + Send + 'static;

    /// Updates the execution layer's head and finalized blocks, optionally
    /// registering a payload build. Payload attributes rejected after the
    /// state was applied come back as `VALID` without a payload id: the
    /// update succeeded, the build did not start.
    fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
        attributes: Option<TempoPayloadAttributes>,
    ) -> impl Future<Output = eyre::Result<ForkchoiceUpdated>> + Send + 'static;

    /// Resolves the payload registered under `payload_id` from the payload
    /// builder, waiting for a pending build to finish.
    ///
    /// Returns `None` if no build job is registered under the ID. Dropping
    /// the returned future must abort the build job.
    fn resolve_payload(
        &self,
        payload_id: PayloadId,
    ) -> impl Future<Output = Option<eyre::Result<TempoBuiltPayload>>> + Send + 'static;
}

/// The narrow marshal-actor capability used by the executor actor.
pub(crate) trait Marshal: Clone + Send + Sync + 'static {
    /// A best-effort attempt to retrieve a block from marshal's local storage
    /// by height, digest, or latest finalized block. Never reaches out to peers.
    fn get_block(
        &self,
        identifier: impl Into<Identifier<Digest>>,
    ) -> impl Future<Output = Option<Digested<Block>>> + Send;

    /// Retrieves `(height, digest)` finalization info for `height` from
    /// marshal's local storage.
    fn get_info(&self, height: Height) -> impl Future<Output = Option<(Height, Digest)>> + Send;

    /// Subscribes to the block with `digest`, falling back to fetching it
    /// from peers by the round it was notarized in.
    ///
    /// Dropping the receiver cancels the subscription; marshal dropping the
    /// sender means it gave up on delivering the block.
    fn subscribe_by_digest(
        &self,
        digest: Digest,
        notarized_in: Round,
    ) -> oneshot::Receiver<Digested<Block>>;
}

impl ExecutionLayer for Arc<TempoFullNode> {
    fn current_forkchoice_state(&self) -> eyre::Result<ForkchoiceState> {
        let state = self.provider.canonical_in_memory_state();
        let head_block_hash = state.get_canonical_head().hash();
        eyre::ensure!(
            !head_block_hash.is_zero(),
            "execution layer returned a zero canonical head"
        );

        // Zero is the Engine API's "unset" sentinel for safe/finalized.
        // Reth accepts it by leaving the corresponding marker unchanged.
        Ok(ForkchoiceState {
            head_block_hash,
            safe_block_hash: state
                .get_safe_num_hash()
                .map_or(B256::ZERO, |safe| safe.hash),
            finalized_block_hash: state
                .get_finalized_num_hash()
                .map_or(B256::ZERO, |finalized| finalized.hash),
        })
    }

    fn finalized_num_hash(&self) -> BlockNumHash {
        self.provider
            .canonical_in_memory_state()
            .get_finalized_num_hash()
            .unwrap_or_else(|| BlockNumHash::new(0, self.genesis_hash()))
    }

    fn genesis_hash(&self) -> B256 {
        self.chain_spec().genesis_hash()
    }

    fn canonical_block_hash(&self, height: u64) -> eyre::Result<Option<B256>> {
        self.provider.block_hash(height).map_err(Into::into)
    }

    fn block_by_digest(&self, digest: Digest) -> eyre::Result<Option<Block>> {
        Ok(self
            .provider
            .find_sealed_or_recovered_block(digest.0, BlockSource::Any)?
            .map(Block::from_execution_block_unchecked))
    }

    fn durable_block_at_or_below(&self, height: u64) -> eyre::Result<BlockNumHash> {
        // Reth's persisted-block notification carries the database tip, but
        // the hashed state and trie of its newest `num_state_masking_blocks`
        // are kept in memory only, and after a crash reth unwinds the
        // database to the partial state-trie frontier.
        let database = self
            .provider
            .database_provider_ro()
            .wrap_err("failed opening a read-only database provider")?;
        let frontier = database
            .get_stage_checkpoint(StageId::Finish)
            .wrap_err("failed reading the finish stage checkpoint")?
            .map_or(0, |checkpoint| {
                checkpoint
                    .finish_stage_checkpoint()
                    .and_then(|finish| finish.partial_state_trie())
                    .unwrap_or(checkpoint.block_number)
            });
        let height = frontier.min(height);
        let hash = database
            .block_hash(height)
            .wrap_err_with(|| {
                format!("failed reading the database block hash at height `{height}`")
            })?
            .ok_or_eyre("the database has no block below the partial state-trie frontier")?;
        Ok(BlockNumHash::new(height, hash))
    }

    fn subscribe_persisted_block(&self) -> watch::Receiver<Option<BlockNumHash>> {
        self.provider
            .canonical_in_memory_state()
            .subscribe_persisted_block()
    }

    fn new_payload(
        &self,
        payload: TempoExecutionData,
    ) -> impl Future<Output = eyre::Result<PayloadStatus>> + Send + 'static {
        let engine = self.add_ons_handle.beacon_engine_handle.clone();
        async move { engine.new_payload(payload).await.map_err(Into::into) }
    }

    fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
        attributes: Option<TempoPayloadAttributes>,
    ) -> impl Future<Output = eyre::Result<ForkchoiceUpdated>> + Send + 'static {
        let engine = self.add_ons_handle.beacon_engine_handle.clone();
        async move {
            match engine.fork_choice_updated(state, attributes).await {
                Ok(response) => Ok(response),
                // The engine applies the forkchoice state before it validates
                // the payload attributes, so this error means the state is
                // in place and only the build was refused.
                Err(BeaconForkChoiceUpdateError::ForkchoiceUpdateError(
                    ForkchoiceUpdateError::UpdatedInvalidPayloadAttributes,
                )) => {
                    warn!(
                        head_block_hash = %state.head_block_hash,
                        "execution layer applied the forkchoice state but rejected the \
                        payload attributes; the build is lost",
                    );
                    Ok(ForkchoiceUpdated::new(PayloadStatus::new(
                        PayloadStatusEnum::Valid,
                        Some(state.head_block_hash),
                    )))
                }
                Err(error) => Err(error.into()),
            }
        }
    }

    fn resolve_payload(
        &self,
        payload_id: PayloadId,
    ) -> impl Future<Output = Option<eyre::Result<TempoBuiltPayload>>> + Send + 'static {
        let builder = self.payload_builder_handle.clone();
        async move {
            builder
                .resolve_kind(payload_id, PayloadKind::WaitForPending)
                .await
                .map(|resolved| resolved.map_err(Into::into))
        }
    }
}

impl Marshal for crate::alias::marshal::Mailbox {
    fn get_block(
        &self,
        identifier: impl Into<Identifier<Digest>>,
    ) -> impl Future<Output = Option<Digested<Block>>> + Send {
        let mailbox = self.clone();
        let identifier = identifier.into();
        async move { mailbox.get_block(identifier).await }
    }

    fn get_info(&self, height: Height) -> impl Future<Output = Option<(Height, Digest)>> + Send {
        let mailbox = self.clone();
        async move { mailbox.get_info(height).await }
    }

    fn subscribe_by_digest(
        &self,
        digest: Digest,
        notarized_in: Round,
    ) -> oneshot::Receiver<Digested<Block>> {
        Self::subscribe_by_digest(
            self,
            digest,
            DigestFallback::FetchByRound {
                round: notarized_in,
            },
        )
    }
}

pub(crate) fn init<TContext, TExecutionLayer, TMarshal, TReporter>(
    context: TContext,
    config: Config<TExecutionLayer, TMarshal, TReporter>,
) -> eyre::Result<(
    Actor<TContext, TExecutionLayer, TMarshal, TReporter>,
    Mailbox,
)>
where
    TContext: Clock + Metrics + Spawner,
    TExecutionLayer: ExecutionLayer,
    TMarshal: Marshal,
    TReporter: Reporter<Activity = Finalized>,
{
    let (tx, rx) = mpsc::unbounded();
    let mailbox = Mailbox { inner: tx };
    let actor = Actor::init(context, config, rx).wrap_err("failed initializing actor")?;
    Ok((actor, mailbox))
}

/// A finalized block whose state the execution layer serves.
///
/// The executor first reports the finalized block it starts from, once
/// startup backfill finished. After that it reports a block once the
/// execution layer accepted a forkchoice update finalizing it, or once the
/// executor found the execution layer already finalized at or past it. Accepting the update makes the
/// block canonical, so its header and state are readable by hash and its
/// header by number. They are not necessarily durable yet: reth persists
/// canonical blocks in batches.
///
/// Reports are strictly increasing in height. A report may skip heights
/// when one forkchoice update finalizes several blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Finalized {
    pub(crate) height: Height,
    pub(crate) digest: Digest,
}

pub(crate) struct Config<TExecutionLayer, TMarshal, TReporter> {
    /// A handle to the execution node layer. Used to forward finalized blocks
    /// and to update the canonical chain by sending forkchoice updates.
    pub(crate) execution_node: TExecutionLayer,

    /// Marshal sync floor. This is the sync target the executor actor will try
    /// to reach because the marshal actor will only send finalized heights
    /// above this value.
    pub(crate) finalized_floor: Height,

    /// Finalized tip reported by marshal at startup, together with the
    /// round it was finalized in (the zero round for genesis).
    pub(crate) finalized_tip: (Round, Height, Digest),

    /// The mailbox of the marshal actor. Used to backfill blocks.
    pub(crate) marshal: TMarshal,

    /// The interval at which to send a forkchoice update heartbeat to the
    /// execution layer.
    pub(crate) fcu_heartbeat_interval: std::time::Duration,

    /// The node's ed25519 public key if the node is participating in
    /// consensus. Not set if not, for example for followers.
    pub(crate) public_key: Option<PublicKey>,

    /// Receives every [`Finalized`] block once its state is readable from
    /// the execution layer.
    pub(crate) finalized_reporter: TReporter,
}
