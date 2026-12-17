//! Live `--storage.v3` EngineTree fast path.
//!
//! [`EvmdbLiveEngine`] keeps an [`EvmdbRadixStateView`] and a bounded-RAM [`TempoDbBoundedTrie`]
//! in lock-step with the canonical tip, so a payload that builds directly on the tip can be
//! executed with the parallel Block-STM executor, committed straight into the radix store as a
//! direct 256-shard diff (zero `BundleState`), and verified against the header's state root
//! with the incremental trie.
//!
//! [`EvmdbEngineValidator`] wraps the regular engine validator. Every condition that is not
//! provably handled by the fast path (not synced, fork, BAL, withdrawals, any error or any root
//! mismatch) falls back to the wrapped validator, so behaviour is identical to the stock engine
//! whenever the fast path declines. With no `TempoDbEnv` configured (`--storage.v2`), the
//! validator is a pure pass-through.

use crate::TempoExecutionData;
use alloy_primitives::B256;
use parking_lot::Mutex;
use reth_chain_state::ExecutedBlock;
use reth_engine_tree::tree::{
    CacheWaitDurations, EngineApiTreeState, ValidationOutcome, ValidationOutput, WaitForCaches,
    payload_validator::TreeCtx,
};
use reth_errors::ProviderResult;
use reth_ethereum::{
    consensus::FullConsensus,
    provider::db::database::Database as _,
};
use reth_evm::{BlockExecutionOutput, BundleState};
use reth_network_p2p::full_block::SealedBlockWithAccessList;
use reth_node_api::{
    AddOnsContext, BuiltPayload, BuiltPayloadExecutedBlock, FullNodeComponents,
    InvalidPayloadAttributesError, NewPayloadError, NodeTypes, PayloadTypes, PrimitivesTy,
    TreeConfig,
};
use reth_node_builder::rpc::{EngineValidator, EngineValidatorBuilder};
use reth_payload_builder::PayloadBuilderResources;
use reth_primitives_traits::{
    AlloyBlockHeader as _, RecoveredBlock, SealedBlock, SealedOrRecoveredBlock,
};
use reth_storage_api::HeaderProvider;
use reth_storage_overlay::OverlayManager;
use reth_tempodb::{
    EvmdbRadixStateView, EvmdbTrieConfig, TempoDbBoundedTrie, TempoDbEnv,
};
use reth_tracing::tracing::{debug, info, warn};
use std::{
    collections::VecDeque,
    sync::{Arc, OnceLock},
};
use tempo_evm::{
    TempoEvmConfig, TempoParallelConfig, TempoParallelExecutor, TempoPublicMixPredictor,
};
use tempo_primitives::{Block, TempoHeader, TempoPrimitives};

/// Trie checkpoint interval (in blocks). Cold re-sync is only attempted at multiples of it.
const TRIE_CHECKPOINT_INTERVAL: u64 = 256;
/// Number of recently committed `(number, hash)` pairs remembered to tolerate a lagging
/// canonical head notification.
const RECENT_RING: usize = 128;

/// Shared slot through which the payload builder reaches the engine's [`EvmdbLiveEngine`].
///
/// The engine validator is built after the payload builder, so the engine publishes itself here
/// once it exists and the payload builder resolves it lazily.
pub type EvmdbEngineSlot = Arc<OnceLock<Arc<EvmdbLiveEngine>>>;

fn trie_config() -> EvmdbTrieConfig {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16);
    EvmdbTrieConfig {
        worker_threads: threads,
        ..EvmdbTrieConfig::default()
    }
}

struct EvmdbLiveState {
    view: EvmdbRadixStateView,
    trie: Option<TempoDbBoundedTrie>,
    parallel_exec: TempoParallelExecutor,
    predictor: TempoPublicMixPredictor,
    tip_number: u64,
    tip_hash: B256,
    synced: bool,
    /// The radix store was mutated past the last trie checkpoint and the fast path was then
    /// lost: the store can no longer be trusted to equal a checkpointed trie, so the fast path
    /// stays off until restart.
    poisoned: bool,
    /// Blocks were committed into the radix store since the last (re)sync.
    dirty: bool,
    /// Recently committed blocks (newest last).
    recent: VecDeque<(u64, B256)>,
}

impl EvmdbLiveState {
    fn desync(&mut self, why: &str) {
        if self.synced {
            warn!(target: "evmdb::engine", why, tip = self.tip_number, "evmdb fast path disabled");
        }
        self.synced = false;
        if self.dirty {
            self.poisoned = true;
        }
        self.trie = None;
        self.view.clear_all_caches();
    }

    fn advance(&mut self, number: u64, hash: B256) {
        self.tip_number = number;
        self.tip_hash = hash;
        self.recent.push_back((number, hash));
        while self.recent.len() > RECENT_RING {
            self.recent.pop_front();
        }
    }
}

/// Live engine state for `--storage.v3`: radix view + bounded trie + parallel executor.
pub struct EvmdbLiveEngine {
    evmdb_env: Arc<TempoDbEnv>,
    evm_config: TempoEvmConfig,
    state: Mutex<EvmdbLiveState>,
}

impl std::fmt::Debug for EvmdbLiveEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvmdbLiveEngine").finish_non_exhaustive()
    }
}

impl EvmdbLiveEngine {
    /// Creates a live engine over `evmdb_env`. It starts unsynced and syncs lazily.
    pub fn new(evmdb_env: Arc<TempoDbEnv>, evm_config: TempoEvmConfig) -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        let parallel_exec = TempoParallelExecutor::new(
            TempoParallelConfig::default()
                .with_threads(threads)
                .with_skip_reverts(true),
        );
        let view = evmdb_env.state_view();
        Self {
            evmdb_env,
            evm_config,
            state: Mutex::new(EvmdbLiveState {
                view,
                trie: None,
                parallel_exec,
                predictor: TempoPublicMixPredictor::default(),
                tip_number: 0,
                tip_hash: B256::ZERO,
                synced: false,
                poisoned: false,
                dirty: false,
                recent: VecDeque::new(),
            }),
        }
    }

    /// Returns whether the fast path may still be usable (synced, or able to sync later).
    fn is_enabled(&self) -> bool {
        let st = self.state.lock();
        st.synced || !st.poisoned
    }

    /// Returns whether the live state is synced exactly on `parent_hash`.
    pub fn is_synced_on(&self, parent_hash: B256) -> bool {
        let st = self.state.lock();
        st.synced && st.tip_hash == parent_hash
    }

    /// Makes sure the live state is synced on `parent_hash` / `parent_header`, lazily
    /// re-opening the trie checkpoint (or bootstrapping genesis). Returns whether it is synced.
    pub fn ensure_synced(&self, parent_hash: B256, parent_header: &TempoHeader) -> bool {
        let mut guard = self.state.lock();
        let st = &mut *guard;
        if st.synced {
            return st.tip_hash == parent_hash && st.tip_number == parent_header.number();
        }
        if st.poisoned {
            return false;
        }
        match self.try_sync(st, parent_hash, parent_header) {
            Ok(synced) => synced,
            Err(err) => {
                warn!(target: "evmdb::engine", %err, "evmdb lazy sync failed; using stock engine");
                st.trie = None;
                false
            }
        }
    }

    fn try_sync(
        &self,
        st: &mut EvmdbLiveState,
        parent_hash: B256,
        parent_header: &TempoHeader,
    ) -> eyre::Result<bool> {
        let number = parent_header.number();
        let expected_root = parent_header.state_root();
        if number != 0 && !self.evmdb_env.has_radix_state() {
            return Ok(false);
        }
        let dir = self.evmdb_env.trie_dir().to_path_buf();

        let mut trie = None;
        if let Ok((reopened, meta)) = TempoDbBoundedTrie::reopen_dir(&dir, trie_config())
            && B256::from(meta.state_root.0) == expected_root
            && meta.block_num == number
        {
            trie = Some(reopened);
        }

        if trie.is_none() && number == 0 {
            let mut fresh = TempoDbBoundedTrie::open_dir(&dir, trie_config())?;
            let root = {
                let tx = self.evmdb_env.tx()?;
                if self.evmdb_env.has_radix_state() {
                    fresh.bootstrap_from_db_tx(&tx, 0)?
                } else {
                    fresh.bootstrap_radix_and_trie_from_db_tx(st.view.radix(), &tx, 0)?
                }
            };
            if root != expected_root {
                warn!(
                    target: "evmdb::engine",
                    %root, %expected_root,
                    "genesis trie bootstrap root mismatch; using stock engine"
                );
                return Ok(false);
            }
            trie = Some(fresh);
        }

        let Some(mut trie) = trie else {
            return Ok(false);
        };
        // Guard against a stale or corrupt reopen: the live root must equal the header root.
        if trie.state_root()? != expected_root {
            return Ok(false);
        }

        st.view.clear_all_caches();
        st.trie = Some(trie);
        st.tip_number = number;
        st.tip_hash = parent_hash;
        st.recent.clear();
        st.recent.push_back((number, parent_hash));
        st.dirty = false;
        st.synced = true;
        self.evmdb_env.mark_radix_populated();
        info!(
            target: "evmdb::engine",
            number,
            %parent_hash,
            %expected_root,
            "evmdb live engine fast path active (zero-BundleState parallel Block-STM + EvmdbTrie)"
        );
        Ok(true)
    }

    /// Executes `recovered` on the zero-BundleState parallel fast path.
    ///
    /// Returns `None` (and leaves the stock engine to validate the block) on any error,
    /// consensus failure or state-root mismatch.
    pub fn execute_fast<C>(
        &self,
        consensus: &C,
        recovered: Arc<RecoveredBlock<Block>>,
    ) -> Option<ExecutedBlock<TempoPrimitives>>
    where
        C: FullConsensus<TempoPrimitives>,
    {
        let sealed = recovered.sealed_block();
        let header = sealed.header();
        let number = header.number();
        let parent_hash = header.parent_hash();
        let block_hash = recovered.hash();
        let expected_root = header.state_root();
        if number == 0 {
            return None;
        }
        let txs: Vec<_> = recovered.clone_transactions_recovered().collect();

        let mut guard = self.state.lock();
        let st = &mut *guard;
        if !st.synced || st.tip_hash != parent_hash || st.tip_number + 1 != number {
            return None;
        }
        st.view.insert_block_hash(number - 1, parent_hash);

        // Everything up to the commit leaves the radix store and the trie untouched, so any
        // failure here is a clean fallback.
        let prepared = st
            .parallel_exec
            .prepare_block(&self.evm_config, sealed, &txs, &st.view, &st.predictor)
            .ok()?;
        if let Err(err) = st.view.prefetch_evm2_plan(&prepared.plan.prefetch) {
            debug!(target: "evmdb::engine", %err, "evmdb prefetch failed; using stock engine");
            return None;
        }
        let out = st
            .parallel_exec
            .execute_prepared_block_direct(&self.evm_config, sealed, &txs, &st.view, prepared)
            .ok()?;
        if !out.feedback.txs.is_empty() {
            st.predictor.record_block_feedback(&out.feedback);
        }

        let exec_result = evm2::block::BlockExecutionResult {
            receipts: out.receipts,
            requests: Default::default(),
            gas_used: out.gas_used,
            blob_gas_used: 0,
        };
        // The consensus rules compute the receipts root and logs bloom themselves.
        if let Err(err) =
            consensus.validate_block_post_execution(&recovered, &exec_result, None, None)
        {
            debug!(target: "evmdb::engine", %err, "post-execution validation failed; using stock engine");
            return None;
        }

        // Point of no return: the radix store is mutated from here on.
        let diff = out.diff;
        st.dirty = true;
        let batch = match st.view.commit_direct_diff(
            &diff.accounts,
            &diff.new_bytecodes,
            diff.storage_shards,
            true,
        ) {
            Ok(batch) => batch,
            Err(err) => {
                st.desync(&format!("commit_direct_diff failed: {err}"));
                return None;
            }
        };
        let Some(trie) = st.trie.as_mut() else {
            st.desync("trie missing");
            return None;
        };
        let root = match trie.apply_prehashed_direct_delta(number, batch) {
            Ok(root) => root,
            Err(err) => {
                st.desync(&format!("apply_prehashed_direct_delta failed: {err}"));
                return None;
            }
        };
        if root != expected_root {
            st.desync(&format!(
                "state root mismatch at block {number}: computed {root}, header {expected_root}"
            ));
            return None;
        }

        st.view.insert_block_hash(number, block_hash);
        st.advance(number, block_hash);
        Self::maintain_trie(st, number, block_hash);
        debug!(
            target: "evmdb::engine",
            number,
            txs = txs.len(),
            %root,
            "evmdb fast path validated block (zero-BundleState + EvmdbTrie)"
        );

        Some(ExecutedBlock::new(
            recovered,
            Arc::new(BlockExecutionOutput::new(exec_result, Default::default())),
            Default::default(),
        ))
    }

    fn maintain_trie(st: &mut EvmdbLiveState, number: u64, hash: B256) {
        if let Some(trie) = st.trie.as_mut() {
            if let Err(err) = trie.enforce_ram_budget(number) {
                warn!(target: "evmdb::engine", %err, "trie ram budget enforcement failed");
            }
            if number % TRIE_CHECKPOINT_INTERVAL == 0
                && let Err(err) = trie.checkpoint_to_slabs(number, hash)
            {
                warn!(target: "evmdb::engine", %err, "trie checkpoint failed");
            }
        }
    }

    /// Mirrors a block inserted through `InsertExecutedBlock` (e.g. a locally built payload)
    /// into the radix view and the trie.
    pub fn sync_inserted_block(&self, block: &RecoveredBlock<Block>, bundle: &BundleState) {
        let mut guard = self.state.lock();
        let st = &mut *guard;
        if !st.synced {
            return;
        }
        let header = block.sealed_block().header();
        let number = header.number();
        let hash = block.hash();
        if st.tip_hash == hash && st.tip_number == number {
            // Already validated by the fast path.
            return;
        }
        if header.parent_hash() != st.tip_hash || number != st.tip_number + 1 {
            st.desync("inserted block does not extend the live tip");
            return;
        }
        st.dirty = true;
        let batch = match st.view.commit_bundle_state_direct_batch(bundle, true) {
            Ok(batch) => batch,
            Err(err) => {
                st.desync(&format!("commit_bundle_state_direct_batch failed: {err}"));
                return;
            }
        };
        let Some(trie) = st.trie.as_mut() else {
            st.desync("trie missing");
            return;
        };
        match trie.apply_prehashed_direct_delta(number, batch) {
            Ok(root) if root == header.state_root() => {}
            Ok(root) => {
                st.desync(&format!(
                    "inserted block {number} root mismatch: computed {root}, header {}",
                    header.state_root()
                ));
                return;
            }
            Err(err) => {
                st.desync(&format!("apply_prehashed_direct_delta failed: {err}"));
                return;
            }
        }
        st.view.insert_block_hash(number, hash);
        st.advance(number, hash);
        Self::maintain_trie(st, number, hash);
    }

    /// Notification that `hash` is the canonical head.
    pub fn on_canonical_head_changed(&self, hash: B256) {
        let mut st = self.state.lock();
        if !st.synced || st.tip_hash == hash {
            return;
        }
        // The head may lag behind blocks the engine already validated; that is still the same
        // chain. Anything else is a reorg the live state cannot rewind.
        if st.recent.iter().any(|(_, h)| *h == hash) {
            return;
        }
        st.desync("canonical head left the live chain");
    }

    /// Exact post-block state root for a payload builder `bundle` on top of `parent_hash`,
    /// or `None` if the live state is not synced on the parent.
    pub fn compute_payload_state_root(
        &self,
        parent_hash: B256,
        block_num: u64,
        bundle: &BundleState,
    ) -> Option<B256> {
        let mut guard = self.state.lock();
        let st = &mut *guard;
        if !st.synced || st.tip_hash != parent_hash || st.tip_number + 1 != block_num {
            return None;
        }
        let batch = st.view.build_direct_trie_batch_from_bundle(bundle);
        match st.trie.as_mut()?.preview_prehashed_direct_root(block_num, batch) {
            Ok(root) => Some(root),
            Err(err) => {
                debug!(target: "evmdb::engine", %err, "evmdb root preview failed");
                None
            }
        }
    }
}

/// Engine validator that runs the evmdb fast path before delegating to the wrapped validator.
#[derive(Debug)]
pub struct EvmdbEngineValidator<V, P, C> {
    inner: V,
    provider: P,
    consensus: C,
    live: Option<Arc<EvmdbLiveEngine>>,
}

impl<V, P, C> EvmdbEngineValidator<V, P, C>
where
    P: HeaderProvider<Header = TempoHeader>,
    C: FullConsensus<TempoPrimitives>,
{
    fn lookup_parent(
        &self,
        state: &EngineApiTreeState<TempoPrimitives>,
        parent_hash: B256,
    ) -> Option<reth_primitives_traits::SealedHeader<TempoHeader>> {
        match state.tree_state().sealed_header_by_hash(&parent_hash) {
            Some(parent) => Some(parent),
            None => self.provider.sealed_header_by_hash(parent_hash).ok().flatten(),
        }
    }

    /// Runs the fast path; `None` means the stock validator must handle the block.
    fn try_fast(
        &self,
        live: &EvmdbLiveEngine,
        sealed: &SealedBlock<Block>,
        recovered: Option<Arc<RecoveredBlock<Block>>>,
        state: &EngineApiTreeState<TempoPrimitives>,
    ) -> Option<ExecutedBlock<TempoPrimitives>> {
        let header = sealed.header();
        if sealed.body().withdrawals.as_ref().is_some_and(|w| !w.is_empty()) || !live.is_enabled() {
            return None;
        }
        let parent_hash = header.parent_hash();
        let parent = self.lookup_parent(state, parent_hash)?;
        if header.number() != parent.header().number() + 1 {
            return None;
        }
        // The same checks the stock path performs before executing.
        self.consensus.validate_header(sealed.sealed_header()).ok()?;
        self.consensus
            .validate_header_against_parent(sealed.sealed_header(), &parent)
            .ok()?;
        self.consensus
            .validate_block_pre_execution_with_tx_root(sealed, None)
            .ok()?;

        if !live.ensure_synced(parent_hash, parent.header()) {
            return None;
        }
        let recovered = match recovered {
            Some(recovered) => recovered,
            None => Arc::new(sealed.clone().try_recover().ok()?),
        };
        live.execute_fast(&self.consensus, recovered)
    }
}

impl<T, V, P, C> EngineValidator<T> for EvmdbEngineValidator<V, P, C>
where
    T: PayloadTypes<
            ExecutionData = TempoExecutionData,
            BuiltPayload: BuiltPayload<Primitives = TempoPrimitives>,
        >,
    V: EngineValidator<T>,
    P: HeaderProvider<Header = TempoHeader> + Send + Sync + 'static,
    C: FullConsensus<TempoPrimitives> + Send + Sync + 'static,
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
        self.inner.convert_payload_to_block(payload)
    }

    fn validate_payload(
        &mut self,
        payload: TempoExecutionData,
        ctx: TreeCtx<'_, TempoPrimitives>,
    ) -> ValidationOutcome<TempoPrimitives> {
        let fast = self.live.as_deref().and_then(|live| match &payload.block {
            SealedOrRecoveredBlock::Recovered(recovered) => {
                self.try_fast(live, recovered.sealed_block(), Some(recovered.clone()), ctx.state())
            }
            SealedOrRecoveredBlock::Sealed(sealed) => {
                self.try_fast(live, sealed, None, ctx.state())
            }
        });
        if let Some(executed_block) = fast {
            return Ok(ValidationOutput::new(executed_block, None));
        }
        self.inner.validate_payload(payload, ctx)
    }

    fn validate_block(
        &mut self,
        block: SealedBlockWithAccessList<Block>,
        ctx: TreeCtx<'_, TempoPrimitives>,
    ) -> ValidationOutcome<TempoPrimitives> {
        let fast = if block.data().is_none() {
            self.live
                .as_deref()
                .and_then(|live| self.try_fast(live, block.block(), None, ctx.state()))
        } else {
            None
        };
        if let Some(executed_block) = fast {
            return Ok(ValidationOutput::new(executed_block, None));
        }
        self.inner.validate_block(block, ctx)
    }

    fn on_inserted_executed_block(
        &self,
        block: BuiltPayloadExecutedBlock<TempoPrimitives>,
    ) -> ProviderResult<ExecutedBlock<TempoPrimitives>> {
        let mirrored = self
            .live
            .as_ref()
            .map(|_| (block.recovered_block.clone(), block.execution_output.clone()));
        let executed = self.inner.on_inserted_executed_block(block)?;
        if let (Some(live), Some((recovered, output))) = (&self.live, mirrored) {
            live.sync_inserted_block(&recovered, &output.state);
        }
        Ok(executed)
    }

    fn on_canonical_head_changed(&self, hash: B256, state: &EngineApiTreeState<TempoPrimitives>) {
        if let Some(live) = &self.live {
            live.on_canonical_head_changed(hash);
        }
        self.inner.on_canonical_head_changed(hash, state)
    }

    fn payload_builder_resources(
        &self,
        parent_hash: B256,
        parent_header: &TempoHeader,
        timestamp: u64,
        state: &mut EngineApiTreeState<TempoPrimitives>,
    ) -> PayloadBuilderResources {
        if let Some(live) = &self.live
            && live.is_enabled()
            && live.ensure_synced(parent_hash, parent_header)
        {
            // The direct trie computes the payload state root, so skip the sparse-trie workers.
            return PayloadBuilderResources::default();
        }
        self.inner
            .payload_builder_resources(parent_hash, parent_header, timestamp, state)
    }
}

impl<V, P, C> WaitForCaches for EvmdbEngineValidator<V, P, C>
where
    V: WaitForCaches,
{
    fn wait_for_caches(&self) -> CacheWaitDurations {
        self.inner.wait_for_caches()
    }
}

/// Builds the inner engine validator and wraps it in an [`EvmdbEngineValidator`].
///
/// Without an evmdb environment the wrapper is a pure pass-through.
#[derive(Clone, Debug)]
pub struct EvmdbEngineValidatorBuilder<B> {
    inner: B,
    evmdb: Option<(Arc<TempoDbEnv>, EvmdbEngineSlot)>,
}

impl<B> EvmdbEngineValidatorBuilder<B> {
    /// Wraps `inner` without enabling the fast path.
    pub const fn new(inner: B) -> Self {
        Self { inner, evmdb: None }
    }

    /// Enables the fast path over `evmdb_env`, publishing the engine in `slot`.
    pub fn with_evmdb(mut self, evmdb_env: Arc<TempoDbEnv>, slot: EvmdbEngineSlot) -> Self {
        self.evmdb = Some((evmdb_env, slot));
        self
    }
}

impl<B: Default> Default for EvmdbEngineValidatorBuilder<B> {
    fn default() -> Self {
        Self::new(B::default())
    }
}

impl<N, B> EngineValidatorBuilder<N> for EvmdbEngineValidatorBuilder<B>
where
    N: FullNodeComponents<
        Evm = TempoEvmConfig,
        Types: NodeTypes<
            Primitives = TempoPrimitives,
            Payload: PayloadTypes<ExecutionData = TempoExecutionData>,
        >,
    >,
    B: EngineValidatorBuilder<N>,
{
    type EngineValidator = EvmdbEngineValidator<B::EngineValidator, N::Provider, N::Consensus>;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, N>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<PrimitivesTy<N::Types>>,
    ) -> eyre::Result<Self::EngineValidator> {
        let inner = self
            .inner
            .build_tree_validator(ctx, tree_config, overlay_manager)
            .await?;
        let live = self.evmdb.map(|(env, slot)| {
            let live = Arc::new(EvmdbLiveEngine::new(env, ctx.node.evm_config().clone()));
            let _ = slot.set(live.clone());
            live
        });
        Ok(EvmdbEngineValidator {
            inner,
            provider: ctx.node.provider().clone(),
            consensus: ctx.node.consensus().clone(),
            live,
        })
    }
}
