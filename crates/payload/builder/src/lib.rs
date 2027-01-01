//! Tempo Payload Builder.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod encode;
mod metrics;
mod prewarming;
mod quitter;

use crossbeam_channel::Sender;
use reth_trie_common::ordered_root::OrderedTrieRootEncodedBuilder;

use crate::{
    encode::{
        EncodedBlockTransactionList, EncodedBlockTransactionsBuilder, ExecutionBlockEncoder,
        block_transaction_length,
    },
    metrics::{BlockBuildStopReason, InstrumentedFinishProvider, TempoPayloadBuilderMetrics},
    prewarming::{BestTransactionsPrewarming, PrewarmedTransaction, PrewarmingExecutionContext},
};
use alloy_consensus::{BlockHeader as _, TxReceipt};
use alloy_eip7928::{BlockAccessList, bal::Bal};
use alloy_eips::{eip1559::calculate_block_gas_limit, eip2718::Encodable2718};
use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use alloy_rlp::Encodable;
use reth_basic_payload_builder::{
    BuildArguments, BuildOutcome, MissingPayloadBehaviour, PayloadBuilder, PayloadConfig,
    is_better_payload,
};
use reth_chainspec::{ChainSpecProvider, EthChainSpec, EthereumHardforks};
use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;
use reth_engine_tree::tree::{
    CachedStateMetrics, CachedStateMetricsSource, CachedStateProvider,
    instrumented_state::InstrumentedStateProvider,
};
use reth_errors::ConsensusError;
use reth_evm::{
    BlockExecutionError, BlockExecutor, BlockExecutorFactory, BlockValidationError, ConfigureEvm,
    Database, NextBlockEnvAttributes, OnStateHook, database::StateProviderDatabase,
    execute::BlockAssemblerInput,
};
use reth_payload_builder::{EthBuiltPayload, PayloadBuilderError};
use reth_payload_primitives::BuiltPayloadExecutedBlock;
use reth_primitives_traits::{RecoveredBlock, transaction::error::InvalidTransactionError};
use reth_storage_api::{
    EvmStateProvider, HashedPostStateProvider, StateProvider as _, StateProviderFactory,
    StateRootProvider,
};
use reth_tasks::TaskExecutor;
use reth_transaction_pool::{
    BestTransactions, BestTransactionsAttributes, PoolTransaction, TransactionPool,
    error::InvalidPoolTransactionError,
};
use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::{Duration, Instant},
};
use tempo_chainspec::{
    BENCHMARK_CHAIN_IDS, TempoChainSpec, hardfork::TempoHardforks, spec::SYSTEM_TX_COUNT,
};
use tempo_evm::{
    StorageActionReplayError, TempoEvmConfig, TempoInvalidTransaction, TempoNextBlockEnvAttributes,
    TempoStateAccess, TempoTxResult,
    consensus::{MAX_BAL_BYTES, MAX_BLOCK_TRANSACTIONS},
};
use tempo_payload_types::{
    Estimator, TempoBuiltPayload, TempoPayloadAttributes, ValidationLatencyWorkload,
    estimator::FinishedBuild,
};
use tempo_primitives::{AASigned, TempoHeader, TempoReceipt, TempoTxEnvelope};
use tempo_transaction_pool::{
    SpeculationParent, StateAwareBestTransactions, TempoTransactionPool, best::BestTransaction,
    transaction::TempoPoolTransactionError,
};
use tokio::sync::oneshot;
use tracing::{Level, Span, debug, debug_span, info, instrument, trace, warn};

/// Conservative estimate for non-transaction execution block RLP bytes.
///
/// Exact block RLP length is computed asynchronously after payload construction, so the builder uses
/// this margin together with known transaction, withdrawal, and extra-data lengths for Osaka size
/// checks and pacing estimates.
const NON_TRANSACTION_SIZE_ESTIMATE: usize = 2048;

/// Most SLH-DSA signature verifications (TIP-1190) the builder includes in one block, as counted by
/// [`AASigned::slh_dsa_verification_count`]. This bounds the time a block's SLH-DSA verification
/// takes; it is builder policy, not a consensus rule.
pub const MAX_BLOCK_SLH_DSA_VERIFICATIONS: usize = 256;

/// Source of transactions for payload building.
enum PayloadTransactions {
    Sequential(StateAwareBestTransactions<Box<dyn BestTransactions<Item = BestTransaction>>>),
    Prewarming(StateAwareBestTransactions<BestTransactionsPrewarming>),
    Parallel(BestTransactionsPrewarming),
    /// A pool-built prefix has already been installed. Never fetch or execute more work.
    Frozen,
}

impl PayloadTransactions {
    /// Returns the next transaction, if available.
    fn next(&mut self) -> Option<PrewarmedTransaction> {
        match self {
            Self::Sequential(txs) => txs.next().map(PrewarmedTransaction::without_replay),
            Self::Prewarming(txs) => txs.next(),
            Self::Parallel(planner) => planner.next(),
            Self::Frozen => None,
        }
    }

    /// Mark the transaction as invalid.
    fn mark_invalid(&mut self, tx: &PrewarmedTransaction, kind: InvalidPoolTransactionError) {
        match self {
            Self::Sequential(txs) => txs.mark_invalid(&tx.tx, kind),
            Self::Prewarming(txs) => txs.mark_invalid(tx, kind),
            Self::Parallel(prewarming) => prewarming.mark_invalid(tx, kind),
            Self::Frozen => {}
        }
    }

    /// Notify the iterator of a new result.
    ///
    /// Noop for [`Self::Parallel`], as it doesn't use the [`StateAwareBestTransactions`] iterator.
    fn on_new_result(&mut self, result: &TempoTxResult) {
        match self {
            Self::Sequential(txs) => txs.on_new_result(result),
            Self::Prewarming(txs) => txs.on_new_result(result),
            Self::Parallel(_) | Self::Frozen => {
                // Parallel does not use state-aware best transactions iterator.
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct TempoPayloadBuilder<Provider> {
    pool: TempoTransactionPool<Provider>,
    provider: Provider,
    executor: TaskExecutor,
    config: TempoPayloadBuilderConfig,
    evm_config: TempoEvmConfig,
    metrics: TempoPayloadBuilderMetrics,
    cache_metrics: CachedStateMetrics,
    /// Proposal budget estimator that paces builds with a `payload_build_budget`.
    ///
    /// One [`tempo_payload_types::BuildPlan`] is taken from it per paced build,
    /// and the finished build's replayable work is reported back to it.
    estimator: Estimator,
    /// The local speculative builder, shared across all payload jobs.
    quitter: Option<quitter::Queue>,
}

/// Runtime settings for the Tempo payload builder.
#[derive(Debug, Clone, Copy)]
pub struct TempoPayloadBuilderConfig {
    /// Desired gas limit.
    ///
    /// If not set, the parent gas limit is used.
    pub desired_gas_limit: Option<u64>,
    /// Whether the node is configured in `--dev` miner mode.
    pub is_dev: bool,
    /// Whether to enable state provider metrics.
    pub state_provider_metrics: bool,
    /// Whether to enable prewarming of best transactions.
    pub enable_prewarming: bool,
    /// Whether payload builds should skip state-root computation.
    pub skip_state_root: bool,
    /// Whether to enable speculative parallel payload-builder planning.
    pub enable_parallel: bool,
    /// Generate EIP-7928 commitments and send the corresponding access lists at T16.
    pub enable_bal: bool,
    /// Use a matching prepared prefix for T16 proposals, or build normally on a miss.
    pub quitter: bool,
    /// Detach the prepared prefix at claim instead of streaming during consensus pacing.
    pub quitter_immediate: bool,
    /// Overlap pool selection for adjacent local benchmark views with block sealing.
    pub quitter_handoff: bool,
    /// Initial soft limit on transaction bytes per prepared prefix. None disables the limit.
    pub quitter_initial_bytes: Option<NonZeroUsize>,
}

impl TempoPayloadBuilderConfig {
    /// Returns the gas limit for the next block based on the parent gas limit and an optional
    /// target from payload attributes.
    ///
    /// If [`TempoPayloadBuilderConfig::desired_gas_limit`] is [`None`], the parent gas limit is used.
    pub fn gas_limit_with_target(
        &self,
        parent_gas_limit: u64,
        target_gas_limit: Option<u64>,
    ) -> u64 {
        calculate_block_gas_limit(
            parent_gas_limit,
            target_gas_limit
                .or(self.desired_gas_limit)
                .unwrap_or(parent_gas_limit),
        )
    }
}

impl<Provider> TempoPayloadBuilder<Provider>
where
    Provider:
        StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
{
    /// Creates a builder that paces builds with a `payload_build_budget` using
    /// `estimator`.
    ///
    /// Stop decisions only account for the validation feedback recorded on
    /// `estimator`, so share a handle with whatever records it.
    pub fn new(
        pool: TempoTransactionPool<Provider>,
        provider: Provider,
        executor: TaskExecutor,
        evm_config: TempoEvmConfig,
        config: TempoPayloadBuilderConfig,
        estimator: Estimator,
    ) -> Self {
        let quitter = config.quitter.then(|| {
            quitter::Queue::start(
                pool.clone(),
                provider.clone(),
                executor.clone(),
                evm_config.clone(),
                config,
            )
        });
        Self {
            quitter,
            pool,
            provider,
            executor,
            config,
            evm_config,
            metrics: TempoPayloadBuilderMetrics::default(),
            cache_metrics: CachedStateMetrics::zeroed(CachedStateMetricsSource::Builder),
            estimator,
        }
    }
}

impl<Provider> PayloadBuilder for TempoPayloadBuilder<Provider>
where
    Provider:
        StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
{
    type Attributes = TempoPayloadAttributes;
    type BuiltPayload = TempoBuiltPayload;

    fn try_build(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> Result<BuildOutcome<Self::BuiltPayload>, PayloadBuilderError> {
        self.build_payload(args, |attributes, timestamp| {
            self.pool.best_transactions_for_block(attributes, timestamp)
        })
    }

    fn on_missing_payload(
        &self,
        _args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        MissingPayloadBehaviour::AwaitInProgress
    }

    fn build_empty_payload(
        &self,
        config: PayloadConfig<Self::Attributes, TempoHeader>,
    ) -> Result<Self::BuiltPayload, PayloadBuilderError> {
        self.build_payload(
            BuildArguments::new(
                Default::default(),
                None,
                None,
                config,
                Default::default(),
                Default::default(),
            ),
            |_, _| core::iter::empty(),
        )?
        .into_payload()
        .ok_or_else(|| PayloadBuilderError::MissingPayload)
    }
}

impl<Provider> TempoPayloadBuilder<Provider>
where
    Provider:
        StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
{
    #[instrument(
        target = "payload_builder",
        skip_all,
        fields(
            id = %args.config.payload_id,
            parent_number = %args.config.parent_header.number(),
            parent_hash = %args.config.parent_header.hash()
        )
    )]
    fn build_payload<Txs>(
        &self,
        args: BuildArguments<TempoPayloadAttributes, TempoBuiltPayload>,
        best_txs: impl FnOnce(BestTransactionsAttributes, u64) -> Txs,
    ) -> Result<BuildOutcome<TempoBuiltPayload>, PayloadBuilderError>
    where
        Txs: BestTransactions<Item = BestTransaction> + 'static,
    {
        let BuildArguments {
            cached_reads,
            execution_cache,
            mut state_root_handle,
            config,
            cancel,
            best_payload,
            ..
        } = args;
        let PayloadConfig {
            parent_header,
            mut attributes,
            payload_id,
            ..
        } = config;

        macro_rules! check_cancel {
            () => {
                if cancel.is_cancelled() {
                    return Ok(BuildOutcome::Cancelled);
                }
            };
        }

        check_cancel!();

        let start = Instant::now();
        // Snapshot before setup: the stop decision already charges start.elapsed().
        let payload_build_budget = attributes.payload_build_budget();
        let queue = self.quitter.as_ref().filter(|_| {
            payload_build_budget.is_some()
                && self
                    .provider
                    .chain_spec()
                    .is_t16_active_at_timestamp(attributes.timestamp)
        });
        // A rootless build has no stream of trie updates. Always hash the finished
        // bundle for persistence, even if the engine supplied a root handle.
        if self.config.skip_state_root {
            state_root_handle = None;
        }
        let mut hook = state_root_handle
            .as_mut()
            .map(|handle| handle.take_state_hook());
        // Consensus builds carry a remaining proposal budget. When present, the
        // builder stops pool tx execution before projected proposer and validator
        // work would consume that window.
        // Snapshot the shared estimator once so every stop decision in this
        // build uses the same multiplier, dry build finish and validation feedback.
        let build_plan =
            payload_build_budget.map(|build_budget| self.estimator.build_plan(start, build_budget));
        let validation_latency = build_plan.and_then(|plan| plan.validation_latency());
        // Freeze can move the header back across a second. Predict the next
        // pool timestamp from the original proposal clock, not the adjusted header.
        let opened_millis = attributes.timestamp_millis();
        let mut streamed = false;
        let mut pacing = Duration::ZERO;
        let prepared = queue.and_then(|queue| {
            // Debug rootless builds have no trie receiver, but retain the
            // same proposal budget and stop-on-quiet rule as rooted builds.
            let available =
                !self.config.quitter_immediate && (hook.is_some() || self.config.skip_state_root);
            let plan = build_plan?;
            let budget = plan.build_budget;
            let wait_for_prefix = available && self.pool.pool_size().pending != 0;
            queue.take(
                &parent_header,
                &mut attributes,
                self.evm_config.chain_spec(),
                |draft, idle| {
                    let elapsed = start.elapsed();
                    if !available || cancel.is_cancelled() || elapsed >= budget / 2 {
                        return false;
                    }
                    let Some(draft) = draft else {
                        return wait_for_prefix
                            && elapsed < (budget / 4).min(Duration::from_millis(90));
                    };
                    let workload = ValidationLatencyWorkload::new(draft.gas, draft.count as usize);
                    let replay = validation_latency
                        .and_then(|v| v.estimate(workload))
                        .unwrap_or(budget / 2);
                    // Validation of a prepared prefix can cost much more than
                    // detaching it. Reserve the uncapped estimate as well.
                    let decision = plan.decision(elapsed, idle, workload);
                    !plan.exhausted(&decision)
                        && elapsed.saturating_add(plan.dry_finish()) < budget.saturating_sub(replay)
                },
                &mut pacing,
                |updates| {
                    if let Some(hook) = hook.as_mut() {
                        streamed = true;
                        for update in updates {
                            hook.on_state(update);
                        }
                    }
                },
            )
        });

        let freeze_elapsed = start.elapsed();
        let block_time_millis =
            (attributes.timestamp_millis() - parent_header.timestamp_millis()) as f64;
        self.metrics.block_time_millis.record(block_time_millis);
        self.metrics.block_time_millis_last.set(block_time_millis);

        let state_setup_start = Instant::now();
        let _state_setup_span = debug_span!(target: "payload_builder", "state_setup").entered();
        let state_provider = self.provider.state_by_block_hash(parent_header.hash())?;
        let evm_state_provider = state_provider.as_ref().into_evm_state_provider();
        let cached_state_provider = execution_cache.as_ref().map(|execution_cache| {
            CachedStateProvider::new(
                &evm_state_provider,
                execution_cache.cache().clone(),
                Some(self.cache_metrics.clone()),
            )
        });
        let evm_state_provider = cached_state_provider
            .as_ref()
            .map(|provider| provider as &dyn EvmStateProvider)
            .unwrap_or(&evm_state_provider);
        let instrumented_state_provider = self
            .config
            .state_provider_metrics
            .then(|| InstrumentedStateProvider::new(evm_state_provider, "builder"));
        let evm_state_provider = instrumented_state_provider
            .as_ref()
            .map(|provider| provider as &dyn EvmStateProvider)
            .unwrap_or(evm_state_provider);

        let mut db = StateProviderDatabase::new(evm_state_provider);
        drop(_state_setup_span);
        self.metrics
            .state_setup_duration_seconds
            .record(state_setup_start.elapsed());

        check_cancel!();

        let chain_spec = self.provider.chain_spec();
        let is_osaka = self
            .provider
            .chain_spec()
            .is_osaka_active_at_timestamp(attributes.timestamp);

        let block_gas_limit = self
            .config
            .gas_limit_with_target(parent_header.gas_limit(), attributes.target_gas_limit);
        let general_gas_limit =
            chain_spec.general_gas_limit_at(attributes.timestamp, block_gas_limit, 0);
        let hardfork = chain_spec.tempo_hardfork_at(attributes.timestamp);

        // When consensus passes only the DKG ceremony output for a boundary block, as it does from
        // T15, the builder fills in the rest of the outcome from the parent state. Other
        // attributes, such as those of earlier boundaries or the dev-mode miner's, keep their
        // extra data as they are.
        let block_number = parent_header.number() + 1;
        let epoch_length = chain_spec
            .info
            .epoch_length()
            .unwrap_or(NonZeroU64::MIN)
            .get();
        let ceremony_output = attributes
            .dkg_ceremony_output()
            .filter(|_| block_number.saturating_add(1).is_multiple_of(epoch_length));
        let extra_data = if let Some(output) = ceremony_output {
            let output = output.clone();
            let current_epoch = block_number / epoch_length;
            let next_epoch = current_epoch + 1;
            let outcome = db
                .dkg_ceremony_config(hardfork, block_number)
                .map_err(PayloadBuilderError::other)?
                .ok_or_else(|| {
                    PayloadBuilderError::Other(
                        "ValidatorConfigV2 is not initialized as of the boundary block's parent"
                            .into(),
                    )
                })?
                .boundary_outcome(next_epoch, output);
            Bytes::from(commonware_codec::Encode::encode(&outcome))
        } else {
            attributes.extra_data().clone()
        };

        let mut cumulative_gas_used = 0;
        let mut cumulative_state_gas_used = 0u64;
        let mut non_payment_gas_used = 0;
        let mut slh_dsa_verifications = 0;
        let mut estimated_rlp_block_size = attributes
            .withdrawals
            .as_ref()
            .map(|w| w.length())
            .unwrap_or(0)
            + NON_TRANSACTION_SIZE_ESTIMATE
            + extra_data.length();
        let mut payment_transactions = 0u64;
        let mut reverted_transactions = 0u64;
        let mut pool_transactions_yielded = 0u64;
        let mut pool_transactions_included = 0u64;
        let mut parallel_transactions_executed = 0u64;
        let mut total_fees = U256::ZERO;

        let next_attributes = TempoNextBlockEnvAttributes {
            inner: NextBlockEnvAttributes {
                timestamp: attributes.timestamp,
                suggested_fee_recipient: attributes.suggested_fee_recipient,
                prev_randao: attributes.prev_randao,
                gas_limit: block_gas_limit,
                parent_beacon_block_root: attributes.parent_beacon_block_root,
                withdrawals: attributes.withdrawals.clone().map(Into::into),
                extra_data,
                slot_number: attributes.slot_number,
            },
            general_gas_limit,
            shared_gas_limit: 0,
            timestamp_millis_part: attributes.timestamp_millis_part(),
            consensus_context: attributes.consensus_context(),
        };
        let mut evm_env = self
            .evm_config
            .next_evm_env(&parent_header, &next_attributes)
            .map_err(PayloadBuilderError::other)?;
        let evm_env_spec = evm_env.spec;
        let ctx = self
            .evm_config
            .context_for_next_block(&parent_header, next_attributes)
            .map_err(PayloadBuilderError::other)?;

        // Resolve the configured fee recipient before moving the database into the EVM. This
        // keeps the read out of EVM2's journal and therefore out of transaction gas accounting.
        maybe_override_fee_recipient(&mut db, &mut evm_env, &attributes);

        let prewarm_evm_env = evm_env.clone();
        let assembly_evm_env = evm_env.clone();
        let evm_config = self.evm_config.clone().with_jit_support();
        let evm = evm_config.evm_with_database(db, evm_env);
        let mut executor = evm_config.create_executor(evm, ctx.clone());

        check_cancel!();

        let mut prepared = match prepared {
            Some(draft)
                if draft.count != 0
                    && draft.matches(&prewarm_evm_env, estimated_rlp_block_size) =>
            {
                Some(draft)
            }
            Some(stale) => {
                // Fall back to the current pool, not the stale transaction list.
                ::metrics::counter!("tempo_quitter_stale_total").increment(1);
                self.executor.spawn_drop(stale);
                None
            }
            None => None,
        };
        // Stream exactly one pre-execution update: either the matching one from the
        // draft or the one produced by normal execution, never both.
        if streamed && prepared.is_none() {
            // A competing parent or a different final environment invalidates
            // the tentative root, not just the detached execution result.
            drop(hook.take());
            state_root_handle = None;
        }
        if prepared.is_none()
            && let Some(mut hook) = hook.take()
        {
            executor.set_state_hook(move |state| hook.on_state(state));
        }

        if hardfork.is_t16() && (self.config.enable_bal || self.config.quitter) {
            executor.enable_block_access_list_builder();
        }
        executor.apply_pre_execution_changes().map_err(|err| {
            warn!(%err, "failed to apply pre-execution changes");
            PayloadBuilderError::Internal(err.into())
        })?;
        check_cancel!();

        // The pre-execution seed (including the validator lookup and the history
        // write) must agree with the real proposer even if the predicted header matched.
        if prepared.as_ref().is_some_and(|draft| {
            draft.pre_execution.as_ref() != executor.evm().state().bal_builder()
        }) {
            ::metrics::counter!("tempo_quitter_pre_execution_mismatch_total").increment(1);
            self.executor.spawn_drop(prepared.take());
            // The regular builder must hash the entire bundle, including pre-execution.
            drop(hook.take());
            state_root_handle = None;
        }
        debug!("building new payload");

        let is_quitter = prepared.is_some();
        let prefix_bytes = prepared.as_ref().map_or(0, |draft| draft.tx_bytes);
        if queue.is_some() && !is_quitter {
            ::metrics::counter!("tempo_quitter_fallback_total").increment(1);
        }
        let observed_millis = || {
            let elapsed = attributes.local_child_clock?.elapsed();
            opened_millis.checked_add(u64::try_from(elapsed.as_millis()).ok()?)
        };
        let mut selection = None;
        let (roots_tx, roots_rx) = if let Some(mut draft) = prepared.take() {
            // Only pool selection overlaps the trie work. The child still
            // starts from the sealed block, including its final state root.
            if self.config.quitter_handoff
                && BENCHMARK_CHAIN_IDS.contains(&chain_spec.chain_id())
                && let Some(&proposer) = attributes.proposer_public_key()
                && let Some(now) = observed_millis()
                && let Some(first) = attributes.timestamp_millis().checked_add(1)
            {
                selection = draft.preselect(
                    self.pool.clone(),
                    &self.executor,
                    proposer,
                    now.max(first) / 1000,
                );
            }
            if let Some(mut hook) = hook {
                for update in draft.updates.lock().drain() {
                    hook.on_state(update);
                }
                executor.set_state_hook(move |state| hook.on_state(state));
            }
            executor.swap_execution(&mut draft.execution);
            cumulative_gas_used = draft.gas;
            cumulative_state_gas_used = draft.state_gas;
            non_payment_gas_used = draft.general_gas;
            total_fees = draft.fees;
            estimated_rlp_block_size += draft.tx_bytes;
            pool_transactions_included = draft.count;
            pool_transactions_yielded = draft.count;
            parallel_transactions_executed = draft.count;
            payment_transactions = draft.payments;
            reverted_transactions = draft.reverted;
            self.executor.spawn_drop(draft.updates);
            (draft.roots_tx, draft.roots_rx)
        } else {
            spawn_roots_task(&self.executor)
        };

        if is_osaka && estimated_rlp_block_size > MAX_RLP_BLOCK_SIZE {
            return Err(PayloadBuilderError::other(ConsensusError::BlockTooLarge {
                rlp_length: estimated_rlp_block_size,
                max_rlp_length: MAX_RLP_BLOCK_SIZE,
            }));
        }

        let pool_fetch_start = Instant::now();
        let mut best_txs = if is_quitter {
            PayloadTransactions::Frozen
        } else {
            let raw_best_txs = best_txs(
                BestTransactionsAttributes::new(
                    executor.evm().block().basefee.to(),
                    Some(executor.evm().block().blob_basefee.to()),
                ),
                executor.evm().block().timestamp.to(),
            );
            let prewarm_ctx = PrewarmingExecutionContext::new(
                self.provider.clone(),
                self.executor.clone(),
                execution_cache,
                parent_header.hash(),
                prewarm_evm_env,
                self.evm_config.clone(),
                self.config.enable_parallel,
            );
            if self.config.enable_prewarming {
                if self.config.enable_parallel {
                    PayloadTransactions::Parallel(BestTransactionsPrewarming::new(
                        prewarm_ctx,
                        raw_best_txs,
                    ))
                } else {
                    PayloadTransactions::Prewarming(StateAwareBestTransactions::new(
                        BestTransactionsPrewarming::new(prewarm_ctx, raw_best_txs),
                        hardfork.fallback_fee_tokens(),
                    ))
                }
            } else {
                PayloadTransactions::Sequential(StateAwareBestTransactions::new(
                    Box::new(raw_best_txs),
                    hardfork.fallback_fee_tokens(),
                ))
            }
        };
        self.metrics
            .pool_fetch_duration_seconds
            .record(pool_fetch_start.elapsed());

        let execution_start = Instant::now();
        let _block_fill_span = debug_span!(target: "payload_builder", "block_fill").entered();
        let mut skipped_oversized_block = false;
        let mut invalid_pool_transaction_execution_attempts = 0u64;
        let mut normal_transaction_fill_idle_elapsed = Duration::ZERO;
        // T16+ (TIP-1173): the parent's expiring nonce set. Pool maintenance can lag the next
        // build by a block, so the pool still offers transactions the parent included; skip them
        // with a set lookup instead of an executor round-trip each.
        let spec = evm_env_spec;
        let parent_expiring_nonces = (!is_quitter && spec.is_t16())
            .then(|| {
                self.evm_config
                    .expiring_nonce_sets()
                    .authoritative(parent_header.hash())
            })
            .flatten();
        let block_build_stop_reason = loop {
            check_cancel!();

            if let Some(plan) = build_plan.as_ref() {
                let elapsed = start.elapsed();
                let current_workload = ValidationLatencyWorkload::new(
                    cumulative_gas_used,
                    pool_transactions_included as usize,
                );
                let budget_decision = plan.decision(
                    elapsed,
                    normal_transaction_fill_idle_elapsed + pacing,
                    current_workload,
                );
                if plan.exhausted(&budget_decision) {
                    debug!(
                        target: "payload_builder",
                        ?elapsed,
                        ?normal_transaction_fill_idle_elapsed,
                        build_budget = ?plan.build_budget,
                        predicted_builder_work = ?budget_decision.predicted_builder_work,
                        predicted_validator_work = ?budget_decision.predicted_validator_work,
                        total_reserved = ?budget_decision.total_reserved,
                        ?current_workload,
                        gas_used = cumulative_gas_used,
                        transactions = pool_transactions_included,
                        estimated_rlp_block_size,
                        build_time_multiplier = %plan.build_time_multiplier(),
                        dry_finish = ?plan.dry_finish(),
                        "stopping pool transaction execution before payload build budget is exhausted"
                    );
                    break BlockBuildStopReason::BuildBudget;
                }
            }

            // Leave room for the end-of-block system transactions.
            if executor.receipts().len() + SYSTEM_TX_COUNT >= MAX_BLOCK_TRANSACTIONS {
                break BlockBuildStopReason::TransactionCountLimit;
            }

            let Some(mut pool_tx) = best_txs.next() else {
                if !is_quitter
                    && payload_build_budget.is_some()
                    && cumulative_gas_used < block_gas_limit
                {
                    std::thread::sleep(Duration::from_millis(1));
                    normal_transaction_fill_idle_elapsed += Duration::from_millis(1);
                    continue;
                }
                let stop_reason = if cumulative_gas_used >= block_gas_limit {
                    BlockBuildStopReason::GasLimit
                } else if skipped_oversized_block {
                    BlockBuildStopReason::RlpBlockSizeLimit
                } else {
                    BlockBuildStopReason::TxPoolEmpty
                };
                break stop_reason;
            };
            let tx = pool_tx.tx.clone();
            pool_transactions_yielded += 1;

            if let Some(set) = parent_expiring_nonces.as_ref()
                && set.contains_tx(tx.transaction.inner(), tx.transaction.sender(), spec)
            {
                self.metrics.inc_pool_tx_skipped("expiring_nonce_in_parent");
                continue;
            }

            let max_regular_gas_used =
                core::cmp::min(tx.gas_limit(), executor.evm().version().tx_gas_limit_cap);

            // Ensure we still have capacity for this transaction within the block gas limit.
            if executor
                .validate_transaction_gas_limit(tx.gas_limit())
                .is_err()
            {
                // Mark this transaction as invalid since it doesn't fit
                // The iterator will handle lane switching internally when appropriate
                best_txs.mark_invalid(
                    &pool_tx,
                    InvalidPoolTransactionError::ExceedsGasLimit(
                        tx.gas_limit(),
                        block_gas_limit - cumulative_gas_used,
                    ),
                );
                self.metrics.inc_pool_tx_skipped("exceeds_block_gas_limit");
                continue;
            }

            let is_payment = if hardfork.is_t15() {
                tx.transaction.is_payment_v3()
            } else if hardfork.is_t5() {
                tx.transaction.is_payment_v2()
            } else {
                tx.transaction.inner().is_payment_v1()
            };

            // If the tx is not a payment and will exceed the general gas limit
            // mark the tx as invalid and continue
            if !is_payment && non_payment_gas_used + max_regular_gas_used > general_gas_limit {
                best_txs.mark_invalid(
                    &pool_tx,
                    InvalidPoolTransactionError::Other(Box::new(
                        TempoPoolTransactionError::ExceedsNonPaymentLimit,
                    )),
                );
                self.metrics
                    .inc_pool_tx_skipped("exceeds_general_gas_limit");
                continue;
            }

            let tx_slh_dsa_verifications = tx
                .transaction
                .inner()
                .as_aa()
                .map_or(0, AASigned::slh_dsa_verification_count);
            if slh_dsa_verifications + tx_slh_dsa_verifications > MAX_BLOCK_SLH_DSA_VERIFICATIONS {
                best_txs.mark_invalid(
                    &pool_tx,
                    InvalidPoolTransactionError::Other(Box::new(
                        TempoPoolTransactionError::ExceedsBlockSlhDsaLimit,
                    )),
                );
                self.metrics.inc_pool_tx_skipped("exceeds_slh_dsa_limit");
                continue;
            }

            check_cancel!();

            let tx_rlp_length =
                block_transaction_length(&tx.transaction, tx.transaction.encoded_length());
            let estimated_block_size_with_tx = estimated_rlp_block_size + tx_rlp_length;

            if is_osaka && estimated_block_size_with_tx > MAX_RLP_BLOCK_SIZE {
                best_txs.mark_invalid(
                    &pool_tx,
                    InvalidPoolTransactionError::OversizedData {
                        size: estimated_block_size_with_tx,
                        limit: MAX_RLP_BLOCK_SIZE,
                    },
                );
                self.metrics.inc_pool_tx_skipped("oversized_block");
                skipped_oversized_block = true;
                continue;
            }

            let tx_debug_repr = tracing::enabled!(Level::TRACE)
                .then(|| format!("{:?}", tx.transaction))
                .unwrap_or_default();

            // TIP-1173 can reject a detached result at commit. Neither its
            // fees nor its gas count toward the payload in that case.
            let mut charges = None;
            let mut result_closure = |result: &TempoTxResult| {
                charges = Some((
                    result.block_gas_used(),
                    result.state_gas_used(),
                    result.validator_fee(),
                ));
                best_txs.on_new_result(result);
            };

            let execution_result = if let Some(replay) = pool_tx.replay.take() {
                parallel_transactions_executed += 1;
                executor.execute_transaction_with_actions(
                    tx.transaction.executable(),
                    *replay,
                    result_closure,
                )
            } else {
                if !spec.is_t16() {
                    executor.invalidate_expiring_nonce_cache();
                }
                executor
                    .execute_transaction_without_commit(tx.transaction.executable())
                    .and_then(|result| {
                        if executor.evm().state().bal_builder().is_some()
                            && result.changes_account_extension()
                        {
                            executor.take_block_access_list();
                        }
                        result_closure(&result);
                        executor.commit_transaction(result).map(|_| ())
                    })
            };

            if let Err(err) = execution_result {
                match err {
                    BlockExecutionError::Validation(BlockValidationError::InvalidTx {
                        error,
                        ..
                    }) => {
                        invalid_pool_transaction_execution_attempts += 1;

                        if error.is_nonce_too_low() {
                            // if the nonce is too low, we can skip this transaction
                            trace!(%error, tx = %tx_debug_repr, "skipping nonce too low transaction");
                            self.metrics.inc_pool_tx_skipped("nonce_too_low");
                        } else if matches!(
                            TempoInvalidTransaction::from_invalid_tx_error(error.as_ref()),
                            Some(TempoInvalidTransaction::ExpiringNonceReplay)
                        ) {
                            // This exact transaction is already included, typically in the parent
                            // block before pool maintenance evicted it. Skip it without marking it
                            // invalid.
                            trace!(%error, tx = %tx_debug_repr, "skipping already included expiring nonce transaction");
                            self.metrics.inc_pool_tx_skipped("expiring_nonce_replay");
                        } else {
                            // if the transaction is invalid, we can skip it and all of its
                            // descendants
                            trace!(%error, tx = %tx_debug_repr, "skipping invalid transaction and its descendants");
                            best_txs.mark_invalid(
                                &pool_tx,
                                InvalidPoolTransactionError::Consensus(
                                    InvalidTransactionError::TxTypeNotSupported,
                                ),
                            );
                            self.metrics.inc_pool_tx_skipped("invalid_tx");
                        }
                        continue;
                    }
                    BlockExecutionError::Internal(err) => {
                        if let Some(err) =
                            StorageActionReplayError::from_internal_block_execution_error(&err)
                        {
                            invalid_pool_transaction_execution_attempts += 1;
                            best_txs.mark_invalid(
                                &pool_tx,
                                InvalidPoolTransactionError::Consensus(
                                    InvalidTransactionError::TxTypeNotSupported,
                                ),
                            );
                            self.metrics.inc_pool_tx_skipped("invalid_replay");
                            trace!(
                                target: "payload_builder",
                                tx_hash = ?tx.hash(),
                                ?err,
                                "Skipping invalid replay transaction"
                            );
                            continue;
                        } else {
                            return Err(PayloadBuilderError::evm(err));
                        }
                    }
                    _ => return Err(PayloadBuilderError::evm(err)),
                }
            }

            trace!("Transaction executed");
            let (gas, state_gas, fee) = charges.expect("a successful commit observed one result");
            cumulative_gas_used += gas;
            cumulative_state_gas_used += state_gas;
            total_fees += fee;
            if is_payment {
                payment_transactions += 1;
            } else {
                non_payment_gas_used += gas;
            }
            pool_transactions_included += 1;
            slh_dsa_verifications += tx_slh_dsa_verifications;
            estimated_rlp_block_size += tx_rlp_length;
            let receipt = executor.receipts().last().unwrap().clone();
            if !receipt.success {
                reverted_transactions += 1;
            }
            roots_tx
                .send((tx, receipt))
                .map_err(|_| PayloadBuilderError::MissingPayload)?;
        };

        // cancel pre-warming, if any, by dropping the iter
        drop(best_txs);

        let elapsed_at_tx_cutoff = start.elapsed();
        let validation_work_at_tx_cutoff =
            elapsed_at_tx_cutoff.saturating_sub(normal_transaction_fill_idle_elapsed + pacing);
        drop(_block_fill_span);
        self.metrics
            .inc_block_build_stop_reason(block_build_stop_reason);
        let normal_transaction_fill_elapsed = execution_start.elapsed();
        self.metrics
            .total_normal_transaction_fill_duration_seconds
            .record(normal_transaction_fill_elapsed);
        self.metrics
            .normal_transaction_fill_idle_duration_seconds
            .record(normal_transaction_fill_idle_elapsed);
        self.metrics
            .payment_transactions
            .record(payment_transactions as f64);
        self.metrics
            .payment_transactions_last
            .set(payment_transactions as f64);

        check_cancel!();

        if !is_better_payload(best_payload.as_ref(), total_fees) {
            // Release db
            drop(executor);
            // can skip building the block
            return Ok(BuildOutcome::Aborted {
                fees: total_fees,
                cached_reads,
            });
        }

        let total_transaction_execution_elapsed = normal_transaction_fill_elapsed;
        self.metrics
            .total_transaction_execution_duration_seconds
            .record(total_transaction_execution_elapsed);

        let payload_finalization_start = Instant::now();
        let _finish_span = debug_span!(target: "payload_builder", "finish_block").entered();
        let finish_provider = InstrumentedFinishProvider {
            inner: &*state_provider,
            metrics: self.metrics.clone(),
        };

        check_cancel!();

        let builder_finish_start = Instant::now();

        // Drop the roots task handle to trigger finalization
        drop(roots_tx);

        let encode_bal = |list: BlockAccessList| {
            let list = Bal::from(list);
            if list.validate_gas_limit(block_gas_limit).is_err() {
                return Err("gas");
            }
            let raw = encode::encode_access_list(&self.executor, list.as_slice());
            if raw.len() > MAX_BAL_BYTES {
                return Err("size");
            }
            Ok((tempo_evm::consensus::sidecar_hash(&raw), Bytes::from(raw)))
        };
        let mut hash_state = |execution_state: &reth_evm::BundleState| {
            let hash_start = Instant::now();
            let hashed_state = if let Some(Ok(hashed_state)) = state_root_handle
                .as_mut()
                .and_then(|handle| handle.try_take_hashed_state_rx())
                .map(|rx| rx.recv())
            {
                hashed_state
            } else {
                Arc::new(finish_provider.hashed_post_state(execution_state)?)
            };

            Ok::<_, PayloadBuilderError>((hashed_state, hash_start.elapsed()))
        };
        // The last system call completes the BAL. Its conversion, encoding and hash can run
        // alongside the nonce commitment, bundle conversion and persistent state hashing.
        let overlap = hardfork.is_t16()
            && executor.receipts().len() >= 1024
            && executor.evm().state().bal_builder().is_some();
        let (execution_output, finish_evm_elapsed, (bal, bal_encode_elapsed), state) = if overlap {
            std::thread::scope(|scope| {
                let (output, worker) = executor.finish_with_bal_task(|list| {
                    let span = Span::current();
                    std::thread::Builder::new()
                        .name("quitter-bal".into())
                        .spawn_scoped(scope, move || {
                            let _entered = span.enter();
                            let start = Instant::now();
                            (Some(encode_bal(list.into())), start.elapsed())
                        })
                })?;
                let finish = builder_finish_start.elapsed();
                let state = hash_state(&output.state);
                let bal = match worker.transpose().map_err(PayloadBuilderError::other)? {
                    Some(worker) => worker
                        .join()
                        .map_err(|_| PayloadBuilderError::Other("BAL encoding panicked".into()))?,
                    None => (None, Duration::ZERO),
                };
                Ok::<_, PayloadBuilderError>((output, finish, bal, state))
            })?
        } else {
            let (output, list) = executor.finish_with_block_access_list()?;
            let finish = builder_finish_start.elapsed();
            let start = Instant::now();
            let bal = (list.map(encode_bal), start.elapsed());
            let state = hash_state(&output.state);
            (output, finish, bal, state)
        };
        let (bal_hash, bal_bytes) = bal
            .and_then(|result| match result {
                Ok((hash, bytes)) => {
                    self.metrics.bal_bytes.record(bytes.len() as f64);
                    Some((hash, bytes))
                }
                Err(reason) => {
                    self.metrics.inc_bal_omitted(reason);
                    None
                }
            })
            .unzip();
        let (hashed_state, hashed_state_elapsed) = state?;
        let execution_result = &execution_output.result;
        let execution_state = &execution_output.state;
        let (state_root_outcome, sparse_trie_state_root_wait_elapsed) =
            if self.config.skip_state_root {
                debug!(
                    target: "payload_builder",
                    id = %payload_id,
                    state_root = ?parent_header.state_root(),
                    "skipping payload state-root computation"
                );
                None
            } else {
                state_root_handle.and_then(|mut handle| {
                    let state_root_wait_start = Instant::now();
                    let _span =
                        debug_span!(target: "payload_builder", "await_state_root").entered();
                    match handle.state_root() {
                        Ok(outcome) => {
                            let elapsed = state_root_wait_start.elapsed();
                            self.metrics
                                .sparse_trie_state_root_wait_duration_seconds
                                .record(elapsed);
                            debug!(
                                target: "payload_builder",
                                id = %payload_id,
                                state_root = ?outcome.state_root,
                                "received state root from sparse trie"
                            );
                            Some((outcome, elapsed))
                        }
                        Err(err) => {
                            warn!(
                                target: "payload_builder",
                                id = %payload_id,
                                %err,
                                "sparse trie failed, falling back to sync state root"
                            );
                            None
                        }
                    }
                })
            }
            .unzip();

        let (state_root, trie_updates) = if self.config.skip_state_root {
            (parent_header.state_root(), Arc::new(Default::default()))
        } else if let Some(outcome) = state_root_outcome {
            (outcome.state_root, outcome.trie_updates)
        } else {
            let (state_root, trie_updates) = finish_provider
                .state_root_with_updates((*hashed_state).clone())
                .map_err(BlockExecutionError::other)?;

            (state_root, Arc::new(trie_updates))
        };

        let ordered_start = Instant::now();
        let RootsTaskResult {
            transactions_root,
            receipts_root,
            receipts_bloom,
            transactions,
            senders,
            encoded_block_transactions,
        } = roots_rx
            .blocking_recv()
            .map_err(PayloadBuilderError::other)?;

        let ordered_roots_wait = ordered_start.elapsed();
        let block = self.evm_config.block_assembler.assemble_block(
            BlockAssemblerInput::new(
                assembly_evm_env,
                ctx,
                &parent_header,
                transactions,
                execution_result,
                execution_state,
                &finish_provider,
                state_root,
                bal_hash,
            ),
            Some(transactions_root),
            Some(receipts_root),
            Some(receipts_bloom),
        )?;

        let block = RecoveredBlock::new_unhashed(block, senders);

        let builder_finish_elapsed = builder_finish_start.elapsed();
        self.metrics
            .builder_finish_duration_seconds
            .record(builder_finish_elapsed);
        drop(_finish_span);
        let payload_finalization_elapsed = payload_finalization_start.elapsed();
        self.metrics
            .payload_finalization_duration_seconds
            .record(payload_finalization_elapsed);

        let total_transactions = block.transaction_count();
        self.metrics
            .total_transactions
            .record(total_transactions as f64);
        self.metrics
            .total_transactions_last
            .set(total_transactions as f64);
        self.metrics
            .reverted_transactions
            .record(reverted_transactions as f64);
        self.metrics
            .reverted_transactions_last
            .set(reverted_transactions as f64);

        let gas_used = block.gas_used();
        self.metrics.gas_used.record(gas_used as f64);
        self.metrics.gas_used_last.set(gas_used as f64);
        self.metrics
            .state_gas_used
            .record(cumulative_state_gas_used as f64);
        self.metrics
            .state_gas_used_last
            .set(cumulative_state_gas_used as f64);
        self.metrics
            .general_gas_used_last
            .set(non_payment_gas_used as f64);
        self.metrics
            .payment_gas_used_last
            .set(cumulative_gas_used as f64 - non_payment_gas_used as f64);
        self.metrics
            .general_gas_limit_last
            .set(general_gas_limit as f64);
        self.metrics
            .payment_gas_limit_last
            .set(block_gas_limit as f64 - general_gas_limit as f64);
        let requests = chain_spec
            .is_prague_active_at_timestamp(attributes.timestamp)
            .then(|| execution_result.requests.clone());

        let pool_transactions_inclusion_ratio = if pool_transactions_yielded == 0 {
            0.0
        } else {
            pool_transactions_included as f64 / pool_transactions_yielded as f64
        };
        self.metrics
            .pool_transactions_yielded
            .record(pool_transactions_yielded as f64);
        self.metrics
            .pool_transactions_yielded_last
            .set(pool_transactions_yielded as f64);
        self.metrics
            .pool_transactions_included
            .record(pool_transactions_included as f64);
        self.metrics
            .pool_transactions_included_last
            .set(pool_transactions_included as f64);
        self.metrics
            .parallel_transactions_executed
            .record(parallel_transactions_executed as f64);
        self.metrics
            .parallel_transactions_executed_last
            .set(parallel_transactions_executed as f64);
        self.metrics
            .invalid_pool_transaction_execution_attempts
            .record(invalid_pool_transaction_execution_attempts as f64);
        self.metrics
            .pool_transactions_inclusion_ratio
            .record(pool_transactions_inclusion_ratio);
        self.metrics
            .pool_transactions_inclusion_ratio_last
            .set(pool_transactions_inclusion_ratio);

        let elapsed = start.elapsed();
        let validation_work_duration =
            elapsed.saturating_sub(normal_transaction_fill_idle_elapsed + pacing);
        if payload_build_budget.is_some() {
            let finished_at = Instant::now();
            self.estimator.on_build_finished(
                finished_at,
                FinishedBuild::new(
                    validation_work_at_tx_cutoff,
                    validation_work_duration,
                    normal_transaction_fill_idle_elapsed + pacing,
                ),
            );
            self.metrics
                .build_time_multiplier_last
                .set(self.estimator.build_time_multiplier(finished_at));
        }
        if is_osaka && estimated_rlp_block_size > MAX_RLP_BLOCK_SIZE {
            return Err(PayloadBuilderError::other(ConsensusError::BlockTooLarge {
                rlp_length: estimated_rlp_block_size,
                max_rlp_length: MAX_RLP_BLOCK_SIZE,
            }));
        }
        let final_workload = ValidationLatencyWorkload::new(gas_used, total_transactions);
        let validation_latency_duration = validation_latency
            .and_then(|estimate| estimate.estimate(final_workload))
            .unwrap_or(validation_work_duration);

        self.metrics.payload_build_duration_seconds.record(elapsed);
        let gas_per_second = block.gas_used() as f64 / elapsed.as_secs_f64();
        self.metrics.gas_per_second.record(gas_per_second);
        self.metrics.gas_per_second_last.set(gas_per_second);
        self.metrics
            .rlp_block_size_bytes
            .record(estimated_rlp_block_size as f64);
        self.metrics
            .rlp_block_size_bytes_last
            .set(estimated_rlp_block_size as f64);

        info!(
            parent_hash = ?block.parent_hash(),
            number = block.number(),
            hash = ?block.hash(),
            timestamp = block.timestamp_millis(),
            gas_limit = block.gas_limit(),
            gas_used,
            cumulative_state_gas_used,
            extra_data = %block.extra_data(),
            payment_transactions,
            pool_transactions_yielded,
            pool_transactions_included,
            parallel_transactions_executed,
            is_quitter,
            bal_bytes = bal_bytes.as_ref().map_or(0, |bytes| bytes.len()),
            invalid_pool_transaction_execution_attempts,
            pool_transactions_inclusion_ratio,
            total_transactions,
            ?elapsed,
            ?validation_work_duration,
            ?validation_latency_duration,
            ?normal_transaction_fill_elapsed,
            ?normal_transaction_fill_idle_elapsed,
            ?total_transaction_execution_elapsed,
            ?freeze_elapsed,
            ?pacing,
            ?finish_evm_elapsed,
            ?bal_encode_elapsed,
            ?hashed_state_elapsed,
            ?ordered_roots_wait,
            ?sparse_trie_state_root_wait_elapsed,
            ?builder_finish_elapsed,
            "Built payload"
        );

        let block = Arc::new(block);
        let execution_block_encoder = ExecutionBlockEncoder::new(
            block.clone(),
            estimated_rlp_block_size,
            encoded_block_transactions,
        );
        // Clone the shared cache handle into the payload before the encoder is dropped.
        let execution_block_encoded = execution_block_encoder.encoded_block();
        // Drop the encoder off-thread so its `Drop` impl can populate the cache in the background.
        self.executor.spawn_drop(execution_block_encoder);
        // TIP-1173: the engine inserts this payload without executing it again, so keep its
        // expiring nonce set until finality: the next block may build on it.
        self.evm_config.expiring_nonce_sets().pin(block.hash());
        let execution_output = Arc::new(execution_output);
        if let Some(queue) = queue {
            let handoff = selection.is_some();
            queue.remember(
                block.hash(),
                prefix_bytes,
                execution_output.clone(),
                selection,
                &self.executor,
            );
            // Only speculate on the complete, locally sealed output. The
            // executor still verifies the proposal before consensus can use it.
            if handoff
                && !cancel.is_cancelled()
                && let Some(&proposer) = attributes.proposer_public_key()
                && let Some(observed_millis) = observed_millis()
                && block
                    .header()
                    .consensus_context
                    .is_some_and(|ctx| B256::from(ctx.proposer) == proposer)
                && let Some(root) = block.header().expiring_nonce_root
                && self
                    .evm_config
                    .expiring_nonce_sets()
                    .authoritative(block.hash())
                    .is_some_and(|set| set.root() == root)
            {
                let started = self.pool.speculate_on_local_child(SpeculationParent {
                    block: block.clone().into(),
                    access_list: bal_bytes.clone(),
                    proposer,
                    observed_millis,
                });
                if started {
                    ::metrics::counter!("tempo_quitter_handoff_started_total").increment(1);
                }
                debug!(target: "payload_builder::quitter", head=%block.hash(), started,
                    "offered sealed local parent");
            }
        }
        let eth_payload = EthBuiltPayload::new(block.clone(), total_fees, requests, bal_bytes);
        let executed_block = BuiltPayloadExecutedBlock {
            recovered_block: block,
            execution_output,
            hashed_state,
            trie_updates,
        };

        let payload = TempoBuiltPayload::new(
            eth_payload,
            Some(executed_block),
            validation_work_duration,
            validation_latency_duration,
            estimated_rlp_block_size,
            execution_block_encoded,
        );

        drop(instrumented_state_provider);
        drop(cached_state_provider);
        self.executor.spawn_drop(state_provider);
        Ok(BuildOutcome::Freeze(payload))
    }
}

/// A speculative parent can retain its sender even when consensus asks for a
/// sibling. Never queue that sibling behind the open stream on the named worker.
fn spawn_roots_task(
    runtime: &TaskExecutor,
) -> (
    Sender<(BestTransaction, TempoReceipt)>,
    oneshot::Receiver<RootsTaskResult>,
) {
    let (transactions_tx, transactions_rx) =
        crossbeam_channel::unbounded::<(BestTransaction, TempoReceipt)>();
    let (result_tx, result_rx) = oneshot::channel();
    let parent = Span::current();

    runtime.spawn_blocking_named_or_tokio("builder-roots-task", move || {
        let _span =
            debug_span!(target: "payload_builder", parent: &parent, "builder_roots").entered();
        let mut transactions = Vec::new();
        let mut senders = Vec::new();

        let mut transactions_root = OrderedTrieRootEncodedBuilder::new();
        let mut receipts_root = OrderedTrieRootEncodedBuilder::new();
        let mut receipts_bloom = Bloom::ZERO;
        let mut encoded_block_transactions = EncodedBlockTransactionsBuilder::default();

        let mut buf = Vec::new();

        for (tx, receipt) in transactions_rx.into_iter() {
            let (tx, sender) = tx.transaction.inner().clone().into_parts();
            buf.clear();
            tx.encode_2718(&mut buf);
            transactions_root.push_next(&buf);
            encoded_block_transactions.push(&tx, &buf);
            transactions.push(tx);
            senders.push(sender);

            let receipt = receipt.with_bloom_ref();

            buf.clear();
            receipt.encode_2718(&mut buf);
            receipts_root.push_next(&buf);
            receipts_bloom |= receipt.bloom();
        }
        let transactions_root = transactions_root.finalize();
        let receipts_root = receipts_root.finalize();
        let _ = result_tx.send(RootsTaskResult {
            transactions_root,
            receipts_root,
            receipts_bloom,
            transactions,
            senders,
            encoded_block_transactions: encoded_block_transactions.finish(),
        });
    });

    (transactions_tx, result_rx)
}

/// Overrides the block's fee recipient (beneficiary) with the value from the
/// V2 validator config contract, if the contract is active and returns a
/// non-zero address for the given `public_key`.
fn maybe_override_fee_recipient<DB: Database>(
    db: &mut DB,
    evm_env: &mut reth_evm::EvmEnvFor<TempoEvmConfig>,
    attributes: &TempoPayloadAttributes,
) {
    let Some(public_key) = attributes.proposer_public_key() else {
        return;
    };
    // T14+ executors reject blocks whose beneficiary differs from this resolution.
    match db.proposer_fee_recipient(evm_env.spec, evm_env.block.number, *public_key) {
        Ok(Some(fee_recipient)) => {
            debug!(%fee_recipient, "resolved fee recipient from contract");
            evm_env.block.beneficiary = fee_recipient;
        }
        Ok(None) => {}
        Err(err) => {
            warn!(%err, "failed resolving fee recipient from contract; using fallback");
        }
    }
}

/// Result produced by the roots task while finalizing payload block data.
#[derive(Debug)]
pub(crate) struct RootsTaskResult {
    /// The root hash of the transaction trie.
    transactions_root: B256,
    /// The root hash of the receipts trie.
    receipts_root: B256,
    /// The receipts bloom filter.
    receipts_bloom: Bloom,
    /// The transactions included in the block.
    transactions: Vec<TempoTxEnvelope>,
    /// The senders of the transactions.
    senders: Vec<Address>,
    /// The RLP encoded transaction list for the block body.
    ///
    /// Since roots task already encodes every transaction for the transaction trie,
    /// we can reuse those bytes for the [`ExecutionBlockEncoder`].
    encoded_block_transactions: EncodedBlockTransactionList,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sibling_roots_finish_while_speculative_stream_is_open() {
        let runtime = TaskExecutor::test();
        let (speculative, mut pending) = spawn_roots_task(&runtime);
        let (sibling, result) = spawn_roots_task(&runtime);
        drop(sibling);
        let roots = tokio::time::timeout(Duration::from_secs(5), result)
            .await
            .expect("sibling blocked by a speculative parent")
            .unwrap();
        assert_eq!(roots.transactions_root, alloy_consensus::EMPTY_ROOT_HASH);
        assert_eq!(roots.receipts_root, alloy_consensus::EMPTY_ROOT_HASH);
        assert!(matches!(
            pending.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(speculative);
        let first = tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.transactions_root, roots.transactions_root);
    }

    #[test]
    fn test_extra_data_flow_in_attributes() {
        // Test that extra_data in attributes can be accessed correctly
        let extra_data = Bytes::from(vec![42, 43, 44, 45, 46]);

        let attrs = TempoPayloadAttributes::new(None, 1, 0, extra_data.clone(), None);

        assert_eq!(attrs.extra_data(), &extra_data);

        // Verify the data is as expected
        let injected_data = attrs.extra_data().clone();

        assert_eq!(injected_data, extra_data);
    }
}
