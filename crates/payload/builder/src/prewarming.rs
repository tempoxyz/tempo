use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
};

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, U256};
use metrics::Counter;
use reth_engine_tree::tree::{CachedStateProvider, SavedCache};
use reth_errors::ProviderResult;
use reth_evm::{BlockExecutorFactory, EvmEnv, EvmEnvFor, database::StateProviderDatabase};
use reth_metrics::Metrics;
use reth_storage_api::{
    EvmStateProvider, EvmStateProviderBox, StateProvider as _, StateProviderFactory,
};
use reth_tasks::{TaskExecutor, WorkerStatefulPool};
use reth_transaction_pool::{
    BestTransactions, PoolTransaction, error::InvalidPoolTransactionError,
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::PaymentSlots;
use tempo_evm::{ExpiringNonceReplay, StorageActionReplay, TempoEvmConfig, evm::TempoEvm};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS, TIP_FEE_MANAGER_ADDRESS, TIP403_REGISTRY_ADDRESS,
    nonce::NonceManager,
    storage::{StorableType, StorageKey},
    tip_fee_manager::TipFeeManager,
    tip20::{rewards::UserRewardInfo, tip20_slots},
    tip403_registry::tip403_registry_slots,
};
use tempo_transaction_pool::{
    AASequenceId, StateAwarePoolTransaction, best::BestTransaction,
    transaction::TempoPooledTransaction,
};
use tracing::{instrument, trace};

/// Provider that fills the shared execution cache on misses.
type PrefetchStateProvider = CachedStateProvider<EvmStateProviderBox>;

/// Prewarming orchestrator that consumes source [`BestTransactions`] with bounded
/// lookahead, prewarms buffered transactions in parallel, and produces a new
/// [`BestTransactions`] iterator with the source order and invalidations triggered
/// by [`Self::mark_invalid`] preserved.
pub(crate) struct BestTransactionsPrewarming {
    transactions_rx: Receiver<Option<PrewarmedTransaction>>,
    commands_tx: Sender<BestTransactionsCommand>,
    stop: Arc<AtomicBool>,
    /// Lanes passed to [`BestTransactions::mark_invalid`]. Buffered transactions on them are
    /// skipped in [`Iterator::next`] instead of re-scanning the buffer on every invalidation.
    invalidated: InvalidatedLanes,
}

impl BestTransactionsPrewarming {
    /// Spawns prewarming for `best_txs` and returns a new [`BestTransactions`] iterator.
    pub(crate) fn new<Txs, Provider>(
        prewarm: PrewarmingExecutionContext<Provider>,
        best_txs: Txs,
    ) -> Self
    where
        Txs: BestTransactions<Item = BestTransaction> + 'static,
        Provider: StateProviderFactory + Clone + 'static,
    {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let this = Self {
            transactions_rx,
            commands_tx: commands_tx.clone(),
            stop: prewarm.stop.clone(),
            invalidated: InvalidatedLanes::default(),
        };

        let prewarm_executor = prewarm.executor();
        prewarm
            .executor()
            .spawn_blocking_named("builder-prewarm", move || {
                Self::start_prewarming(
                    prewarm_executor,
                    BestTransactionsPrewarmingContext {
                        best_txs,
                        transactions_tx,
                        commands_rx,
                        commands_tx,
                        prewarm,
                        next_expiring_nonce_offset: 0,
                    },
                );
            });

        this
    }

    /// Runs the coordinator side of prewarming for a payload build.
    ///
    /// See [`BestTransactionsPrewarming`] for details.
    fn start_prewarming<Txs, Provider>(
        executor: TaskExecutor,
        mut ctx: BestTransactionsPrewarmingContext<Txs, Provider>,
    ) where
        Txs: BestTransactions<Item = BestTransaction>,
        Provider: StateProviderFactory + Clone + 'static,
    {
        let stateful_pool = WorkerStatefulPool::new(executor.prewarming_pool().clone());
        let pool = &stateful_pool;

        pool.in_place_scope(|scope| {
            let prewarm = ctx.prewarm.clone();
            scope.spawn(move |_| {
                pool.init::<PrewarmWorker>(|_| prewarm.worker());
            });

            let advance = |ctx: &mut BestTransactionsPrewarmingContext<Txs, Provider>| {
                let Some(tx) = ctx.best_txs.next() else {
                    let _ = ctx.transactions_tx.send(None);
                    return;
                };
                let expiring_nonce_offset = if tx.transaction.is_expiring_nonce() {
                    let offset = ctx.next_expiring_nonce_offset;
                    ctx.next_expiring_nonce_offset += 1;
                    Some(offset)
                } else {
                    None
                };

                let parallel = ctx.prewarm.parallel;
                let prewarm = ctx.prewarm.clone();
                let commands_tx = ctx.commands_tx.clone();
                // Only parallel jobs send their result; in sequential mode the transaction is
                // forwarded below before its prewarm job runs.
                let transactions_tx = parallel.then(|| ctx.transactions_tx.clone());

                if !parallel {
                    let _ = ctx
                        .transactions_tx
                        .send(Some(PrewarmedTransaction::without_replay(tx.clone())));
                }

                scope.spawn(move |_| {
                    let tx = Self::prewarm_transaction(pool, prewarm, tx, expiring_nonce_offset);
                    if let Some(transactions_tx) = transactions_tx {
                        let _ = transactions_tx.send(Some(tx));
                    }
                    let _ = commands_tx.send(BestTransactionsCommand::Advance);
                });
            };

            // Fill the initial batch of transactions to execute and prewarm.
            //
            // We schedule 2x the number of threads to make sure that workers are never idle.
            for _ in 0..pool.current_num_threads() * 2 {
                advance(&mut ctx);
            }

            while let Ok(command) = ctx.commands_rx.recv() {
                match command {
                    BestTransactionsCommand::Advance => {
                        advance(&mut ctx);
                    }
                    BestTransactionsCommand::Invalid(invalid) => {
                        ctx.best_txs.mark_invalid(&invalid.tx, invalid.kind);
                    }
                    BestTransactionsCommand::NoUpdates => {
                        ctx.best_txs.no_updates();
                    }
                    BestTransactionsCommand::SkipBlobs(skip_blobs) => {
                        ctx.best_txs.set_skip_blobs(skip_blobs);
                    }
                    BestTransactionsCommand::Stop { drain_rx } => {
                        ctx.prewarm.stop();
                        drop(drain_rx);
                        return;
                    }
                }
            }
        });
    }

    /// Prewarms a transaction on top of the latest state, by reading the state it touches into
    /// the shared execution cache when its shape is known (see [`prefetch_payment`]), and by
    /// executing it otherwise.
    ///
    /// If [`PrewarmingExecutionContext::parallel`] is enabled and prewarming was successful,
    /// a [`PrewarmedTransaction`] with populated replay data is returned.
    #[instrument(level = "trace", skip_all, fields(parallel = prewarm.parallel, tx_hash = ?tx.hash()))]
    fn prewarm_transaction<Provider>(
        pool: &WorkerStatefulPool,
        prewarm: PrewarmingExecutionContext<Provider>,
        tx: BestTransaction,
        expiring_nonce_offset: Option<usize>,
    ) -> PrewarmedTransaction
    where
        Provider: StateProviderFactory + Clone + 'static,
    {
        if prewarm.parallel && !is_parallel_candidate(&tx) {
            return PrewarmedTransaction::without_replay(tx);
        }

        let replay = pool.get_or_init(
            || prewarm.worker(),
            |worker: &mut PrewarmWorker| {
                if prewarm.is_stopped() {
                    return None;
                }

                if let Some(state) = &worker.prefetch {
                    match prefetch_payment(
                        state,
                        &tx.transaction,
                        prewarm.evm_env.spec,
                        expiring_nonce_offset,
                    ) {
                        Ok(true) => {
                            prewarm.metrics.prefetched_transactions.increment(1);
                            return None;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            trace!(
                                target: "payload_builder",
                                %err,
                                "Failed to prewarm transaction by prefetching"
                            );
                            return None;
                        }
                    }
                }

                if worker.evm.is_none() {
                    worker.evm = prewarm.evm_for_ctx();
                }
                let evm = worker.evm.as_mut()?;
                prewarm.metrics.executed_transactions.increment(1);

                let mut tx_env = tx.transaction.clone_tx_env();
                tx_env.set_expiring_nonce_idx(expiring_nonce_offset);
                let tx_env = Recovered::new_unchecked(tx_env, tx.transaction.sender());

                let result = match evm.transact(&tx_env).map(|executed| executed.detach()) {
                    Ok(executed) => executed,
                    Err(err) => {
                        // Discard actions recorded by the failed transaction before reusing this worker.
                        evm.ext().actions.clear();
                        trace!(
                            target: "payload_builder",
                            %err,
                            "Failed to prewarm transaction by execution"
                        );

                        return None;
                    }
                };

                trace!(target: "payload_builder", "Prewarmed transaction");

                if !prewarm.parallel {
                    return None;
                }

                let actions = evm.ext().actions.take_replay()?;
                let expiring_nonce = tx
                    .transaction
                    .is_expiring_nonce()
                    .then(|| {
                        let valid_before = tx.transaction.inner().as_aa()?.tx().valid_before?.get();
                        Some(ExpiringNonceReplay {
                            hash: tx.transaction.expiring_nonce_hash()?,
                            valid_before,
                        })
                    })
                    .flatten();

                trace!(
                    target: "payload_builder",
                    actions = actions.len(),
                    expiring_nonce = expiring_nonce.is_some(),
                    "Generated replay for transaction"
                );

                let spec = evm.config_spec_id();
                match StorageActionReplay::new(result, actions, expiring_nonce, spec) {
                    Ok(replay) => Some(Box::new(replay)),
                    Err(err) => {
                        trace!(
                            target: "payload_builder",
                            %err,
                            "Failed to generate replay for transaction"
                        );
                        None
                    }
                }
            },
        );

        PrewarmedTransaction { tx, replay }
    }

    /// Returns the next already-received transaction that is not on an invalidated lane.
    fn next_buffered(&mut self) -> Option<PrewarmedTransaction> {
        let invalidated = &self.invalidated;
        self.transactions_rx
            .try_iter()
            .flatten()
            .find(|tx| !invalidated.contains(&tx.tx))
    }
}

impl Drop for BestTransactionsPrewarming {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Move buffered transaction cleanup to the prewarm coordinator instead of this builder thread.
        let (_drain_tx, replacement_rx) = mpsc::channel();
        let drain_rx = core::mem::replace(&mut self.transactions_rx, replacement_rx);
        let _ = self
            .commands_tx
            .send(BestTransactionsCommand::Stop { drain_rx });
    }
}

impl Iterator for BestTransactionsPrewarming {
    type Item = PrewarmedTransaction;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // Empty replies describe earlier source polls. Drain them before deciding
            // whether a ready transaction exists, preserving the order of actual txs.
            if let Some(tx) = self.next_buffered() {
                return Some(tx);
            }
            self.commands_tx
                .send(BestTransactionsCommand::Advance)
                .ok()?;
            // An eager advance can also reply empty while this receive is waiting.
            // Check for buffered transactions before reporting empty to the builder,
            // but do not wait for more replies: it must still check its build budget.
            match self.transactions_rx.recv().ok()? {
                // The source yielded a transaction on an invalidated lane before it saw the
                // invalidation; poll again for one the builder can use.
                Some(tx) if self.invalidated.contains(&tx.tx) => continue,
                Some(tx) => return Some(tx),
                None => return self.next_buffered(),
            }
        }
    }
}

impl BestTransactions for BestTransactionsPrewarming {
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        let invalid = InvalidTransaction {
            tx: transaction.tx.clone(),
            kind,
        };
        // Expiring nonces have no dependent transactions to remove from the buffer.
        if !transaction.tx.transaction.is_expiring_nonce() {
            self.invalidated.insert(&transaction.tx);
        }
        let _ = self
            .commands_tx
            .send(BestTransactionsCommand::Invalid(invalid));
    }

    fn no_updates(&mut self) {
        let _ = self.commands_tx.send(BestTransactionsCommand::NoUpdates);
    }

    fn set_skip_blobs(&mut self, skip_blobs: bool) {
        let _ = self
            .commands_tx
            .send(BestTransactionsCommand::SkipBlobs(skip_blobs));
    }
}

/// Context for prewarming best transactions for a payload build.
struct BestTransactionsPrewarmingContext<Txs, Provider> {
    best_txs: Txs,
    transactions_tx: Sender<Option<PrewarmedTransaction>>,
    commands_tx: Sender<BestTransactionsCommand>,
    commands_rx: Receiver<BestTransactionsCommand>,
    prewarm: PrewarmingExecutionContext<Provider>,
    next_expiring_nonce_offset: usize,
}

/// Prewarmed transaction returned from [`BestTransactionsPrewarming`] iterator.
#[derive(Debug)]
pub(crate) struct PrewarmedTransaction {
    pub(crate) tx: BestTransaction,
    pub(crate) replay: Option<Box<StorageActionReplay>>,
}

impl PrewarmedTransaction {
    pub(crate) fn without_replay(tx: BestTransaction) -> Self {
        Self { tx, replay: None }
    }
}

impl StateAwarePoolTransaction for PrewarmedTransaction {
    fn best_transaction(&self) -> &BestTransaction {
        &self.tx
    }
}

/// Context needed to prewarm transaction storage independently of the real builder.
#[derive(Clone)]
pub(crate) struct PrewarmingExecutionContext<Provider> {
    provider: Provider,
    executor: TaskExecutor,
    parent_hash: B256,
    cache: Option<SavedCache>,
    evm_env: EvmEnvFor<TempoEvmConfig>,
    evm_config: TempoEvmConfig,
    stop: Arc<AtomicBool>,
    parallel: bool,
    /// Prewarm every transaction by executing it, instead of prefetching the state of known
    /// transaction shapes.
    full_prewarming: bool,
    metrics: PrewarmMetrics,
}

impl<Provider> PrewarmingExecutionContext<Provider>
where
    Provider: StateProviderFactory + Clone + 'static,
{
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the payload builder's prewarming configuration"
    )]
    pub(crate) fn new(
        provider: Provider,
        executor: TaskExecutor,
        cache: Option<SavedCache>,
        parent_hash: B256,
        evm_env: EvmEnvFor<TempoEvmConfig>,
        evm_config: TempoEvmConfig,
        parallel: bool,
        full_prewarming: bool,
    ) -> Self {
        Self {
            provider,
            executor,
            parent_hash,
            cache,
            evm_env,
            evm_config,
            stop: Arc::new(AtomicBool::new(false)),
            parallel,
            full_prewarming,
            metrics: PrewarmMetrics::default(),
        }
    }

    /// Creates a worker's prewarming state. Prefetching needs the shared execution cache and is
    /// off in parallel mode, whose replays come from execution.
    fn worker(&self) -> PrewarmWorker {
        let prefetch = (!self.parallel && !self.full_prewarming)
            .then_some(self.cache.as_ref())
            .flatten()
            .and_then(|cache| {
                Some(CachedStateProvider::new_prewarm(
                    self.state_provider()?,
                    cache.cache().clone(),
                ))
            });
        let evm = if prefetch.is_some() {
            None
        } else {
            self.evm_for_ctx()
        };
        PrewarmWorker { prefetch, evm }
    }

    fn state_provider(&self) -> Option<EvmStateProviderBox> {
        match self.provider.state_by_block_hash(self.parent_hash) {
            Ok(provider) => Some(Box::new(provider.into_evm_state_provider())),
            Err(err) => {
                trace!(
                    target: "payload_builder",
                    %err,
                    parent_hash = ?self.parent_hash,
                    "failed to build state provider for transaction prewarming"
                );
                None
            }
        }
    }

    pub(crate) fn evm_for_ctx(&self) -> Option<TempoEvm<'static>> {
        let mut state_provider = self.state_provider()?;

        if let Some(cache) = &self.cache {
            state_provider = Box::new(CachedStateProvider::new_prewarm(
                state_provider,
                cache.cache().clone(),
            ));
        }

        let state_provider = StateProviderDatabase::new(state_provider);

        let mut evm_env = self.evm_env.clone();

        if !self.parallel {
            evm_env = evm_env
                .with_nonce_check_disabled()
                .with_balance_check_disabled();
        }

        let mut evm = self.evm_config.evm_with_database(state_provider, evm_env);

        // Record storage actions for future replay
        if self.parallel {
            self.evm_config.record_storage_actions(&mut evm);
        }

        Some(evm)
    }

    pub(crate) fn executor(&self) -> TaskExecutor {
        self.executor.clone()
    }
}

impl<Provider> PrewarmingExecutionContext<Provider> {
    pub(crate) fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    pub(crate) fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Prewarming state of one worker thread, created once per payload build.
struct PrewarmWorker {
    /// Provider for prefetching, `None` when prefetching is off.
    prefetch: Option<PrefetchStateProvider>,
    /// EVM for prewarming by execution, created on first use when prefetching is on.
    evm: Option<TempoEvm<'static>>,
}

/// Prewarming metrics.
#[derive(Metrics, Clone)]
#[metrics(scope = "payload_builder.prewarm")]
struct PrewarmMetrics {
    /// Transactions prewarmed by prefetching their state.
    prefetched_transactions: Counter,
    /// Transactions prewarmed by execution.
    executed_transactions: Counter,
}

/// Command sent by [`BestTransactionsPrewarming`] consumer.
#[derive(Debug)]
enum BestTransactionsCommand {
    Advance,
    Invalid(InvalidTransaction),
    NoUpdates,
    SkipBlobs(bool),
    Stop {
        /// Receiver moved out of the builder thread so queued transactions drain on the coordinator.
        drain_rx: Receiver<Option<PrewarmedTransaction>>,
    },
}

/// Invalid transaction encountered during execution.
#[derive(Debug)]
struct InvalidTransaction {
    tx: BestTransaction,
    kind: InvalidPoolTransactionError,
}

/// Nonce lanes invalidated during a payload build.
///
/// Invalidating a transaction blocks every later transaction of its `(sender, nonce_key)` lane.
/// A sender's non-AA transactions share the lane of nonce key 0.
#[derive(Debug, Default)]
struct InvalidatedLanes {
    sequences: HashSet<AASequenceId>,
}

impl InvalidatedLanes {
    fn insert(&mut self, invalid: &BestTransaction) {
        self.sequences
            .insert(*invalid.transaction.lane_transaction_id().seq_id());
    }

    fn contains(&self, candidate: &BestTransaction) -> bool {
        self.sequences
            .contains(candidate.transaction.lane_transaction_id().seq_id())
    }
}

/// Reads the state a TIP-20 payment touches into the shared execution cache, without executing
/// it: the sender and fee payer accounts, its nonce slots, the fee payer's fee token balance and
/// preference, and each call's token account, balances, allowance and recipient receive policy,
/// with the parties' reward accounting before T8.
/// Contract-wide slots (token configuration, fee AMM, nonce ring pointer) are read by every
/// transaction and stay cached.
///
/// For an expiring nonce, `expiring_nonce_offset` is the transaction's position among the
/// expiring nonce transactions of the build, which selects the ring entry it will evict.
///
/// Returns `false` without reading anything when a call is not a TIP-20 payment or a signature
/// or authorization brings state this does not cover (keychain keys, key and EIP-7702
/// authorizations); the transaction is then prewarmed by execution.
fn prefetch_payment(
    state: &impl EvmStateProvider,
    tx: &TempoPooledTransaction,
    spec: TempoHardfork,
    expiring_nonce_offset: Option<usize>,
) -> ProviderResult<bool> {
    let envelope = tx.inner();
    // TIP-1045 payments carry no access list or EIP-7702 authorization list.
    if !tx.is_payment_v3()
        || envelope.as_aa().is_some_and(|aa| {
            aa.signature().is_keychain()
                || aa.tx().key_authorization.is_some()
                || !aa.tx().tempo_authorization_list.is_empty()
        })
        || !envelope
            .calls()
            .all(|(kind, input)| kind.is_call() && PaymentSlots::classify(input).is_some())
    {
        return Ok(false);
    }
    let Ok(fee_payer) = tx.fee_payer() else {
        return Ok(false);
    };
    let sender = tx.sender();
    let read = |address: Address, slot: U256| state.storage(address, B256::from(slot));
    // Before T8, fee collection and transfers settle the TIP-20 rewards of both parties.
    let read_reward_info = |token: Address, holder: Address| -> ProviderResult<()> {
        if spec.is_t8() {
            return Ok(());
        }
        let info = holder.mapping_slot(tip20_slots::USER_REWARD_INFO);
        for offset in 0..UserRewardInfo::SLOTS {
            read(token, info + U256::from(offset))?;
        }
        Ok(())
    };

    state.basic_account(&sender)?;
    if fee_payer != sender {
        state.basic_account(&fee_payer)?;
    }

    let nonces = NonceManager::new();
    if tx.is_expiring_nonce()
        && let Some(seen) = tx.expiring_nonce_slot()
    {
        read(NONCE_PRECOMPILE_ADDRESS, seen)?;
        let pointer = read(
            NONCE_PRECOMPILE_ADDRESS,
            nonces.expiring_nonce_ring_ptr.slot(),
        )?
        .unwrap_or_default()
        .saturating_to::<u32>();
        // Same index as the handler's `apply_nonce`, which then reads `seen[ring[index]]` to
        // evict the entry it overwrites.
        let offset = expiring_nonce_offset.unwrap_or_default() as u32;
        let index = pointer.wrapping_add(offset) % spec.expiring_nonce_set_capacity();
        let evicted = read(
            NONCE_PRECOMPILE_ADDRESS,
            nonces.expiring_nonce_ring[index].slot(),
        )?;
        if let Some(evicted) = evicted.filter(|hash| !hash.is_zero()) {
            read(
                NONCE_PRECOMPILE_ADDRESS,
                nonces.expiring_nonce_seen[B256::from(evicted)].slot(),
            )?;
        }
    } else if tx.nonce_key_ref().is_some_and(|key| !key.is_zero())
        && let Some(slot) = tx.nonce_key_slot()
    {
        read(NONCE_PRECOMPILE_ADDRESS, slot)?;
    }

    if envelope.fee_token().is_none() {
        read(
            TIP_FEE_MANAGER_ADDRESS,
            TipFeeManager::new().user_tokens[fee_payer].slot(),
        )?;
    }
    if let Some((fee_token, slot)) = tx.fee_balance_slot() {
        read(fee_token, slot)?;
        read_reward_info(fee_token, fee_payer)?;
    }

    for (kind, input) in envelope.calls() {
        let (Some(&token), Some(payment)) = (kind.to(), PaymentSlots::classify(input)) else {
            continue;
        };
        state.basic_account(&token)?;
        if payment.from().is_none() {
            read(token, sender.mapping_slot(tip20_slots::BALANCES))?;
            read_reward_info(token, sender)?;
        }
        for &addr in payment.addresses() {
            read(token, addr.mapping_slot(tip20_slots::BALANCES))?;
            read_reward_info(token, addr)?;
        }
        if let Some(to) = payment.to() {
            read(
                TIP403_REGISTRY_ADDRESS,
                to.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES),
            )?;
        }
        if let Some(from) = payment.from() {
            let owner_slot = from.mapping_slot(tip20_slots::ALLOWANCES);
            read(token, sender.mapping_slot(owner_slot))?;
        }
    }

    Ok(true)
}

/// Returns true if the transaction is a candidate for parallel prewarming.
fn is_parallel_candidate(tx: &BestTransaction) -> bool {
    // Payment lane transactions
    // TODO: switch to `is_payment_v3` after T15 is active.
    tx.transaction.is_payment_v2()
        // 2D or expiring nonces, no protocol nonces
        && tx
            .transaction
            .nonce_key_ref()
            .is_some_and(|nonce_key| !nonce_key.is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{BlockHeader, Header, SignableTransaction, TxLegacy};
    use alloy_primitives::{Address, Bytes, Signature, TxKind, U256};
    use reth_evm::{ConfigureEvm, NextBlockEnvAttributes};
    use reth_primitives_traits::{
        Account, Bytecode, Recovered, SealedHeader, transaction::error::InvalidTransactionError,
    };
    use reth_storage_api::noop::NoopProvider;
    use reth_tasks::WorkerPool;
    use reth_transaction_pool::{
        TransactionOrigin, ValidPoolTransaction, identifier::TransactionId,
    };
    use std::{
        collections::{HashSet, VecDeque},
        num::NonZeroU64,
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant},
    };
    use tempo_chainspec::TempoChainSpec;
    use tempo_evm::{TempoEvmConfig, TempoNextBlockEnvAttributes};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        storage::{StorageCtx, StorageKey, actions::StorageAction},
        tip20::{ITIP20, TIP20Token, tip20_slots},
    };
    use tempo_primitives::{
        TempoHeader, TempoPrimitives, TempoTransaction, TempoTxEnvelope, transaction::Call,
    };
    use tempo_transaction_pool::transaction::TempoPooledTransaction;
    use test_case::test_case;

    #[derive(Debug, Default)]
    struct TestLog {
        yielded: usize,
        empty_polls: usize,
        invalid: usize,
        no_updates: usize,
        skip_blobs: Vec<bool>,
    }

    struct TestBestTransactions {
        txs: VecDeque<BestTransaction>,
        log: Arc<Mutex<TestLog>>,
    }

    impl TestBestTransactions {
        fn new(txs: Vec<BestTransaction>, log: Arc<Mutex<TestLog>>) -> Self {
            Self {
                txs: txs.into(),
                log,
            }
        }
    }

    impl Iterator for TestBestTransactions {
        type Item = BestTransaction;

        fn next(&mut self) -> Option<Self::Item> {
            let tx = self.txs.pop_front();
            {
                let mut log = self.log.lock().unwrap();
                if tx.is_some() {
                    log.yielded += 1;
                } else {
                    log.empty_polls += 1;
                }
            }
            if tx.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
            tx
        }
    }

    impl BestTransactions for TestBestTransactions {
        fn mark_invalid(&mut self, transaction: &Self::Item, _kind: InvalidPoolTransactionError) {
            self.log.lock().unwrap().invalid += 1;
            if !transaction.transaction.is_expiring_nonce() {
                let mut invalidated = InvalidatedLanes::default();
                invalidated.insert(transaction);
                self.txs.retain(|tx| !invalidated.contains(tx));
            }
        }

        fn no_updates(&mut self) {
            self.log.lock().unwrap().no_updates += 1;
        }

        fn set_skip_blobs(&mut self, skip_blobs: bool) {
            self.log.lock().unwrap().skip_blobs.push(skip_blobs);
        }
    }

    fn test_tx(sender: Address, nonce: u64) -> BestTransaction {
        test_tx_with_gas_limit(sender, nonce, 21_000)
    }

    fn test_tx_with_gas_limit(sender: Address, nonce: u64, gas_limit: u64) -> BestTransaction {
        let tx = TxLegacy {
            chain_id: Some(42431),
            nonce,
            gas_price: 20_000_000_000,
            gas_limit,
            to: TxKind::Call(Address::random()),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let envelope = TempoTxEnvelope::Legacy(tx.into_signed(Signature::test_signature()));
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));
        Arc::new(ValidPoolTransaction {
            transaction_id: TransactionId::new(0u64.into(), nonce),
            transaction: pooled,
            propagate: true,
            timestamp: Instant::now(),
            origin: TransactionOrigin::External,
            authority_ids: None,
        })
    }

    fn test_payment_tx(sender: Address, gas_limit: u64) -> BestTransaction {
        test_payment_tx_with_nonce_key(sender, gas_limit, U256::ONE)
    }

    fn test_payment_tx_with_nonce_key(
        sender: Address,
        gas_limit: u64,
        nonce_key: U256,
    ) -> BestTransaction {
        let mut token = [0u8; 20];
        token[..2].copy_from_slice(&[0x20, 0xc0]);
        let token = Address::from(token);

        // transfer(address,uint256) with a zero recipient and amount.
        let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
        input.resize(4 + 32 + 32, 0);
        let tx = TempoTransaction {
            chain_id: 42431,
            fee_token: Some(token),
            gas_limit,
            calls: vec![Call::new(token, input)],
            nonce_key,
            valid_before: (nonce_key == U256::MAX).then_some(NonZeroU64::new(100).unwrap()),
            ..Default::default()
        };
        let envelope = TempoTxEnvelope::AA(tx.into_signed(Signature::test_signature().into()));
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));
        Arc::new(ValidPoolTransaction {
            transaction_id: TransactionId::new(0u64.into(), 0),
            transaction: pooled,
            propagate: true,
            timestamp: Instant::now(),
            origin: TransactionOrigin::External,
            authority_ids: None,
        })
    }

    /// A TIP-20 `transfer` of 100 pathUSD paying fees in pathUSD.
    fn test_transfer(sender: Address, recipient: Address, nonce_key: U256) -> BestTransaction {
        let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
        input.extend_from_slice(&recipient.into_word().0);
        input.extend_from_slice(B256::with_last_byte(100).as_slice());
        let tx = TempoTransaction {
            chain_id: 42431,
            fee_token: Some(PATH_USD_ADDRESS),
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(PATH_USD_ADDRESS, input)],
            nonce_key,
            valid_before: (nonce_key == U256::MAX).then_some(NonZeroU64::new(10).unwrap()),
            ..Default::default()
        };
        let envelope = TempoTxEnvelope::AA(tx.into_signed(Signature::test_signature().into()));
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));
        Arc::new(ValidPoolTransaction {
            transaction_id: TransactionId::new(0u64.into(), 0),
            transaction: pooled,
            propagate: true,
            timestamp: Instant::now(),
            origin: TransactionOrigin::External,
            authority_ids: None,
        })
    }

    /// Accounts and storage slots read from a [`RecordingState`].
    #[derive(Debug, Default)]
    struct Reads {
        accounts: HashSet<Address>,
        storage: HashSet<(Address, B256)>,
    }

    /// Empty state that records every read.
    #[derive(Clone, Default)]
    struct RecordingState(Arc<Mutex<Reads>>);

    impl RecordingState {
        fn take(&self) -> Reads {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl EvmStateProvider for RecordingState {
        fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
            self.0.lock().unwrap().accounts.insert(*address);
            Ok(None)
        }

        fn block_hash(&self, _number: u64) -> ProviderResult<Option<B256>> {
            Ok(None)
        }

        fn bytecode_by_hash(&self, _code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
            Ok(None)
        }

        fn storage(&self, account: Address, storage_key: B256) -> ProviderResult<Option<U256>> {
            self.0
                .lock()
                .unwrap()
                .storage
                .insert((account, storage_key));
            Ok(None)
        }
    }

    struct TestPrewarming {
        prewarming: Option<BestTransactionsPrewarming>,
        executor: TaskExecutor,
    }

    impl Drop for TestPrewarming {
        fn drop(&mut self) {
            drop(self.prewarming.take());
            self.executor
                .spawn_blocking_named("builder-prewarm", || {})
                .get();
        }
    }

    impl std::ops::Deref for TestPrewarming {
        type Target = BestTransactionsPrewarming;

        fn deref(&self) -> &Self::Target {
            self.prewarming.as_ref().expect("prewarming exists")
        }
    }

    impl std::ops::DerefMut for TestPrewarming {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.prewarming.as_mut().expect("prewarming exists")
        }
    }

    fn prewarming(txs: Vec<BestTransaction>, log: Arc<Mutex<TestLog>>) -> TestPrewarming {
        let executor = TaskExecutor::test();
        prewarming_with_executor(executor, txs, log)
    }

    fn prewarming_with_executor(
        executor: TaskExecutor,
        txs: Vec<BestTransaction>,
        log: Arc<Mutex<TestLog>>,
    ) -> TestPrewarming {
        let context = prewarming_context(executor.clone(), false);
        let prewarming =
            BestTransactionsPrewarming::new(context, TestBestTransactions::new(txs, log));
        TestPrewarming {
            prewarming: Some(prewarming),
            executor,
        }
    }

    fn prewarming_context(
        executor: TaskExecutor,
        parallel: bool,
    ) -> PrewarmingExecutionContext<NoopProvider<TempoChainSpec, TempoPrimitives>> {
        let evm_config = TempoEvmConfig::moderato();
        let provider =
            NoopProvider::<TempoChainSpec, TempoPrimitives>::new(evm_config.chain_spec().clone());
        let parent_header = SealedHeader::seal_slow(TempoHeader {
            inner: Header {
                number: 0,
                timestamp: 1,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1),
                ..Default::default()
            },
            general_gas_limit: 30_000_000,
            timestamp_millis_part: 0,
            shared_gas_limit: 0,
            ..Default::default()
        });
        let attributes = TempoNextBlockEnvAttributes {
            inner: NextBlockEnvAttributes {
                timestamp: 2,
                suggested_fee_recipient: Address::ZERO,
                prev_randao: B256::ZERO,
                gas_limit: parent_header.gas_limit(),
                parent_beacon_block_root: None,
                withdrawals: None,
                extra_data: Default::default(),
                slot_number: None,
            },
            general_gas_limit: 30_000_000,
            shared_gas_limit: 0,
            timestamp_millis_part: 0,
            consensus_context: None,
        };
        let evm_env = evm_config
            .next_evm_env(&parent_header, &attributes)
            .expect("test next block env");
        PrewarmingExecutionContext {
            provider,
            executor,
            parent_hash: parent_header.hash(),
            cache: None,
            evm_env,
            evm_config,
            stop: Arc::default(),
            parallel,
            full_prewarming: false,
            metrics: PrewarmMetrics::default(),
        }
    }

    #[test]
    fn parallel_prewarming_preserves_custom_precompiles_builder() {
        static BUILDER_STATES: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let factory = tempo_evm::TempoEvmFactory::new_with_precompiles(|env, ext| {
            BUILDER_STATES.fetch_or(
                if ext.actions.is_enabled() { 2 } else { 1 },
                Ordering::Relaxed,
            );
            Box::new(tempo_precompiles::TempoPrecompiles::new(
                env.spec,
                ext.actions.clone(),
                ext.non_creditable_slots.clone(),
            ))
        });
        let mut context = prewarming_context(TaskExecutor::test(), true);
        context.evm_config = context.evm_config.with_evm_factory(factory);
        let evm = context.evm_for_ctx().expect("prewarming EVM");
        assert!(evm.ext().actions.is_enabled());
        assert_eq!(BUILDER_STATES.load(Ordering::Relaxed), 3);
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(condition(), "condition did not become true before timeout");
    }

    #[test]
    fn source_ordering_is_unchanged_when_prewarming_is_enabled() {
        let sender = Address::random();
        let txs = vec![test_tx(sender, 0), test_tx(sender, 1), test_tx(sender, 2)];
        let expected = txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>();
        let log = Arc::new(Mutex::new(TestLog::default()));

        let mut prewarming = prewarming(txs, log);
        let actual = (0..expected.len())
            .map(|_| *prewarming.next().expect("transaction").tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(actual, expected);
    }

    #[test]
    fn prewarming_eagerly_drains_source_iterator() {
        let sender = Address::random();
        let executor = TaskExecutor::test();
        let txs = (0..executor.prewarming_pool().current_num_threads() * 2 + 4)
            .map(|nonce| test_tx(sender, nonce as u64))
            .collect::<Vec<_>>();
        let expected = txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>();
        let log = Arc::new(Mutex::new(TestLog::default()));

        let mut prewarming = prewarming_with_executor(executor, txs, log.clone());
        wait_until(|| log.lock().unwrap().yielded == expected.len());

        let actual = (0..expected.len())
            .map(|_| *prewarming.next().expect("transaction").tx.hash())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn empty_source_is_polled_for_eager_advances_and_each_consumer_advance() {
        let executor = TaskExecutor::test();
        let eager_advances = executor.prewarming_pool().current_num_threads() * 2;
        let log = Arc::new(Mutex::new(TestLog::default()));
        let mut prewarming = prewarming_with_executor(executor, Vec::new(), log.clone());

        wait_until(|| log.lock().unwrap().empty_polls == eager_advances);

        assert!(prewarming.next().is_none());
        wait_until(|| log.lock().unwrap().empty_polls == eager_advances + 1);

        assert!(prewarming.next().is_none());
        wait_until(|| log.lock().unwrap().empty_polls == eager_advances + 2);
    }

    #[test]
    fn stale_empty_replies_do_not_hide_buffered_transactions() {
        for empty_replies in [2, 32] {
            let (transactions_tx, transactions_rx) = mpsc::channel();
            let (commands_tx, commands_rx) = mpsc::channel();
            let sender = Address::random();
            let first = test_tx(sender, 0);
            let second = test_tx(sender, 1);
            for _ in 0..empty_replies {
                transactions_tx.send(None).unwrap();
            }
            for tx in [&first, &second] {
                transactions_tx
                    .send(Some(PrewarmedTransaction::without_replay(tx.clone())))
                    .unwrap();
            }
            let mut prewarming = BestTransactionsPrewarming {
                transactions_rx,
                commands_tx,
                stop: Arc::default(),
                invalidated: InvalidatedLanes::default(),
            };

            assert_eq!(prewarming.next().unwrap().tx.hash(), first.hash());
            assert_eq!(prewarming.next().unwrap().tx.hash(), second.hash());
            assert!(matches!(
                commands_rx.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
        }
    }

    #[test]
    fn stale_empty_replies_do_not_hide_a_fresh_advance() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        for _ in 0..32 {
            transactions_tx.send(None).unwrap();
        }
        let tx = test_tx(Address::random(), 0);
        let expected = *tx.hash();
        let coordinator = thread::spawn(move || {
            assert!(matches!(
                commands_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
                BestTransactionsCommand::Advance
            ));
            transactions_tx
                .send(Some(PrewarmedTransaction::without_replay(tx)))
                .unwrap();
        });
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };

        let next = prewarming.next();
        coordinator.join().unwrap();
        assert_eq!(*next.expect("fresh transaction").tx.hash(), expected);
    }

    #[test]
    fn empty_advance_returns_none_and_can_resume_on_a_later_poll() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let tx = test_tx(Address::random(), 0);
        let expected = *tx.hash();
        let coordinator = thread::spawn(move || {
            for reply in [None, Some(PrewarmedTransaction::without_replay(tx))] {
                assert!(matches!(
                    commands_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
                    BestTransactionsCommand::Advance
                ));
                transactions_tx.send(reply).unwrap();
            }
        });
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };

        assert!(prewarming.next().is_none());
        assert_eq!(
            *prewarming.next().expect("later transaction").tx.hash(),
            expected
        );
        coordinator.join().unwrap();
        assert!(prewarming.next().is_none());
    }

    #[test]
    fn buffered_transactions_survive_empty_replies_and_coordinator_disconnect() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let tx = test_tx(Address::random(), 0);
        let expected = *tx.hash();
        transactions_tx.send(None).unwrap();
        transactions_tx
            .send(Some(PrewarmedTransaction::without_replay(tx)))
            .unwrap();
        drop(transactions_tx);
        drop(commands_rx);
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };

        assert_eq!(
            *prewarming.next().expect("buffered transaction").tx.hash(),
            expected
        );
        assert!(prewarming.next().is_none());
    }

    #[test]
    fn mark_invalid_filters_already_buffered_invalidated_transactions() {
        let sender = Address::random();
        let mut sender_nonces = 0..;
        let tx1 = test_tx(sender, sender_nonces.next().expect("first nonce"));
        let tx2 = test_tx(sender, sender_nonces.next().expect("second nonce"));
        let tx3 = test_tx(
            Address::random(),
            sender_nonces.next().expect("third nonce"),
        );
        let log = Arc::new(Mutex::new(TestLog::default()));

        let mut prewarming = prewarming(vec![tx1.clone(), tx2.clone(), tx3.clone()], log.clone());
        assert_eq!(
            prewarming.next().as_ref().map(|tx| tx.tx.hash()),
            Some(tx1.hash())
        );

        wait_until(|| log.lock().unwrap().yielded == 3);
        prewarming.mark_invalid(
            &PrewarmedTransaction::without_replay(tx1),
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );

        let next = prewarming.next().expect("non-invalidated transaction");
        assert_eq!(next.tx.hash(), tx3.hash());
        assert_ne!(next.tx.hash(), tx2.hash());
        wait_until(|| log.lock().unwrap().invalid == 1);
    }

    #[test]
    fn mark_invalid_does_not_wait_for_queued_prewarm_jobs() {
        let executor = TaskExecutor::test();

        // Occupy every prewarm worker so the jobs spawned for the transactions stay queued.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let pool = executor.prewarming_pool();
        for _ in 0..pool.current_num_threads() {
            let release_rx = release_rx.clone();
            pool.spawn(move || {
                let _ = release_rx.lock().unwrap().recv();
            });
        }

        let tx1 = test_tx(Address::random(), 0);
        let tx2 = test_tx(Address::random(), 0);
        let log = Arc::new(Mutex::new(TestLog::default()));
        let mut prewarming =
            prewarming_with_executor(executor, vec![tx1.clone(), tx2.clone()], log.clone());
        assert_eq!(
            prewarming.next().as_ref().map(|tx| tx.tx.hash()),
            Some(tx1.hash())
        );
        wait_until(|| log.lock().unwrap().yielded == 2);

        // Release the workers after a timeout so a regression fails instead of hanging.
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let watchdog = thread::spawn(move || {
            let timed_out = done_rx.recv_timeout(Duration::from_secs(5)).is_err();
            drop(release_tx);
            timed_out
        });

        prewarming.mark_invalid(
            &PrewarmedTransaction::without_replay(tx1),
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );
        let first = prewarming.next().map(|tx| *tx.tx.hash());
        // Answering this poll needs the coordinator, which must not be stuck in the drain.
        let second = prewarming.next().map(|tx| *tx.tx.hash());
        let _ = done_tx.send(());

        assert!(
            !watchdog.join().unwrap(),
            "invalidation waited for queued prewarm jobs"
        );
        assert_eq!(first, Some(*tx2.hash()));
        assert_eq!(second, None);
    }

    #[test]
    fn commands_are_forwarded_to_source_iterator() {
        let log = Arc::new(Mutex::new(TestLog::default()));
        let mut prewarming = prewarming(Vec::new(), log.clone());

        prewarming.no_updates();
        prewarming.set_skip_blobs(true);

        wait_until(|| {
            let log = log.lock().unwrap();
            log.no_updates == 1 && log.skip_blobs == vec![true]
        });
    }

    #[test]
    fn parallel_prewarm_records_native_transfer_balance_changes() {
        let mut context = prewarming_context(TaskExecutor::test(), true);
        context.evm_env.block.basefee = U256::ZERO;
        let mut evm = context.evm_for_ctx().expect("prewarm EVM");
        let sender = Address::repeat_byte(0x31);
        let recipient = Address::repeat_byte(0x32);
        StorageCtx::enter_evm_without_tip1060_accounting(&mut evm, || {
            let mut token = TIP20Token::from_address(PATH_USD_ADDRESS).unwrap();
            token
                .initialize(sender, "pathUSD", "pathUSD", "USD", Address::ZERO, sender)
                .unwrap();
            token.increment_balance(sender, U256::from(1000)).unwrap();
        });
        evm.state_mut().commit_transaction();
        evm.state_mut().clear_transaction_state();
        evm.ext().actions.clear();

        // transfer(address,uint256), matching a payment transaction eligible for replay.
        let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
        input.extend_from_slice(&recipient.into_word().0);
        input.extend_from_slice(B256::with_last_byte(100).as_slice());
        let tx = TempoTransaction {
            chain_id: 42431,
            fee_token: Some(PATH_USD_ADDRESS),
            gas_limit: 1_000_000,
            calls: vec![Call::new(PATH_USD_ADDRESS, input)],
            nonce_key: U256::ONE,
            ..Default::default()
        };
        let envelope = TempoTxEnvelope::AA(tx.into_signed(Signature::test_signature().into()));
        let tx = tempo_evm::TempoTxEnv::from(Recovered::new_unchecked(envelope, sender));
        let result = evm
            .transact(&Recovered::new_unchecked(tx, sender))
            .expect("transfer transaction")
            .commit();
        assert!(result.status, "native transfer failed: {result:?}");
        let actions = evm.ext().actions.take().expect("enabled recorder");
        let sender_slot = sender.mapping_slot(tip20_slots::BALANCES);
        let recipient_slot = recipient.mapping_slot(tip20_slots::BALANCES);
        assert!(actions.contains(&StorageAction::Sstore(
            PATH_USD_ADDRESS,
            sender_slot,
            U256::from(1000),
            U256::from(900),
        )));
        assert!(actions.contains(&StorageAction::Sstore(
            PATH_USD_ADDRESS,
            recipient_slot,
            U256::ZERO,
            U256::from(100),
        )));
        StorageCtx::enter_evm_without_tip1060_accounting(&mut evm, || {
            let token = TIP20Token::from_address(PATH_USD_ADDRESS).unwrap();
            assert_eq!(
                token
                    .balance_of(ITIP20::balanceOfCall { account: sender })
                    .unwrap(),
                U256::from(900)
            );
            assert_eq!(
                token
                    .balance_of(ITIP20::balanceOfCall { account: recipient })
                    .unwrap(),
                U256::from(100)
            );
        });
    }

    #[test]
    fn failed_prewarm_clears_actions_before_same_worker_is_reused() {
        let executor = TaskExecutor::test();
        let mut context = prewarming_context(executor, true);
        context.evm_env.block.basefee = U256::ZERO;

        let pool = WorkerStatefulPool::new(Arc::new(WorkerPool::new(1, "prewarm-actions-test")));
        pool.init::<PrewarmWorker>(|_| context.worker());

        pool.install_fn(|| {
            let failed_action =
                StorageAction::Sstore(Address::random(), U256::ONE, U256::from(2), U256::from(3));
            pool.get_or_init(
                || context.worker(),
                |worker: &mut PrewarmWorker| {
                    let evm = worker.evm.as_mut().expect("prewarm EVM");
                    // Model an action recorded before the failed execution returned an error.
                    assert_eq!(
                        evm.ext().actions.replace(vec![failed_action]),
                        Some(Vec::new())
                    );
                },
            );

            let sender = Address::random();
            let failed = BestTransactionsPrewarming::prewarm_transaction(
                &pool,
                context.clone(),
                test_payment_tx(sender, 0),
                None,
            );
            assert!(failed.replay.is_none());
            pool.get_or_init(
                || context.worker(),
                |worker: &mut PrewarmWorker| {
                    let evm = worker.evm.as_mut().expect("prewarm EVM");
                    assert_eq!(evm.ext().actions.take(), Some(Vec::new()));
                },
            );

            let successful = BestTransactionsPrewarming::prewarm_transaction(
                &pool,
                context,
                test_payment_tx(sender, 500_000),
                None,
            );
            let replay = successful.replay.expect("successful prewarm replay");
            assert!(!replay.actions.is_empty());
            assert!(!replay.actions.contains(&failed_action));
        });
    }

    #[test]
    fn unreplayable_actions_yield_no_replay_for_their_transaction_only() {
        let mut context = prewarming_context(TaskExecutor::test(), true);
        context.evm_env.block.basefee = U256::ZERO;

        let pool = WorkerStatefulPool::new(Arc::new(WorkerPool::new(1, "prewarm-replay-test")));
        pool.init::<PrewarmWorker>(|_| context.worker());

        pool.install_fn(|| {
            // Model a transaction whose precompile makes a nested call: none does yet.
            pool.get_or_init(
                || context.worker(),
                |worker: &mut PrewarmWorker| {
                    let evm = worker.evm.as_mut().expect("prewarm EVM");
                    evm.ext().actions.mark_unreplayable();
                },
            );

            // Only that transaction is left without a replay.
            for replayed in [false, true] {
                let prewarmed = BestTransactionsPrewarming::prewarm_transaction(
                    &pool,
                    context.clone(),
                    test_payment_tx(Address::random(), 500_000),
                    None,
                );
                assert_eq!(prewarmed.replay.is_some(), replayed);
            }
        });
    }

    #[test]
    fn mark_invalid_skips_buffered_transactions_on_invalidated_lanes() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let sender = Address::random();
        let other = Address::random();
        let invalid_regular = test_tx(sender, 0);
        let invalid_2d = test_payment_tx_with_nonce_key(sender, 500_000, U256::from(1));
        let buffered = [
            // Same sender as the invalid regular transaction.
            test_tx(sender, 1),
            // Same `(sender, nonce_key)` sequence as the invalid 2D transaction.
            test_payment_tx_with_nonce_key(sender, 500_000, U256::from(1)),
            // Other sequence of the same sender.
            test_payment_tx_with_nonce_key(sender, 500_000, U256::from(2)),
            test_tx(other, 0),
        ];
        for tx in &buffered {
            transactions_tx
                .send(Some(PrewarmedTransaction::without_replay(tx.clone())))
                .unwrap();
        }
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };

        for invalid in [&invalid_regular, &invalid_2d] {
            prewarming.mark_invalid(
                &PrewarmedTransaction::without_replay(invalid.clone()),
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
            );
            let BestTransactionsCommand::Invalid(forwarded) = commands_rx.try_recv().unwrap()
            else {
                panic!("invalidation must be forwarded to the source");
            };
            assert_eq!(forwarded.tx.hash(), invalid.hash());
        }

        assert_eq!(prewarming.next().unwrap().tx.hash(), buffered[2].hash());
        assert_eq!(prewarming.next().unwrap().tx.hash(), buffered[3].hash());
        // Both transactions were already buffered, so no source poll was needed.
        assert!(commands_rx.try_recv().is_err());
    }

    #[test]
    fn invalidated_lanes_join_non_aa_and_protocol_nonce_aa() {
        let sender = Address::random();
        let non_aa = test_tx(sender, 0);
        let protocol_nonce_aa = test_payment_tx_with_nonce_key(sender, 500_000, U256::ZERO);
        let other_lane = test_payment_tx_with_nonce_key(sender, 500_000, U256::ONE);

        for invalid in [&non_aa, &protocol_nonce_aa] {
            let mut invalidated = InvalidatedLanes::default();
            invalidated.insert(invalid);
            assert!(invalidated.contains(&test_tx(sender, 1)));
            assert!(invalidated.contains(&protocol_nonce_aa));
            assert!(!invalidated.contains(&other_lane));
            assert!(!invalidated.contains(&test_tx(Address::random(), 0)));
        }
    }

    #[test]
    fn next_skips_invalidated_transactions_that_arrive_after_mark_invalid() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, _commands_rx) = mpsc::channel();
        let sender = Address::random();
        let invalid = test_tx(sender, 0);
        let late_same_sender = test_tx(sender, 1);
        let other = test_tx(Address::random(), 0);
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };
        prewarming.mark_invalid(
            &PrewarmedTransaction::without_replay(invalid),
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );

        // Deliver only after `next` has found the buffer empty and is waiting on the
        // coordinator, so the invalidated transaction is the one it receives.
        let delivered = [late_same_sender, other.clone()];
        let producer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            for tx in delivered {
                transactions_tx
                    .send(Some(PrewarmedTransaction::without_replay(tx)))
                    .unwrap();
            }
        });

        assert_eq!(prewarming.next().unwrap().tx.hash(), other.hash());
        producer.join().unwrap();
    }

    #[test]
    fn expiring_nonce_invalidation_keeps_the_existing_buffer() {
        let (transactions_tx, transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let sender = Address::random();
        let rejected = test_payment_tx_with_nonce_key(sender, 500_000, U256::MAX);
        let buffered = [
            test_payment_tx_with_nonce_key(sender, 600_000, U256::MAX),
            test_payment_tx(sender, 500_000),
            test_tx(sender, 0),
        ];
        for tx in &buffered {
            transactions_tx
                .send(Some(PrewarmedTransaction::without_replay(tx.clone())))
                .unwrap();
        }
        let mut prewarming = BestTransactionsPrewarming {
            transactions_rx,
            commands_tx,
            stop: Arc::default(),
            invalidated: InvalidatedLanes::default(),
        };

        // Leave the coordinator commands unprocessed: the original buffer must
        // remain readable even across repeated rejections.
        for _ in 0..3 {
            prewarming.mark_invalid(
                &PrewarmedTransaction::without_replay(rejected.clone()),
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
            );
        }
        for expected in &buffered {
            let tx = prewarming.transactions_rx.try_recv().unwrap().unwrap();
            assert_eq!(tx.tx.hash(), expected.hash());
        }
        // Existing worker senders must still deliver to the same receiver.
        transactions_tx
            .send(Some(PrewarmedTransaction::without_replay(
                buffered[0].clone(),
            )))
            .unwrap();
        let delivered = prewarming.transactions_rx.try_recv().unwrap().unwrap();
        assert_eq!(delivered.tx.hash(), buffered[0].hash());
        for _ in 0..3 {
            let BestTransactionsCommand::Invalid(invalid) = commands_rx.try_recv().unwrap() else {
                panic!("expiring nonce invalidation must be forwarded to the source");
            };
            assert_eq!(invalid.tx.hash(), rejected.hash());
            assert!(matches!(
                invalid.kind,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported)
            ));
        }
    }

    #[test]
    fn expiring_nonce_invalidation_is_forwarded_without_filtering_other_transactions() {
        let sender = Address::random();
        let rejected = test_payment_tx_with_nonce_key(sender, 500_000, U256::MAX);
        let remaining = [
            test_payment_tx_with_nonce_key(sender, 600_000, U256::MAX),
            test_payment_tx(sender, 500_000),
            test_tx(sender, 0),
        ];
        let txs = std::iter::once(rejected.clone())
            .chain(remaining.iter().cloned())
            .collect();
        let log = Arc::new(Mutex::new(TestLog::default()));
        let mut prewarming = prewarming(txs, log.clone());
        assert_eq!(prewarming.next().unwrap().tx.hash(), rejected.hash());
        wait_until(|| log.lock().unwrap().yielded == 4);

        prewarming.mark_invalid(
            &PrewarmedTransaction::without_replay(rejected),
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );
        wait_until(|| log.lock().unwrap().invalid == 1);
        for expected in remaining {
            assert_eq!(prewarming.next().unwrap().tx.hash(), expected.hash());
        }
    }
    #[test_case(U256::ONE; "2d nonce")]
    #[test_case(U256::MAX; "expiring nonce")]
    fn prefetch_reads_the_state_a_payment_reads(nonce_key: U256) {
        let context = prewarming_context(TaskExecutor::test(), false);
        let state = RecordingState::default();
        let db: EvmStateProviderBox = Box::new(state.clone());
        let mut evm = context
            .evm_config
            .evm_with_database(StateProviderDatabase::new(db), context.evm_env.clone());
        let admin = Address::repeat_byte(0x30);
        let first = test_transfer(
            Address::repeat_byte(0x31),
            Address::repeat_byte(0x32),
            nonce_key,
        );
        let second = test_transfer(
            Address::repeat_byte(0x41),
            Address::repeat_byte(0x42),
            nonce_key,
        );
        StorageCtx::enter_evm_without_tip1060_accounting(&mut evm, || {
            let mut token = TIP20Token::from_address(PATH_USD_ADDRESS).unwrap();
            token
                .initialize(admin, "pathUSD", "pathUSD", "USD", Address::ZERO, admin)
                .unwrap();
            for tx in [&first, &second] {
                token
                    .increment_balance(tx.sender(), U256::from(10u64.pow(18)))
                    .unwrap();
            }
        });
        evm.state_mut().commit_transaction();
        evm.state_mut().clear_transaction_state();

        // The first payment loads the state every payment reads, so the second reads only its own.
        for tx in [&first, &second] {
            state.take();
            let tx_env = Recovered::new_unchecked(tx.transaction.clone_tx_env(), tx.sender());
            let result = evm.transact(&tx_env).expect("payment").commit();
            assert!(result.status, "payment failed: {result:?}");
        }
        let executed = state.take();

        let prefetch = RecordingState::default();
        assert!(
            prefetch_payment(
                &prefetch,
                &second.transaction,
                context.evm_env.spec,
                Some(1)
            )
            .unwrap()
        );
        let prefetched = prefetch.take();
        let missing_storage = executed
            .storage
            .difference(&prefetched.storage)
            .collect::<Vec<_>>();
        let missing_accounts = executed
            .accounts
            .difference(&prefetched.accounts)
            .collect::<Vec<_>>();
        assert!(
            missing_storage.is_empty(),
            "not prefetched: {missing_storage:?}"
        );
        assert!(
            missing_accounts.is_empty(),
            "not prefetched: {missing_accounts:?}"
        );
    }

    #[test]
    fn prefetch_skips_transactions_that_are_not_payments() {
        let state = RecordingState::default();
        let tx = test_tx(Address::random(), 0);

        assert!(
            !prefetch_payment(&state, &tx.transaction, TempoHardfork::default(), None).unwrap()
        );
        let reads = state.take();
        assert!(reads.accounts.is_empty() && reads.storage.is_empty());
    }
}
