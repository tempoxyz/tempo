use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, Sender, TryRecvError},
    },
};

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, U256, map::HashMap};
use reth_engine_tree::tree::{CachedStateProvider, SavedCache};
use reth_evm::{BlockExecutorFactory, EvmEnv, EvmEnvFor, database::StateProviderDatabase};
use reth_primitives_traits::transaction::error::InvalidTransactionError;
use reth_storage_api::{EvmStateProviderBox, StateProvider as _, StateProviderFactory};
use reth_tasks::{TaskExecutor, WorkerStatefulPool};
use reth_transaction_pool::{
    BestTransactions, PoolTransaction, error::InvalidPoolTransactionError,
};
use tempo_evm::{ExpiringNonceReplay, StorageActionReplay, TempoEvmConfig, evm::TempoEvm};
use tempo_transaction_pool::{AASequenceId, StateAwarePoolTransaction, best::BestTransaction};
use tracing::{instrument, trace};

pub(crate) type PrewarmEvmState = Option<TempoEvm<'static>>;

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
    /// Whether transactions are forwarded after prewarming, see
    /// [`PrewarmingExecutionContext::parallel`].
    parallel: bool,
    /// Transactions taken from `transactions_rx`, which bounds how far sequential prewarming runs
    /// ahead of the builder.
    received: Arc<AtomicUsize>,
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
        let received = Arc::new(AtomicUsize::new(0));
        let this = Self {
            transactions_rx,
            commands_tx: commands_tx.clone(),
            stop: prewarm.stop.clone(),
            invalidated: InvalidatedLanes::default(),
            parallel: prewarm.parallel,
            received: Arc::clone(&received),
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
                        forwarded: 0,
                        received,
                        insufficient_fee_balances: HashMap::default(),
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
            if ctx.prewarm.parallel {
                let prewarm = ctx.prewarm.clone();
                scope.spawn(move |_| {
                    pool.init::<PrewarmEvmState>(|_| prewarm.evm_for_ctx());
                });
            }

            // Returns false once the source is empty.
            let advance = |ctx: &mut BestTransactionsPrewarmingContext<Txs, Provider>| {
                let Some(tx) = ctx.best_txs.next() else {
                    let _ = ctx.transactions_tx.send(None);
                    return false;
                };

                let parallel = ctx.prewarm.parallel;
                if !parallel {
                    let _ = ctx
                        .transactions_tx
                        .send(Some(PrewarmedTransaction::without_replay(tx.clone())));
                    ctx.forwarded += 1;
                    // The builder will skip it without executing it.
                    if ctx.fee_payer_is_insufficient(&tx) {
                        return true;
                    }
                }

                let expiring_nonce_offset = if tx.transaction.is_expiring_nonce() {
                    let offset = ctx.next_expiring_nonce_offset;
                    ctx.next_expiring_nonce_offset += 1;
                    Some(offset)
                } else {
                    None
                };
                let prewarm = ctx.prewarm.clone();
                // Only parallel jobs send their result and ask for the next transaction; in
                // sequential mode the transaction is forwarded above before its prewarm job
                // runs, and the builder asks for the next one.
                let parallel_txs =
                    parallel.then(|| (ctx.transactions_tx.clone(), ctx.commands_tx.clone()));

                scope.spawn(move |_| {
                    let tx = Self::prewarm_transaction(pool, prewarm, tx, expiring_nonce_offset);
                    if let Some((transactions_tx, commands_tx)) = parallel_txs {
                        let _ = transactions_tx.send(Some(tx));
                        let _ = commands_tx.send(BestTransactionsCommand::Advance);
                    }
                });
                true
            };

            // We keep 2x the number of threads in flight to make sure that workers are never idle.
            let lookahead = pool.current_num_threads() * 2;

            // Fill the initial batch of transactions to execute and prewarm.
            for _ in 0..lookahead {
                advance(&mut ctx);
            }

            // Set while a sequential `Advance` is still refilling the lookahead window.
            let mut refill = false;
            loop {
                let command = if refill {
                    match ctx.commands_rx.try_recv() {
                        Ok(command) => command,
                        Err(TryRecvError::Empty) => {
                            // Stays false once the window is full or the source is empty; the
                            // builder's next consumption sends another `Advance`.
                            refill = ctx.forwarded - ctx.received.load(Ordering::Relaxed)
                                < lookahead
                                && advance(&mut ctx);
                            continue;
                        }
                        Err(TryRecvError::Disconnected) => return,
                    }
                } else {
                    let Ok(command) = ctx.commands_rx.recv() else {
                        return;
                    };
                    command
                };

                match command {
                    BestTransactionsCommand::Advance if ctx.prewarm.parallel => {
                        advance(&mut ctx);
                    }
                    // Sequential prewarming stays at most `lookahead` transactions ahead of the
                    // builder, so a run of transactions the builder skips is not prewarmed in
                    // the meantime. The builder consumes while this refills, so the window may
                    // never fill: queued commands are applied between advances so that
                    // invalidations reach the source and `insufficient_fee_balances` before it
                    // yields more transactions of an invalidated lane or fee payer.
                    BestTransactionsCommand::Advance => refill = true,
                    BestTransactionsCommand::Invalid(invalid) => ctx.on_invalid(invalid),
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

    /// Prewarms a transaction by executing it on top of the latest state.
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
            || prewarm.evm_for_ctx(),
            |evm| {
                let evm = evm.as_mut()?;

                if prewarm.is_stopped() {
                    return None;
                }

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
        let received = &self.received;
        self.transactions_rx
            .try_iter()
            .flatten()
            .inspect(|_| {
                received.fetch_add(1, Ordering::Relaxed);
            })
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
                if !self.parallel {
                    // Refill the sequential lookahead.
                    let _ = self.commands_tx.send(BestTransactionsCommand::Advance);
                }
                return Some(tx);
            }
            self.commands_tx
                .send(BestTransactionsCommand::Advance)
                .ok()?;
            // An eager advance can also reply empty while this receive is waiting.
            // Check for buffered transactions before reporting empty to the builder,
            // but do not wait for more replies: it must still check its build budget.
            let reply = self.transactions_rx.recv().ok()?;
            if reply.is_some() {
                self.received.fetch_add(1, Ordering::Relaxed);
            }
            match reply {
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
    /// Transactions sent on `transactions_tx` in sequential mode.
    forwarded: usize,
    /// See [`BestTransactionsPrewarming::received`].
    received: Arc<AtomicUsize>,
    /// Fee payer balances reported by insufficient-funds invalidations, keyed by
    /// `(fee_token, balance_slot)`. A balance topped up later in the block is not observed, which
    /// only costs prewarming: inclusion is still decided by the builder.
    insufficient_fee_balances: HashMap<(Address, U256), U256>,
}

impl<Txs, Provider> BestTransactionsPrewarmingContext<Txs, Provider>
where
    Txs: BestTransactions<Item = BestTransaction>,
{
    /// Forwards a builder invalidation to the source, remembering the fee payer balance it reports.
    fn on_invalid(&mut self, invalid: InvalidTransaction) {
        if let InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(
            funds,
        )) = &invalid.kind
            && let Some(slot) = invalid.tx.transaction.fee_balance_slot()
        {
            self.insufficient_fee_balances.insert(slot, funds.got);
        }
        self.best_txs.mark_invalid(&invalid.tx, invalid.kind);
    }

    /// Returns whether an invalidation reported `tx`'s fee payer below its fee.
    ///
    /// Always false for fallback-fee-token transactions, which the builder may still execute with
    /// another fallback token.
    fn fee_payer_is_insufficient(&self, tx: &BestTransaction) -> bool {
        !tx.transaction.is_fallback_fee_token()
            && tx
                .transaction
                .fee_balance_slot()
                .and_then(|slot| self.insufficient_fee_balances.get(&slot))
                .is_some_and(|&balance| balance < tx.transaction.fee_token_cost())
    }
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
}

impl<Provider> PrewarmingExecutionContext<Provider>
where
    Provider: StateProviderFactory + Clone + 'static,
{
    pub(crate) fn new(
        provider: Provider,
        executor: TaskExecutor,
        cache: Option<SavedCache>,
        parent_hash: B256,
        evm_env: EvmEnvFor<TempoEvmConfig>,
        evm_config: TempoEvmConfig,
        parallel: bool,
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
        }
    }

    pub(crate) fn evm_for_ctx(&self) -> PrewarmEvmState {
        let state_provider = match self.provider.state_by_block_hash(self.parent_hash) {
            Ok(provider) => provider,
            Err(err) => {
                trace!(
                    target: "payload_builder",
                    %err,
                    parent_hash = ?self.parent_hash,
                    "failed to build state provider for transaction prewarming"
                );
                return None;
            }
        };
        let mut state_provider: EvmStateProviderBox =
            Box::new(state_provider.into_evm_state_provider());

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
        Recovered, SealedHeader, transaction::error::InvalidTransactionError,
    };
    use reth_storage_api::noop::NoopProvider;
    use reth_tasks::WorkerPool;
    use reth_transaction_pool::{
        TransactionOrigin, ValidPoolTransaction, identifier::TransactionId,
    };
    use std::{
        collections::VecDeque,
        num::NonZeroU64,
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant},
    };
    use tempo_chainspec::TempoChainSpec;
    use tempo_evm::{ResolvedFeeToken, TempoEvmConfig, TempoNextBlockEnvAttributes};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        storage::{StorageCtx, StorageKey, actions::StorageAction},
        tip20::{ITIP20, TIP20Token, tip20_slots},
    };
    use tempo_primitives::{
        TempoHeader, TempoPrimitives, TempoTransaction, TempoTxEnvelope, transaction::Call,
    };
    use tempo_transaction_pool::transaction::TempoPooledTransaction;

    #[derive(Debug, Default)]
    struct TestLog {
        yielded: usize,
        empty_polls: usize,
        invalid: usize,
        /// Number of transactions the source had yielded at each invalidation.
        yielded_at_invalid: Vec<usize>,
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
            {
                let mut log = self.log.lock().unwrap();
                log.invalid += 1;
                let yielded = log.yielded;
                log.yielded_at_invalid.push(yielded);
            }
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

    /// Sender-paid AA transaction with a non-zero fee in a TIP-20 fee token.
    fn test_fee_paying_tx(sender: Address, max_fee_per_gas: u128) -> BestTransaction {
        let tx = TempoTransaction {
            chain_id: 42431,
            fee_token: Some(PATH_USD_ADDRESS),
            max_fee_per_gas,
            gas_limit: 21_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::random(),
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
    fn sequential_prewarming_stays_a_bounded_lookahead_ahead_of_the_builder() {
        let sender = Address::random();
        let executor = TaskExecutor::test();
        let lookahead = executor.prewarming_pool().current_num_threads() * 2;
        let txs = (0..lookahead + 4)
            .map(|nonce| test_tx(sender, nonce as u64))
            .collect::<Vec<_>>();
        let expected = txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>();
        let log = Arc::new(Mutex::new(TestLog::default()));

        let mut prewarming = prewarming_with_executor(executor, txs, log.clone());
        wait_until(|| log.lock().unwrap().yielded == lookahead);
        // Finished prewarm jobs don't pull more transactions.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(log.lock().unwrap().yielded, lookahead);

        let mut actual = vec![*prewarming.next().expect("transaction").tx.hash()];
        wait_until(|| log.lock().unwrap().yielded == lookahead + 1);

        actual.extend(
            (1..expected.len()).map(|_| *prewarming.next().expect("transaction").tx.hash()),
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn queued_invalidation_is_applied_before_the_sequential_lookahead_refills() {
        let executor = TaskExecutor::test();
        let lookahead = executor.prewarming_pool().current_num_threads() * 2;
        let sender = Address::random();
        let txs = (0..2 * lookahead + 2)
            .map(|nonce| test_tx(sender, nonce as u64))
            .collect::<Vec<_>>();
        let invalid = test_tx(Address::random(), 0);
        let log = Arc::new(Mutex::new(TestLog::default()));
        let (transactions_tx, _transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        // The builder consumes as fast as the coordinator forwards, so the window never fills.
        // Model it as having taken the whole initial batch.
        let received = Arc::new(AtomicUsize::new(lookahead));
        let ctx = BestTransactionsPrewarmingContext {
            best_txs: TestBestTransactions::new(txs, log.clone()),
            transactions_tx,
            commands_tx: commands_tx.clone(),
            commands_rx,
            prewarm: prewarming_context(executor.clone(), false),
            next_expiring_nonce_offset: 0,
            forwarded: 0,
            received,
            insufficient_fee_balances: HashMap::default(),
        };
        let (_drain_tx, drain_rx) = mpsc::channel();
        commands_tx.send(BestTransactionsCommand::Advance).unwrap();
        commands_tx
            .send(BestTransactionsCommand::Invalid(InvalidTransaction {
                tx: invalid,
                kind: InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::TxTypeNotSupported,
                ),
            }))
            .unwrap();
        commands_tx
            .send(BestTransactionsCommand::Stop { drain_rx })
            .unwrap();

        BestTransactionsPrewarming::start_prewarming(executor, ctx);

        // Only the initial batch was pulled before the queued invalidation reached the source.
        assert_eq!(log.lock().unwrap().yielded_at_invalid, [lookahead]);
    }

    #[test]
    fn insufficient_funds_invalidation_stops_prewarming_for_the_fee_payer() {
        let (transactions_tx, _transactions_rx) = mpsc::channel();
        let (commands_tx, commands_rx) = mpsc::channel();
        let log = Arc::new(Mutex::new(TestLog::default()));
        let mut ctx = BestTransactionsPrewarmingContext {
            best_txs: TestBestTransactions::new(Vec::new(), log.clone()),
            transactions_tx,
            commands_tx,
            commands_rx,
            prewarm: prewarming_context(TaskExecutor::test(), false),
            next_expiring_nonce_offset: 0,
            forwarded: 0,
            received: Arc::default(),
            insufficient_fee_balances: HashMap::default(),
        };
        let (payer, other) = (Address::random(), Address::random());
        let skipped = test_fee_paying_tx(payer, 20_000_000_000);
        let fee = skipped.transaction.fee_token_cost();

        ctx.on_invalid(InvalidTransaction {
            tx: skipped,
            kind: InvalidPoolTransactionError::Consensus(
                InvalidTransactionError::InsufficientFunds((fee - U256::ONE, fee).into()),
            ),
        });
        ctx.on_invalid(InvalidTransaction {
            tx: test_fee_paying_tx(other, 20_000_000_000),
            kind: InvalidPoolTransactionError::Consensus(
                InvalidTransactionError::TxTypeNotSupported,
            ),
        });

        assert_eq!(log.lock().unwrap().invalid, 2);
        let tx = |sender, max_fee_per_gas| test_fee_paying_tx(sender, max_fee_per_gas);
        assert!(ctx.fee_payer_is_insufficient(&tx(payer, 20_000_000_000)));
        // A cheaper transaction of the same payer still fits the reported balance.
        assert!(!ctx.fee_payer_is_insufficient(&tx(payer, 10_000_000_000)));
        assert!(!ctx.fee_payer_is_insufficient(&tx(other, 20_000_000_000)));
        assert!(!ctx.fee_payer_is_insufficient(&tx(Address::random(), 20_000_000_000)));
        // The builder may pay a fallback-token transaction with another fallback token.
        let fallback = tx(payer, 20_000_000_000);
        fallback
            .transaction
            .set_resolved_fee_token(ResolvedFeeToken::Fallback(PATH_USD_ADDRESS));
        assert!(!ctx.fee_payer_is_insufficient(&fallback));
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
                parallel: false,
                received: Arc::default(),
            };

            assert_eq!(prewarming.next().unwrap().tx.hash(), first.hash());
            assert_eq!(prewarming.next().unwrap().tx.hash(), second.hash());
            // Each buffered transaction only refills the lookahead.
            for _ in 0..2 {
                assert!(matches!(
                    commands_rx.try_recv(),
                    Ok(BestTransactionsCommand::Advance)
                ));
            }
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
            parallel: false,
            received: Arc::default(),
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
            parallel: false,
            received: Arc::default(),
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
            parallel: false,
            received: Arc::default(),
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
        pool.init::<PrewarmEvmState>(|_| context.evm_for_ctx());

        pool.install_fn(|| {
            let failed_action =
                StorageAction::Sstore(Address::random(), U256::ONE, U256::from(2), U256::from(3));
            pool.get_or_init(
                || context.evm_for_ctx(),
                |evm| {
                    let evm = evm.as_mut().expect("prewarm EVM");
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
                || context.evm_for_ctx(),
                |evm| {
                    let evm = evm.as_mut().expect("prewarm EVM");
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
        pool.init::<PrewarmEvmState>(|_| context.evm_for_ctx());

        pool.install_fn(|| {
            // Model a transaction whose precompile makes a nested call: none does yet.
            pool.get_or_init(
                || context.evm_for_ctx(),
                |evm| {
                    let evm = evm.as_mut().expect("prewarm EVM");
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
            parallel: false,
            received: Arc::default(),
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
        // Both transactions were already buffered, so the only commands refill the lookahead.
        let commands: Vec<_> = commands_rx.try_iter().collect();
        assert_eq!(commands.len(), 2);
        assert!(
            commands
                .iter()
                .all(|command| matches!(command, BestTransactionsCommand::Advance))
        );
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
            parallel: false,
            received: Arc::default(),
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
            parallel: false,
            received: Arc::default(),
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
}
