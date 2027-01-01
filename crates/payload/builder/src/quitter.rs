//! Prepare transactions while their prospective parent is being verified.
//!
//! Workers read the parent's executed state, or its predecessor with the parent's
//! changes overlaid. A local block supplies its exact execution output, a received
//! block its BAL at the final index. Each worker executes with full validity checks
//! and returns both its result and the cache of inputs it actually used. A single
//! ordered consumer imports those reads without overwriting earlier writes. A
//! conflict goes to the back of a bounded retry queue; the hot retry EVM has **no**
//! provider. A divergent access quits and is returned to independent workers.
//! Only when that pipeline is idle can leftover speculative time go to stragglers.
//!
//! Only a contiguous prefix is published. Proposal takes the finished results,
//! never the workers, database or queue of unresolved transactions.

mod rebase;

use super::{
    MAX_BAL_BYTES, MAX_BLOCK_SLH_DSA_VERIFICATIONS, MAX_BLOCK_TRANSACTIONS, MAX_RLP_BLOCK_SIZE,
    NON_TRANSACTION_SIZE_ESTIMATE, RootsTaskResult, SYSTEM_TX_COUNT, TempoPayloadBuilderConfig,
    block_transaction_length,
};
use alloy_consensus::{BlockHeader, Transaction, transaction::TxHashRef};
use alloy_eip7928::BlockAccessIndex;
use alloy_primitives::{
    Address, B256, U256,
    map::{AddressMap, B256Map, B256Set, DefaultHashBuilder, HashMap, U256Map},
};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};
use evm2::{
    block::StateUpdate,
    bytecode::Bytecode,
    evm::{AccountInfo, Bal, Cache, CacheDB, Database, Db, DbResult, DynDatabase},
};
use parking_lot::{Mutex, RwLock};
use reth_chainspec::ChainSpecProvider;
use reth_evm::{
    BlockExecutionError, BlockExecutor, BlockExecutorFactory, BlockValidationError, ConfigureEvm,
    NextBlockEnvAttributes, database::StateProviderDatabase, execute::BlockExecutionOutput,
};
use reth_payload_builder::PayloadBuilderError;
use reth_primitives_traits::SealedHeader;
use reth_storage_api::{EvmStateProviderBox, StateProvider as _, StateProviderFactory};
use reth_tasks::TaskExecutor;
use reth_transaction_pool::{BestTransactionsAttributes, PoolTransaction};
use std::{
    collections::{BTreeMap, VecDeque},
    hash::BuildHasher,
    mem,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tempo_chainspec::{
    TempoChainSpec, TempoHardforks, constants::gas::tempo_t7_next_block_base_fee,
};
use tempo_evm::{
    PreparedExecution, TempoBlockEnv, TempoBlockExecutor, TempoEvmConfig, TempoEvmEnv,
    TempoInvalidTransaction, TempoNextBlockEnvAttributes, TempoStateAccess, TempoTxResult,
    expiring_nonces::{ExpiringNonce, ExpiringNonceSet},
};
use tempo_payload_types::TempoPayloadAttributes;
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS,
    storage::StorageAction,
};
use tempo_primitives::{AASigned, TempoAddressExt, TempoHeader, TempoReceipt};
use tempo_transaction_pool::{SpeculationParent, TempoTransactionPool, best::BestTransaction};
use tokio::sync::{oneshot, watch};
use tracing::{Span, debug, warn};

/// Independent of database size. The read-set/byte budgets also apply to rejected candidates.
const MAX_CANDIDATES: usize = 32_768;
const MAX_WORK_BYTES: usize = 1024 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
const BATCH: usize = 8;
/// Bound the scan through high-tip contracts when looking for independent payments.
const LANE_LOOKAHEAD: usize = MAX_CANDIDATES / 4;
/// Keep the live pool iterator only through this seal, never through a skipped term.
const HANDOFF_LIMIT: Duration = Duration::from_millis(100);
const POLL: Duration = Duration::from_millis(1);
const ROUND_LIMIT: Duration = Duration::from_millis(1_500);
const COLD: Duration = Duration::from_millis(2);
/// Limit slow-path work to spare speculative time, never to proposal time.
const MAX_IDLE_IO: Duration = Duration::from_millis(25);
const MAX_IDLE_TRANSACTIONS: usize = 1024;

/// Reserve space for the consensus extra data, final system calls and RLP headers.
const FRAME_RESERVE: usize = NON_TRANSACTION_SIZE_ESTIMATE + 64 * 1024;

/// Only one prospective parent occupies the ready queue.
#[derive(Clone, Debug, Default)]
pub(super) struct Queue(Arc<QueueState>);

#[derive(Debug, Default)]
struct QueueState {
    draft: Mutex<Option<Draft>>,
    /// Only the most recent local block can supply the next round's overlay.
    local: Mutex<Option<LocalBlock>>,
}

#[derive(Debug)]
struct LocalBlock {
    hash: B256,
    /// Total transaction bytes sealed from local prefixes, up to the block size limit.
    prefix_bytes: usize,
    output: Arc<BlockExecutionOutput<TempoReceipt>>,
    selection: Option<Receiver<Selection>>,
}

/// Carries unexecuted candidates and the rest of the same live pool iterator.
/// Only exact parent hashes are skipped before binding. The ordinary selector
/// still checks replay entries and chooses lanes.
pub(super) struct Selection {
    proposer: B256,
    timestamp: u64,
    basefee: u64,
    mined: B256Set,
    skipped: usize,
    buffered: Vec<BestTransaction>,
    best: Box<dyn Iterator<Item = BestTransaction> + Send>,
    started: Instant,
    scan: Duration,
}

impl Selection {
    fn matches(&self, proposer: B256, timestamp: u64, basefee: u64, count: usize) -> bool {
        self.proposer == proposer
            && self.timestamp == timestamp
            && self.basefee == basefee
            && self.mined.len() == count
            && self.started.elapsed() < HANDOFF_LIMIT
    }

    fn scan(&mut self) {
        // Most eligible general transactions will be deferred by the normal
        // selector. Stop after enough payments for the first two batches so
        // the selector resumes polling live pool notifications promptly.
        let mut immediate = 0;
        for tx in self.best.by_ref().take(MAX_CANDIDATES) {
            if (self.skipped + self.buffered.len()).is_multiple_of(64)
                && self.started.elapsed() >= HANDOFF_LIMIT
            {
                break;
            }
            if self.mined.contains(tx.hash()) {
                self.skipped += 1;
            } else {
                if !tx.transaction.is_expiring_nonce() || tx.transaction.is_payment_v3() {
                    immediate += 1;
                }
                self.buffered.push(tx);
                if immediate == 2 * BATCH || self.buffered.len() >= LANE_LOOKAHEAD {
                    break;
                }
            }
        }
        self.scan = self.started.elapsed();
    }
}

impl Queue {
    pub(super) fn start<P>(
        pool: TempoTransactionPool<P>,
        provider: P,
        runtime: TaskExecutor,
        evm_config: TempoEvmConfig,
        config: TempoPayloadBuilderConfig,
    ) -> Self
    where
        P: StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
    {
        let queue = Self::default();
        let target = Arc::downgrade(&queue.0);
        let mut parents = pool.speculation_parents();
        let tasks = runtime.clone();
        // The queue is shared across parents. A cold read from a discarded parent
        // can pin one worker but never creates another generation of I/O threads.
        let concurrency = runtime.prewarming_pool().current_num_threads().clamp(2, 24);
        // A restored snapshot may still contain a different portal than the genesis file.
        let portal_code_hash = match provider
            .latest()
            .and_then(|state| state.basic_account(&ZONE_PORTAL_IMPL_ADDRESS))
        {
            Ok(account) => account.and_then(|account| account.bytecode_hash),
            Err(error) => {
                warn!(target: "payload_builder::quitter", %error, "could not read the benchmark portal account");
                None
            }
        };
        tracing::info!(target: "payload_builder::quitter", workers = concurrency, batch = BATCH, ?portal_code_hash, "starting speculative builder");
        // The consumer may still be importing the last wave. Keep at most
        // half a wave queued, without increasing the number of workers.
        let (jobs, work) = bounded::<BatchJob>(concurrency + concurrency / 2);
        for index in 0..concurrency {
            let work = work.clone();
            if let Err(error) = std::thread::Builder::new()
                .name(format!("quitter-{index}"))
                .spawn(move || run_worker(work))
            {
                warn!(target: "payload_builder::quitter", %error, "could not start speculation worker");
            }
        }
        drop(work);
        // The next dependent window is already warm. Do not queue it behind
        // the independent batches currently issuing cold reads.
        let (lane, windows) = bounded::<BatchJob>(1);
        if let Err(error) = std::thread::Builder::new()
            .name("quitter-chain".into())
            .spawn(move || run_worker(windows))
        {
            warn!(target: "payload_builder::quitter", %error, "using shared workers for ordered windows");
        }
        runtime.spawn_task(async move {
            let mut penalties = B256Map::default();
            let mut previous = History::default();
            while parents.changed().await.is_ok() {
                let Some(parent) = parents.borrow_and_update().clone() else { continue };
                let Some(target) = target.upgrade() else { break };
                let stream = parents.clone();
                let runtime = tasks.clone();
                let jobs = jobs.clone();
                let lane = lane.clone();
                let pool = pool.clone();
                let provider = provider.clone();
                let evm_config = evm_config.clone().with_jit_support();
                let span = Span::current();
                let job = tasks.spawn_blocking(move || {
                    let _entered = span.enter();
                    let round = Round {
                        target: Self(target),
                        jobs,
                        lane,
                        concurrency,
                        stream,
                        runtime,
                        pool,
                        provider,
                        evm_config,
                        config,
                        parent,
                        start: Instant::now(),
                        closed: Arc::new(AtomicBool::new(false)),
                    };
                    let mut updated = B256Map::default();
                    let mut history = History::default();
                    if let Err(error) = round.prepare(&penalties, &mut updated, &previous, &mut history) {
                        debug!(target: "payload_builder::quitter", %error, "could not prepare candidate parent");
                    }
                    round.closed.store(true, Ordering::Relaxed);
                    (updated, history)
                });
                match job.await {
                    Ok(next) => (penalties, previous) = next,
                    Err(error) => {
                        warn!(target: "payload_builder::quitter", %error, "speculation task failed");
                        penalties = B256Map::default();
                        previous = History::default();
                    }
                }
            }
        });
        queue
    }

    /// Shares the post-system-call bundle with the next round. Only a matching
    /// sealed parent notification can start that round, never this insertion.
    pub(super) fn remember(
        &self,
        hash: B256,
        prefix_bytes: usize,
        output: Arc<BlockExecutionOutput<TempoReceipt>>,
        selection: Option<Receiver<Selection>>,
        runtime: &TaskExecutor,
    ) {
        let mut local = self.0.local.lock();
        let previous = local.as_ref().map_or(0, |block| block.prefix_bytes);
        let total = if local.as_ref().is_some_and(|block| block.hash == hash) {
            previous
        } else {
            previous
                .saturating_add(prefix_bytes)
                .min(MAX_RLP_BLOCK_SIZE)
        };
        let old = local.replace(LocalBlock {
            hash,
            prefix_bytes: total,
            output,
            selection,
        });
        drop(local);
        if let Some(old) = old {
            runtime.spawn_drop(old);
        }
    }

    // A leader can queue several full proposals before a new connection
    // has carried even one. Grow with bytes sealed here, not with empty
    // views, speculative work or traffic from the preceding leader.
    fn prefix_limit(&self, initial: Option<NonZeroUsize>) -> usize {
        let Some(initial) = initial else {
            return MAX_RLP_BLOCK_SIZE;
        };
        let local = self.0.local.lock();
        let sealed = local.as_ref().map_or(0, |block| block.prefix_bytes);
        initial.get().saturating_add(sealed).min(MAX_RLP_BLOCK_SIZE)
    }

    fn local_output(&self, hash: B256) -> Option<Arc<BlockExecutionOutput<TempoReceipt>>> {
        self.0
            .local
            .lock()
            .as_ref()
            .filter(|block| block.hash == hash)
            .map(|block| block.output.clone())
    }

    fn take_selection(&self, hash: B256) -> Option<Selection> {
        let receiver = self
            .0
            .local
            .lock()
            .as_mut()
            .filter(|block| block.hash == hash)?
            .selection
            .take()?;
        // Never queue the next round behind a slow snapshot.
        match receiver.try_recv() {
            Ok(selection) => Some(selection),
            Err(error) => {
                metrics::counter!("tempo_quitter_handoff_miss_total").increment(1);
                debug!(target: "payload_builder::quitter", head=%hash, %error, "handoff not ready");
                None
            }
        }
    }

    pub(super) fn take(
        &self,
        parent: &SealedHeader<TempoHeader>,
        attributes: &mut TempoPayloadAttributes,
        chain_spec: &TempoChainSpec,
        mut can_stream: impl FnMut(Option<&Draft>, Duration) -> bool,
        pacing: &mut Duration,
        mut submit: impl FnMut(Vec<StateUpdate>),
    ) -> Option<Draft> {
        // The next optimistic view can open before the worker has even installed
        // its slot. Starting a second, serial build then competes with this one
        // for the same pool and CPU. Charge the wait to proposal pacing.
        let mut slot = self.0.draft.lock();
        loop {
            if let Some(current) = slot.as_ref().filter(|d| d.parent == parent.hash()) {
                if current.claimed {
                    return None;
                }
                if current.count > 0 || current.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
            if !can_stream(None, *pacing) {
                break;
            }
            drop(slot);
            let tick = Instant::now();
            std::thread::sleep(POLL);
            *pacing += tick.elapsed();
            slot = self.0.draft.lock();
        }
        let startup_wait = *pacing;
        let draft = slot.as_mut().filter(|d| d.parent == parent.hash())?;
        draft.claimed = true;
        let ready_at_claim = draft.count;
        let claimed_at = Instant::now();
        let stream = draft.updates.clone();
        // Spend existing consensus pacing time on streaming committed work,
        // not waiting for a specific transaction or worker. A persistence flush
        // can briefly delay every reader. Give them time to publish again
        // without extending the proposal or validation budget.
        let mut delivered = 0;
        let mut last_progress = Instant::now();
        loop {
            let current = slot
                .as_ref()
                .filter(|draft| Arc::ptr_eq(&stream, &draft.updates))?;
            if !can_stream(Some(current), *pacing) {
                break;
            }
            if current.count == delivered {
                if delivered == 0 {
                    break;
                }
                // Reaching the byte limit is not an idle pool. Keep the
                // ordinary pacing deadline so short prefixes don't burst.
                if current.tx_bytes < current.prefix_limit
                    && (current.closed.load(Ordering::Relaxed)
                        || quiet(
                            last_progress.elapsed(),
                            current.in_flight.load(Ordering::Relaxed),
                        ))
                {
                    break;
                }
                drop(slot);
                let tick = Instant::now();
                std::thread::sleep(POLL);
                *pacing += tick.elapsed();
                slot = self.0.draft.lock();
                continue;
            }
            last_progress = Instant::now();
            delivered = current.count;
            let updates = stream.lock().drain();
            drop(slot);
            submit(updates);
            slot = self.0.draft.lock();
        }
        let draft = slot.take()?;
        drop(slot);
        draft.closed.store(true, Ordering::Relaxed);
        if draft.count > 0
            && let Some(last) = freeze_timestamp(
                chain_spec,
                parent.timestamp_millis(),
                draft.environment.timestamp.to(),
                attributes.timestamp_millis(),
            )
        {
            attributes.set_timestamp_millis(last);
        }
        metrics::histogram!("tempo_quitter_ready").record(draft.count as f64);
        tracing::info!(target: "payload_builder::quitter", head=%draft.parent, ready = draft.count, ready_at_claim, ?startup_wait, claim_us=claimed_at.elapsed().as_micros(),
            reused = draft.reused, retried = draft.retried, misses = draft.misses, delivered,
            quiet_us = last_progress.elapsed().as_micros(), in_flight = draft.in_flight.load(Ordering::Relaxed),
            "froze pool prefix");
        Some(draft)
    }
}

/// Treat a pause as an empty pool only if workers have no outstanding batches.
fn quiet(elapsed: Duration, in_flight: bool) -> bool {
    elapsed >= Duration::from_millis(if in_flight { 25 } else { 6 })
}

/// At a second boundary, the last millisecond of the prepared second preserves
/// the transaction environment. Never cross a fork or regress the parent clock.
fn freeze_timestamp(spec: &TempoChainSpec, parent: u64, predicted: u64, wall: u64) -> Option<u64> {
    let last = predicted.checked_mul(1000)?.checked_add(999)?;
    (last > parent
        && last < wall
        && wall - last <= 500
        && spec.tempo_hardfork_at(predicted) == spec.tempo_hardfork_at(wall / 1000))
    .then_some(last)
}

/// Only the trie needs the final value of each slot. The BAL and receipts still
/// record every intermediate write. Never combine across an account lifecycle change.
#[derive(Debug, Default)]
pub(super) struct RootUpdates {
    sealed: Vec<StateUpdate>,
    tail: StateUpdate,
    positions: Vec<U256Map<usize>>,
    count: usize,
}

impl RootUpdates {
    fn push(&mut self, update: StateUpdate) {
        let barrier = update.accounts.len() > 16
            || update.accounts.iter().any(|a| {
                a.wiped
                    || a.created
                    || a.current.is_none()
                    || a.current != a.original
                    || a.storage.len() > 64
            });
        if barrier || self.count == 64 || self.tail.accounts.len() + update.accounts.len() > 32 {
            self.flush();
        }
        if barrier {
            self.sealed.push(update);
            return;
        }
        self.count += 1;
        for mut account in update.accounts {
            let Some(index) = self
                .tail
                .accounts
                .iter()
                .position(|a| a.address == account.address)
            else {
                let i = self.tail.accounts.len();
                if self.positions.len() == i {
                    self.positions.push(U256Map::default());
                }
                self.positions[i].extend(
                    account
                        .storage
                        .iter()
                        .enumerate()
                        .map(|(j, (k, _))| (*k, j)),
                );
                self.tail.accounts.push(account);
                continue;
            };
            let slots = &mut self.tail.accounts[index].storage;
            for (key, slot) in account.storage.drain(..) {
                let j = *self.positions[index].entry(key).or_insert(slots.len());
                if j == slots.len() {
                    slots.push((key, slot));
                } else {
                    slots[j].1.present_value = slot.present_value;
                }
            }
        }
    }

    fn flush(&mut self) {
        for map in self.positions.iter_mut().take(self.tail.accounts.len()) {
            map.clear();
        }
        if !self.tail.is_empty() {
            self.sealed.push(mem::take(&mut self.tail));
        }
        self.count = 0;
    }

    pub(super) fn drain(&mut self) -> Vec<StateUpdate> {
        self.flush();
        mem::take(&mut self.sealed)
    }
}

/// A completely committed prefix at a transaction boundary. The sender is held by
/// the slot, not by a worker: freezing it also finishes the two ordered roots.
#[derive(Debug)]
pub(super) struct Draft {
    // Once a hook consumes any updates, no second proposal can use this prefix.
    claimed: bool,
    parent: B256,
    environment: TempoBlockEnv,
    /// Exact pre-execution reads and writes used to seed the speculative prefix.
    pub(super) pre_execution: Option<Bal>,
    closed: Arc<AtomicBool>,
    /// A pacing hint only. Readiness is still determined by the published prefix.
    in_flight: Arc<AtomicBool>,
    /// Movable receipts, block state, overlay, gas counters and in-progress BAL.
    pub(super) execution: PreparedExecution,
    /// State-root stream, in commit order, including pre-execution.
    pub(super) updates: Arc<Mutex<RootUpdates>>,
    /// Only published transactions are sent to this task.
    pub(super) roots_tx: Sender<(BestTransaction, TempoReceipt)>,
    /// Precomputed transaction and receipt roots for exactly this prefix.
    pub(super) roots_rx: oneshot::Receiver<RootsTaskResult>,
    /// Exact writer prefix, not the scratch overlay that can run ahead of it.
    hashes: Option<Vec<B256>>,
    /// Transaction count (not the number of attempts).
    pub(super) count: u64,
    /// Gas charged to block capacity.
    pub(super) gas: u64,
    /// State gas charged to users.
    pub(super) state_gas: u64,
    /// Gas charged to the general lane.
    pub(super) general_gas: u64,
    /// Transactions qualifying for the payment lane.
    pub(super) payments: u64,
    /// Included transactions with status 0.
    pub(super) reverted: u64,
    /// Fees actually credited to the proposer.
    pub(super) fees: U256,
    /// Encoded block body bytes, excluding the outer headers.
    pub(super) tx_bytes: usize,
    /// Stop after the first transaction that reaches this size.
    prefix_limit: usize,
    slh: usize,
    bal_budget: usize,
    reused: usize,
    retried: usize,
    misses: usize,
}

// MILLIS was removed at T1C. No T16 transaction observes the subsecond header
// field. Compare the entire remainder, including future additions to the environment.
fn compatible(mut expected: TempoBlockEnv, env: &TempoEvmEnv) -> bool {
    expected.ext.timestamp_millis_part = env.block.ext.timestamp_millis_part;
    env.spec.is_t16() && expected == env.block
}

impl Draft {
    pub(super) fn matches(&self, env: &TempoEvmEnv, overhead: usize) -> bool {
        compatible(self.environment, env) && overhead + self.tx_bytes <= MAX_RLP_BLOCK_SIZE
    }

    /// Starts a read-only pool scan. Only the sealed block that consumes this
    /// draft can receive the result, after its final hash is known.
    pub(super) fn preselect<P>(
        &mut self,
        pool: TempoTransactionPool<P>,
        runtime: &TaskExecutor,
        proposer: B256,
        timestamp: u64,
    ) -> Option<Receiver<Selection>>
    where
        P: StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
    {
        let hashes = self.hashes.take()?;
        let basefee = tempo_t7_next_block_base_fee(self.environment.basefee.to(), self.gas);
        let started = Instant::now();
        let (send, receive) = bounded(0);
        runtime.spawn_blocking_task_fn_detached(move || {
            if started.elapsed() >= HANDOFF_LIMIT {
                return;
            }
            // Tempo orders by base fee only. The binding round recomputes and
            // checks it along with the second used for pool validity filtering.
            let best = pool.best_transactions_for_block(
                BestTransactionsAttributes::base_fee(basefee),
                timestamp,
            );
            let mut selection = Selection {
                proposer,
                timestamp,
                basefee,
                mined: hashes.into_iter().collect(),
                skipped: 0,
                buffered: Vec::with_capacity(2 * BATCH),
                best: Box::new(best),
                started,
                scan: Duration::ZERO,
            };
            selection.scan();
            metrics::histogram!("tempo_quitter_handoff_scan_seconds").record(selection.scan);
            // A rendezvous leaves ownership with this task. If consensus
            // changes parent without consuming the iterator, it expires here.
            let timeout = HANDOFF_LIMIT.saturating_sub(started.elapsed());
            if send.send_timeout(selection, timeout).is_err() {
                metrics::counter!("tempo_quitter_handoff_dropped_total").increment(1);
            }
        });
        Some(receive)
    }

    /// Called only on detached results. Never run an EVM transaction or read a provider
    /// inside this critical section. A limit cuts the prefix before this transaction.
    fn append(
        &mut self,
        ordered: &mut TempoBlockExecutor<'_>,
        tx: BestTransaction,
        result: TempoTxResult,
        reused: bool,
    ) -> Result<bool, PayloadBuilderError> {
        let payment = tx.transaction.is_payment_v3();
        let slh = tx
            .transaction
            .inner()
            .as_aa()
            .map_or(0, AASigned::slh_dsa_verification_count);
        let tx_len = block_transaction_length(&tx.transaction, tx.transaction.encoded_length());
        let gas = result.block_gas_used();
        let state_gas = result.state_gas_used();
        let fee = result.validator_fee();
        if !self.execution.fits_lane(&result)
            || self.count as usize + SYSTEM_TX_COUNT >= MAX_BLOCK_TRANSACTIONS
            || self.slh + slh > MAX_BLOCK_SLH_DSA_VERIFICATIONS
            || self.tx_bytes + tx_len + FRAME_RESERVE > MAX_RLP_BLOCK_SIZE
        {
            return Ok(false);
        }
        ordered.swap_execution(&mut self.execution);
        let accepted = (|| {
            if ordered
                .validate_transaction_gas_limit(tx.gas_limit())
                .is_err()
            {
                return Ok(false);
            }
            let mut added = 0;
            if let Some(list) = ordered.evm().state().bal_builder() {
                // Reserve for distinct keys once, and per-index values on every write.
                // The exact encoded size is still checked before publication.
                for change in result.pending_state().account_changes() {
                    let account = list.accounts.get(&change.address);
                    if account.is_none() {
                        added += 56;
                    }
                    if change.original != change.current {
                        added += 64;
                    }
                    if let Some((_, code)) = change.code {
                        added += code.original_bytes().len() + 16;
                    }
                    for (key, slot) in &change.storage.slots {
                        if account.is_none_or(|a| !a.storage.storage.contains_key(key)) {
                            added += 40;
                        }
                        if slot.value.original != slot.value.current {
                            added += 7 + slot.value.current.byte_len();
                        }
                    }
                }
                if self.count != 0 && self.bal_budget + added + FRAME_RESERVE > MAX_BAL_BYTES {
                    return Ok(false);
                }
                if result.changes_account_extension() {
                    // Cannot convey a configurable-account update in this version of EIP-7928.
                    ordered.evm_mut().state_mut().take_bal_builder();
                }
            }
            // Use the same section admission, gas accounting, receipt and BAL writer as
            // serial execution. This call consumes the pending state; it never executes.
            match ordered.commit_transaction(result) {
                Ok(_) => {}
                Err(BlockExecutionError::Validation(BlockValidationError::InvalidTx {
                    error,
                    ..
                })) if matches!(
                    TempoInvalidTransaction::from_invalid_tx_error(error.as_ref()),
                    Some(TempoInvalidTransaction::ExpiringNonceReplay)
                ) =>
                {
                    // Later results may already depend on this transaction.
                    // Keep only the prefix before the replay.
                    metrics::counter!("tempo_quitter_replay_cut_total").increment(1);
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            }
            let receipt = ordered
                .receipts()
                .last()
                .expect("a successful commit appends one receipt");
            self.reverted += u64::from(!receipt.success);
            if let Some(hashes) = &mut self.hashes {
                hashes.push(*tx.hash());
            }
            self.roots_tx
                .send((tx, receipt.clone()))
                .map_err(|_| PayloadBuilderError::MissingPayload)?;
            self.count += 1;
            self.payments += u64::from(payment);
            self.gas += gas;
            self.state_gas += state_gas;
            if !payment {
                self.general_gas += gas;
            }
            self.fees += fee;
            self.slh += slh;
            self.tx_bytes += tx_len;
            self.bal_budget += added;
            self.reused += usize::from(reused);
            self.retried += usize::from(!reused);
            Ok(true)
        })();
        ordered.swap_execution(&mut self.execution);
        accepted
    }
}

/// Speculative spending limits belong to one round, never to the parent read cache.
/// Workers can miss writes: ordered import checks the entire read set before reuse.
#[derive(Default)]
struct SpendingHints {
    /// The serial writer never waits on a reader, even for a shared access key.
    shards: [Mutex<B256Map<U256>>; 32],
}

impl SpendingHints {
    fn observe(&self, state: &evm2::evm::PendingState) {
        let Some(account) = state.account_changes_for(&ACCOUNT_KEYCHAIN_ADDRESS) else {
            return;
        };
        if account.storage.wiped {
            for shard in &self.shards {
                if let Some(mut writes) = shard.try_lock() {
                    writes.clear();
                }
            }
        }
        for (&key, slot) in &account.storage.slots {
            if slot.value.original != slot.value.current
                && let Some(mut writes) = self.shards[key.byte(0) as usize % 32].try_lock()
                && writes.len() < MAX_CANDIDATES / 32
            {
                writes.insert(B256::from(key), slot.value.current);
            }
        }
    }
}

/// Separate candidate spending-limit writes by one worker wave. This is a
/// selection hint, not a dependency: if the pool runs dry, drain immediately.
fn next_spend(
    earliest: &mut AddressMap<usize>,
    sender: Address,
    selected: usize,
    wave: usize,
) -> usize {
    let next = earliest.entry(sender).or_default();
    let due = selected.max(*next);
    *next = due + wave;
    due
}

const PARENT_SHARDS: usize = 256;
const READS_PER_SHARD: usize = 512;

/// One generation of parent reads. No provider, EVM result or speculative write
/// can enter this table. At most 131072 address-slot pairs per parent.
struct ParentReads {
    hash: DefaultHashBuilder,
    shards: Box<[RwLock<HashMap<(Address, U256), U256>>]>,
    hits: std::sync::atomic::AtomicUsize,
    opens: std::sync::atomic::AtomicUsize,
    open_ns: std::sync::atomic::AtomicU64,
}

impl Default for ParentReads {
    fn default() -> Self {
        Self {
            hash: DefaultHashBuilder::default(),
            shards: (0..PARENT_SHARDS).map(|_| RwLock::default()).collect(),
            hits: Default::default(),
            opens: Default::default(),
            open_ns: Default::default(),
        }
    }
}

impl ParentReads {
    fn shard(&self, address: Address, key: U256) -> &RwLock<HashMap<(Address, U256), U256>> {
        // Slots from different accounts can share the same low key byte.
        &self.shards[self.hash.hash_one((address, key)) as usize % PARENT_SHARDS]
    }

    fn get(&self, address: Address, key: U256) -> Option<U256> {
        self.shard(address, key)
            .try_read()?
            .get(&(address, key))
            .copied()
    }

    fn insert(&self, address: Address, key: U256, value: U256) {
        if let Some(mut shard) = self.shard(address, key).try_write()
            && shard.len() < READS_PER_SHARD
        {
            shard.insert((address, key), value);
        }
    }
}

/// State from exactly one preceding proposal attempt.
#[derive(Default)]
struct History {
    /// Values observed below the speculative prefix.
    reads: Arc<ParentReads>,
    /// The prediction was executed on this head.
    head: B256,
    /// Ordered results and whether they used the payment lane.
    ready: B256Map<bool>,
    /// Whether this node handed a prefix to consensus.
    claimed: bool,
}

struct Round<P> {
    /// Bounded independent reads and redirects for this builder.
    jobs: Sender<BatchJob>,
    /// One warm worker across all parents. A blocked or unavailable lane falls back to jobs.
    lane: Sender<BatchJob>,
    /// Maximum submitted batches in one round.
    concurrency: usize,
    target: Queue,
    stream: watch::Receiver<Option<SpeculationParent>>,
    runtime: TaskExecutor,
    pool: TempoTransactionPool<P>,
    provider: P,
    evm_config: TempoEvmConfig,
    config: TempoPayloadBuilderConfig,
    parent: SpeculationParent,
    start: Instant,
    closed: Arc<AtomicBool>,
}

impl<P> Round<P>
where
    P: StateProviderFactory + ChainSpecProvider<ChainSpec = TempoChainSpec> + Clone + 'static,
{
    fn active(&self) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.start.elapsed() < ROUND_LIMIT
            && matches!(self.stream.has_changed(), Ok(false))
    }

    fn prepare(
        &self,
        penalties: &B256Map<u8>,
        updated: &mut B256Map<u8>,
        prior: &History,
        history: &mut History,
    ) -> Result<(), PayloadBuilderError> {
        let parent = self.parent.block.sealed_block().sealed_header();
        debug!(target: "payload_builder::quitter", head=%parent.hash(), observed_ms=self.parent.observed_millis,
            "starting speculative round");
        let timestamp_millis = self.parent.observed_millis.max(
            parent
                .timestamp_millis()
                .checked_add(1)
                .ok_or_else(|| PayloadBuilderError::Other("parent timestamp overflow".into()))?,
        );
        let timestamp = timestamp_millis / 1000;
        let spec = self.provider.chain_spec();
        if !spec.is_t16_active_at_timestamp(timestamp) {
            return Ok(());
        }
        // During activation the executor must consult frozen pre-T16 storage
        // at commit. The speculative writer has no backing provider.
        if tempo_evm::expiring_nonces::t16_activation_window(
            spec.as_ref(),
            timestamp,
            spec.tempo_hardfork_at(timestamp),
        ) {
            return Ok(());
        }
        let block_limit = self.config.gas_limit_with_target(parent.gas_limit(), None);
        let attrs = TempoNextBlockEnvAttributes {
            inner: NextBlockEnvAttributes {
                timestamp,
                suggested_fee_recipient: Address::ZERO,
                gas_limit: block_limit,
                prev_randao: B256::ZERO,
                parent_beacon_block_root: Some(B256::ZERO),
                withdrawals: Some(Default::default()),
                extra_data: Default::default(),
                slot_number: None,
            },
            general_gas_limit: spec.general_gas_limit_at(timestamp, block_limit, 0),
            shared_gas_limit: 0,
            timestamp_millis_part: timestamp_millis % 1000,
            consensus_context: None,
        };
        let mut env = self
            .evm_config
            .next_evm_env(parent, &attrs)
            .map_err(PayloadBuilderError::other)?;
        // Pool snapshotting is independent of BAL decoding and opening the
        // parent state. Both must be ready before dispatch, not one before the other.
        let (post_state, source, mined, mut best, skipped, pool_time, parent_time) =
            std::thread::scope(|scope| {
                let pool_job = scope.spawn(|| {
                    let t = Instant::now();
                    let basefee = env.block.basefee.to();
                    let transactions = &self.parent.block.body().transactions;
                    if self.config.quitter_handoff
                        && let Some(selection) = self.target.take_selection(parent.hash())
                    {
                        if selection.matches(
                            self.parent.proposer, timestamp, basefee, transactions.len(),
                        ) {
                            let Selection {
                                mined, skipped, buffered, best, started, scan, ..
                            } = selection;
                            metrics::counter!("tempo_quitter_handoff_hit_total").increment(1);
                            debug!(target: "payload_builder::quitter", head=%parent.hash(), skipped,
                                buffered=buffered.len(), ?scan, age=?started.elapsed(), "bound pool handoff");
                            let best: Box<dyn Iterator<Item = BestTransaction> + Send> =
                                Box::new(buffered.into_iter().chain(best));
                            return (mined, best, skipped, t.elapsed());
                        }
                        metrics::counter!("tempo_quitter_handoff_stale_total").increment(1);
                        self.runtime.spawn_drop(selection);
                    }
                    let mined = if matches!(&self.parent.block, reth_primitives_traits::SealedOrRecoveredBlock::Sealed(_)) {
                        super::encode::mined_hashes(&self.runtime, transactions)
                    } else {
                        transactions.iter().map(|tx| *tx.tx_hash()).collect()
                    };
                    let hash_time = t.elapsed();
                    let best = self.pool.best_transactions_for_block(
                        BestTransactionsAttributes::new(
                            basefee,
                            Some(env.block.blob_basefee.to()),
                        ),
                        timestamp,
                    );

                    debug!(target:"payload_builder::quitter", head=%parent.hash(), hash_us=hash_time.as_micros(),
                        pool_us=t.elapsed().saturating_sub(hash_time).as_micros(), "prepared parent exclusion set");
                    let best: Box<dyn Iterator<Item = BestTransaction> + Send> = Box::new(best);
                    (mined, best, 0, t.elapsed())
                });
                let t = Instant::now();
                let mut post_state = Parent::new(
                    &self.parent,
                    attrs.clone(),
                    &self.runtime,
                    self.target.local_output(parent.hash()),
                )?;
                if post_state.overlay.is_some() && post_state.base == prior.head {
                    post_state.previous = Some(prior.reads.clone());
                }
                post_state.reads = history.reads.clone();
                let source = post_state.open(&self.provider)?;

                let parent_time = t.elapsed();
                let (mined, best, skipped, pool_time) = pool_job
                    .join()
                    .map_err(|_| PayloadBuilderError::Other("pool snapshot panicked".into()))?;
                Ok::<_, PayloadBuilderError>((
                    post_state,
                    source,
                    mined,
                    best,
                    skipped,
                    pool_time,
                    parent_time,
                ))
            })?;
        let mut general_left = attrs.general_gas_limit;
        let ctx = self
            .evm_config
            .context_for_next_block(parent, attrs)
            .map_err(PayloadBuilderError::other)?;
        let evm = BlockExecutorFactory::evm_with_env(&self.evm_config, source, env.clone());
        let mut ordered = self.evm_config.create_executor(evm, ctx);
        ordered.enable_block_access_list_builder();
        // This lookup must use the live EVM, just like the pre-execution check: its
        // validator slots are BAL reads at index zero, even on an empty block. Leave
        // the consensus key unset until after the history call because the final
        // boundary DKG outcome is not available until proposal.
        env.block.beneficiary = ordered
            .evm_mut()
            .proposer_fee_recipient(env.spec, env.block.number, self.parent.proposer)
            .map_err(PayloadBuilderError::other)?
            .ok_or_else(|| PayloadBuilderError::Other("unknown speculative proposer".into()))?;
        ordered.evm_mut().set_block(env.block);
        let updates = Arc::new(Mutex::new(RootUpdates::default()));
        let publish_stream = updates.clone();
        let stream = updates.clone();
        let track_root = !self.config.skip_state_root;
        if track_root {
            ordered.set_state_hook(move |update| stream.lock().push(update));
        }
        ordered.apply_pre_execution_changes()?;
        env.block.ext.proposer_public_key = Some(
            self.parent
                .proposer
                .try_into()
                .map_err(|_| PayloadBuilderError::Other("invalid proposer key".into()))?,
        );
        ordered.evm_mut().set_block(env.block);
        // Drop the snapshot. The hot retry loop cannot block on divergent reads.
        let missing = NoProvider::default();
        ordered.evm_mut().overlay_db_mut().db = Box::new(Db::new(missing.clone()));
        let head = parent.hash();
        history.head = head;
        let mut repeat = 0usize;
        let mut repeat_pay = 0usize;
        let successor = parent.parent_hash() == prior.head;
        let mut overlap = 0usize;
        let mut overlap_pay = 0usize;
        if successor {
            for hash in &mined {
                if let Some(payment) = prior.ready.get(hash) {
                    overlap += 1;
                    overlap_pay += usize::from(*payment);
                }
            }
        }
        if !self.active() {
            return Ok(());
        }
        // Pool iteration, lane selection and duplicate filtering are independent
        // of ordered conflict resolution. Queue only references, not EVM state.
        let (feed, candidates) = bounded(2 * self.concurrency);
        let (stop, stopped) = bounded::<()>(0);
        let closed = self.closed.clone();
        let mined_count = mined.len();
        // A received BAL can precede execution of the parent. Its predecessor's
        // set still filters older replays; the writer checks the exact parent.
        let sets = self.evm_config.expiring_nonce_sets();
        let parent_nonces = sets
            .authoritative(head)
            .or_else(|| sets.authoritative(parent.parent_hash()));
        let fork = env.spec;
        let penalties_for_feed = penalties.clone();
        let wave = BATCH * (self.concurrency + self.concurrency / 2);
        let selector = std::thread::Builder::new()
            .name("quitter-pool".into())
            .spawn(move || {
                let penalties = penalties_for_feed;
                let mut seen = B256Set::default();
                let mut seen_nonces = B256Set::default();
                let mut delayed = BTreeMap::new();
                let mut spaced = BTreeMap::new();
                let mut earliest = AddressMap::default();
                let mut general = VecDeque::<BestTransaction>::new();
                let mut examined = skipped;
                let mut selected = 0usize;
                'feed: while selected < MAX_CANDIDATES && !closed.load(Ordering::Relaxed) {
                    let mut batch = Vec::with_capacity(BATCH);
                    while batch.len() < BATCH && selected < MAX_CANDIDATES {
                        if examined.is_multiple_of(BATCH)
                            && (closed.load(Ordering::Relaxed)
                                || matches!(
                                    stopped.try_recv(),
                                    Err(crossbeam_channel::TryRecvError::Disconnected)
                                ))
                        {
                            break 'feed;
                        }
                        // A run of mutually conflicting contracts can monopolize every
                        // worker before the payment lane sees even one candidate. Keep
                        // one in four dispatch slots for the deferred lane, preserving
                        // its fee order. Never defer a sequential nonce this way.
                        let prefer_payment =
                            !selected.is_multiple_of(4) && general.len() < LANE_LOOKAHEAD;
                        let next = if !prefer_payment && !general.is_empty() {
                            general.pop_front()
                        } else if spaced
                            .first_key_value()
                            .is_some_and(|(&(due, _), _)| due <= selected)
                        {
                            spaced.pop_first().map(|(_, tx)| tx)
                        } else if delayed
                            .first_key_value()
                            .is_some_and(|(&(due, _), _)| due <= examined)
                        {
                            delayed.pop_first().map(|(_, tx)| tx)
                        } else if examined < MAX_CANDIDATES * 2
                            && let Some(tx) = best.next()
                        {
                            examined += 1;
                            let hash = *tx.hash();
                            if mined.contains(&hash) || !seen.insert(hash) {
                                continue;
                            }
                            if let Some(entry) =
                                ExpiringNonce::from_tx(tx.transaction.inner(), tx.sender(), fork)
                                && !select_nonce(&mut seen_nonces, parent_nonces.as_ref(), entry)
                            {
                                continue;
                            }
                            if let Some(&strikes) = penalties.get(&hash) {
                                delayed.insert(
                                    (
                                        examined
                                            + backoff(
                                                tx.transaction.priority_fee_or_price(),
                                                strikes,
                                            ),
                                        examined,
                                    ),
                                    tx,
                                );
                                continue;
                            }
                            if tx.transaction.is_expiring_nonce()
                                && tx.transaction.is_payment_v3()
                                && tx
                                    .transaction
                                    .inner()
                                    .as_aa()
                                    .is_some_and(|aa| aa.signature().is_keychain())
                            {
                                let due = next_spend(&mut earliest, tx.sender(), selected, wave);
                                if due > selected {
                                    spaced.insert((due, examined), tx);
                                    continue;
                                }
                            }
                            Some(tx)
                        } else {
                            delayed
                                .pop_first()
                                .or_else(|| spaced.pop_first())
                                .map(|(_, tx)| tx)
                        };
                        let tx = if let Some(tx) = next {
                            if prefer_payment
                                && tx.transaction.is_expiring_nonce()
                                && !tx.transaction.is_payment_v3()
                            {
                                general.push_back(tx);
                                continue;
                            }
                            tx
                        } else if let Some(tx) = general.pop_front() {
                            tx
                        } else {
                            break;
                        };
                        batch.push(tx);
                        selected += 1;
                    }
                    if batch.is_empty() {
                        // BestTransactions also yields live arrivals after an empty poll.
                        if examined >= MAX_CANDIDATES * 2
                            || !matches!(stopped.recv_timeout(POLL), Err(RecvTimeoutError::Timeout))
                        {
                            break;
                        }
                    } else if feed.send(batch).is_err() {
                        break;
                    }
                }
                general.len()
            })
            .map_err(PayloadBuilderError::other)?;
        let (roots_tx, roots_rx) = super::spawn_roots_task(&self.runtime);
        let pre_execution = ordered.evm().state().bal_builder().cloned();
        let execution = ordered.prepare_execution();
        let active_batches = Arc::<AtomicBool>::default();
        let prefix_limit = self.target.prefix_limit(self.config.quitter_initial_bytes);
        let old = self.target.0.draft.lock().replace(Draft {
            prefix_limit,
            claimed: false,
            in_flight: active_batches.clone(),
            parent: head,
            environment: env.block,
            pre_execution,
            closed: self.closed.clone(),
            execution,
            updates,
            roots_tx,
            roots_rx,
            hashes: self.config.quitter_handoff.then(Vec::new),
            count: 0,
            payments: 0,
            gas: 0,
            general_gas: 0,
            state_gas: 0,
            fees: U256::ZERO,
            reverted: 0,
            tx_bytes: 0,
            slh: 0,
            bal_budget: 0,
            reused: 0,
            retried: 0,
            misses: 0,
        });
        self.runtime.spawn_drop(old);
        // Receipts, BAL updates and state hooks are independent of the next
        // conflict check. Keep at most sixteen batches ahead of the published prefix.
        // Proposal takes the prefix under the existing lock and never joins this thread.
        let (send, receive) = bounded::<(BestTransaction, TempoTxResult, bool, usize)>(16 * BATCH);
        let config = self.evm_config.clone();
        let publish_env = env.clone();
        let queue = self.target.clone();
        let closed = self.closed.clone();
        let publish_parent = post_state.clone();
        let origin = self.start;
        let parents = self.stream.clone();
        let publisher = std::thread::Builder::new().name("quitter-writer".into()).spawn(move || -> Result<Duration, PayloadBuilderError> {
            let context = config
                .context_for_next_block(&publish_parent.header, publish_parent.attrs.clone())
                .map_err(PayloadBuilderError::other)?;
            let evm = BlockExecutorFactory::evm_with_env(
                &config,
                Db::new(NoProvider::default()),
                publish_env,
            );
            let mut writer = config.create_executor(evm, context);
            if track_root {
                writer.set_state_hook(move |update| publish_stream.lock().push(update));
            }
            let mut work = Duration::ZERO;
            let mut loaded_nonces = false;
            for (tx, result, direct, misses) in receive {
                if !loaded_nonces && tx.transaction.is_expiring_nonce() {
                    // A remote parent may still be in verification. Never rebuild
                    // its set from the provider while holding the proposal lock.
                    while !config.expiring_nonce_sets().contains(head) {
                        if closed.load(Ordering::Relaxed) || origin.elapsed() >= ROUND_LIMIT
                            || !matches!(parents.has_changed(), Ok(false))
                        {
                            return Ok(work);
                        }
                        std::thread::sleep(POLL);
                    }
                    loaded_nonces = true;
                }
                let tick = Instant::now();
                let mut slot = queue.0.draft.lock();
                let Some(current) = slot
                    .as_mut()
                    .filter(|draft| Arc::ptr_eq(&draft.closed, &closed))
                else {
                    break;
                };
                current.misses = misses;
                if !current.append(&mut writer, tx, result, direct)? {
                    break;
                }
                let count = current.count;
                let bytes = current.tx_bytes;
                drop(slot);
                work += tick.elapsed();
                if bytes >= prefix_limit {
                    metrics::counter!("tempo_quitter_prefix_limited_total").increment(1);
                    debug!(target: "payload_builder::quitter", %head, bytes, count, prefix_limit,
                        "reached initial proposal byte limit");
                    break;
                }
                if count == 1 || count.is_multiple_of(1024) {
                    debug!(target: "payload_builder::quitter", %head, count, age_us=origin.elapsed().as_micros(),
                        writer_us=work.as_micros(), "published speculative milestone");
                }
            }
            Ok(work)
        }).map_err(PayloadBuilderError::other)?;
        // Bound stale work: every queued batch ages observations of shared contracts.
        let concurrency = self.concurrency + self.concurrency / 2;
        let (done, completed) = bounded(concurrency);
        let mut inflight = 0;
        let mut submitted = 0;
        let mut exhausted = false;
        let mut bytes = 0;
        // Order by eligibility, then FIFO. A repeatedly divergent transaction must
        // not pin a higher-tipped retry behind it just because it arrived first.
        let mut retries = BTreeMap::new();
        let mut diverted = VecDeque::<(BestTransaction, Inputs)>::new();
        const WINDOW: usize = 24;
        let mut chain = VecDeque::<(BestTransaction, Inputs)>::new();
        let mut chain_busy = false;
        let mut previous = Cache::default();
        let (chain_send, chain_recv) = bounded(WINDOW + 1);
        let mut chain_start = Instant::now();
        let mut fetched = B256Set::default();
        let mut stragglers = VecDeque::<BestTransaction>::new();
        let mut idle_io = Duration::ZERO;
        let mut idle_attempts = 0;
        let mut idle_db = None;
        let mut progress = 0usize;
        let mut reused = 0;
        let mut retried = 0;
        let mut misses = 0;
        let mut ready = Vec::with_capacity(BATCH);
        // Worker time overlaps the consumer; the other counters partition its wall time.
        let setup = self.start.elapsed();
        let mut dispatch = Duration::ZERO;
        let mut busy_wait = Duration::ZERO;
        let mut idle_wait = Duration::ZERO;
        let mut import = Duration::ZERO;
        let mut retry_time = Duration::ZERO;
        let mut publish = Duration::ZERO;
        let mut worker_time = Duration::ZERO;
        let mut cold = 0;
        let mut divergent = 0;
        let mut redirected_reused = 0;
        let mut reasons = [[[0u32; 15]; 2]; 3];
        let mut nanos = [[0u128; 2]; 3];
        let mut serial = [(0u32, 0u128); 3];
        let class = |tx: &BestTransaction| {
            if tx.transaction.is_payment_v3() {
                0
            } else if tx
                .transaction
                .inner()
                .as_aa()
                .is_some_and(|a| a.tx().calls.len() > 1)
            {
                1
            } else {
                2
            }
        };

        // The writer trails this overlay. Skip a general-lane overflow before
        // its writes can affect later payments, rather than ending both lanes.
        let mut admit = |tx: &BestTransaction, result: &TempoTxResult| {
            reserve_general(
                &mut general_left,
                tx.transaction.is_payment_v3(),
                result.block_gas_used(),
            )
        };
        let mut invalid = 0;
        let mut chain_time = Duration::ZERO;
        let mut chain_count = 0usize;
        let mut chain_throttled = Duration::ZERO;
        let mut pool_starved = Duration::ZERO;
        let mut saturated = Duration::ZERO;
        let mut backlog = 0usize;
        let mut available = 0usize;
        let mut checks = 0usize;
        let mut chain_windows = 0usize;
        let mut chain_span = Duration::ZERO;
        let mut chain_build = Duration::ZERO;
        let mut longest_wait = Duration::ZERO;
        let mut claimed = false;
        let mut standby = Duration::ZERO;
        'prepare: while self.active() && bytes < MAX_WORK_BYTES {
            // Only one validator will publish this prefix. Keep a ready reserve
            // while verifying, then yield CPU to verification and gossip until
            // consensus actually requests our draft.
            if !claimed && reused + retried >= MAX_CANDIDATES * 3 / 4 {
                claimed = self
                    .target
                    .0
                    .draft
                    .lock()
                    .as_ref()
                    .is_some_and(|draft| draft.claimed);
                if !claimed {
                    let tick = Instant::now();
                    std::thread::sleep(POLL);
                    standby += tick.elapsed();
                    continue;
                }
            }
            let phase = Instant::now();
            while inflight < concurrency && self.active() {
                let chained =
                    !chain_busy && !chain.is_empty() && (chain.len() >= WINDOW || inflight == 0);
                let retry = !chained && !diverted.is_empty();
                let mut batch = Vec::new();
                let prediction = if chained || retry {
                    // A redirected batch already knows most of its read set. Copy those
                    // slots from the ordered prefix once, not under the writer lock per SLOAD.
                    let (pending, limit, mut overlay) = if chained {
                        chain_busy = true;
                        chain_start = Instant::now();
                        chain_windows += 1;
                        (&mut chain, WINDOW, mem::take(&mut previous))
                    } else {
                        (&mut diverted, BATCH, Cache::default())
                    };
                    batch.reserve(limit);
                    let live = &ordered.evm_mut().overlay_db_mut().cache;
                    for (tx, inputs) in pending.drain(..pending.len().min(limit)) {
                        // Preserve unknown parent reads but never let a stale first pass
                        // override a previously committed write or a storage wipe.
                        for (address, info) in inputs.accounts {
                            let current = live.accounts.get(&address).cloned().unwrap_or(info);
                            overlay.accounts.insert(address, current);
                        }
                        overlay.contracts.extend(inputs.contracts);
                        let mut slots = inputs.slots.into_iter();
                        for (address, n) in inputs.storage {
                            let view = live.storage.get(&address);
                            let dst = overlay.storage.entry(address).or_default();
                            for (key, value) in slots.by_ref().take(n) {
                                let actual = view
                                    .and_then(|v| {
                                        v.slots
                                            .get(&key)
                                            .copied()
                                            .or_else(|| v.wiped.then_some(U256::ZERO))
                                    })
                                    .unwrap_or(value);
                                dst.slots.insert(key, actual);
                            }
                        }
                        batch.push(tx);
                    }
                    if chained {
                        chain_build += chain_start.elapsed();
                        Prediction::Window(self.target.clone(), overlay)
                    } else {
                        Prediction::Redirect(self.target.clone(), overlay)
                    }
                } else {
                    if chain.len() < 96 || chain_start.elapsed() > Duration::from_millis(12) {
                        match candidates.try_recv() {
                            Ok(next) => batch = next,
                            Err(crossbeam_channel::TryRecvError::Empty) => {}
                            Err(crossbeam_channel::TryRecvError::Disconnected) => exhausted = true,
                        }
                        submitted += batch.len();
                        if successor {
                            for tx in &batch {
                                if let Some(payment) = prior.ready.get(tx.hash()) {
                                    repeat += 1;
                                    repeat_pay += usize::from(*payment);
                                }
                            }
                        }
                    }
                    Prediction::Independent(self.target.clone())
                };
                if batch.is_empty() {
                    if !chain_busy && !chain.is_empty() && (chain.len() >= WINDOW || inflight == 0)
                    {
                        continue;
                    }
                    break;
                }
                if inflight == 0 {
                    active_batches.store(true, Ordering::Relaxed);
                }
                inflight += 1;
                let provider = self.provider.clone();
                let post_state = post_state.clone();
                let evm_config = self.evm_config.clone();
                let env = env.clone();
                let done = if chained {
                    chain_send.clone()
                } else {
                    done.clone()
                };
                let closed = self.closed.clone();
                let span = Span::current();
                let execute: BatchJob = Box::new(move |worker| {
                    let _entered = span.enter();
                    let result = execute_batch(
                        worker,
                        &provider,
                        &post_state,
                        &evm_config,
                        &env,
                        batch,
                        &closed,
                        prediction,
                        |work| !chained || done.try_send((true, false, Ok(vec![work]))).is_ok(),
                    );
                    if done.try_send((chained, true, result)).is_err() {
                        debug!(target: "payload_builder::quitter", "discarded superseded batch");
                    }
                });
                let submitted_job = if chained {
                    self.lane
                        .try_send(execute)
                        .or_else(|err| self.jobs.try_send(err.into_inner()))
                } else {
                    self.jobs.try_send(execute)
                };
                if let Err(error) = submitted_job {
                    // A cut can leave stale batches in the shared queue. Let the
                    // workers discard them instead of abandoning the next parent.
                    let mut pending = error.into_inner();
                    loop {
                        if !self.active() {
                            break 'prepare;
                        }
                        match self.jobs.send_timeout(pending, POLL) {
                            Ok(()) => break,
                            Err(crossbeam_channel::SendTimeoutError::Timeout(job)) => pending = job,
                            Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => {
                                break 'prepare;
                            }
                        }
                    }
                }
            }
            dispatch += phase.elapsed();
            let idle = inflight == 0;
            if idle
                && retries.is_empty()
                && !stragglers.is_empty()
                && idle_io < MAX_IDLE_IO
                && idle_attempts < MAX_IDLE_TRANSACTIONS
            {
                // A redirect can depend on a just-written value (e.g. an append-only
                // queue's tail). If even a second prediction failed, try one transaction
                // on the exact prefix, then yield to any new arrivals. The published
                // execution has its own overlay and no provider or shared I/O lock.
                let start = Instant::now();
                if idle_db.is_none() {
                    idle_db =
                        Some(Box::new(post_state.open(&self.provider)?) as Box<dyn DynDatabase>);
                }
                if let (Some(tx), Some(db)) = (stragglers.pop_front(), idle_db.as_mut()) {
                    idle_attempts += 1;
                    mem::swap(&mut ordered.evm_mut().overlay_db_mut().db, db);
                    let outcome =
                        ordered.execute_transaction_without_commit(tx.transaction.executable());
                    mem::swap(&mut ordered.evm_mut().overlay_db_mut().db, db);
                    idle_io += start.elapsed();
                    if !self.active() {
                        break;
                    }
                    match outcome {
                        Ok(result) => {
                            if !admit(&tx, &result) {
                                continue;
                            }
                            ordered
                                .evm_mut()
                                .overlay_db_mut()
                                .commit_pending(result.pending_state());
                            post_state.spending.observe(result.pending_state());
                            if send.send((tx, result, false, misses)).is_err() {
                                break;
                            }
                            retried += 1;
                        }
                        Err(error) => {
                            tracing::trace!(target: "payload_builder::quitter", %error, "deferred until next parent");
                            ordered.evm_mut().state_mut().clear_transaction_state();
                        }
                    }
                    continue;
                }
            }
            // A long run of conflicting contracts must not turn the consumer into
            // a serial builder. Always drain available completions; the bounded
            // retry queue contains only pool references, never execution output.
            let mut from_chain = false;
            backlog += self.jobs.len();
            available += completed.len();
            checks += 1;
            let mut batch = if chain_recv.is_empty()
                && !retries.is_empty()
                && (idle || completed.is_empty() || retries.len() >= BATCH * 16)
            {
                Vec::new()
            } else {
                let phase = Instant::now();
                let result = crossbeam_channel::select_biased! {
                    recv(chain_recv) -> work => work.map_err(|_| RecvTimeoutError::Disconnected),
                    recv(completed) -> work => work.map_err(|_| RecvTimeoutError::Disconnected),
                    default(POLL) => Err(RecvTimeoutError::Timeout),
                };
                let waited = phase.elapsed();
                if idle {
                    idle_wait += waited;
                } else {
                    busy_wait += waited;
                    longest_wait = longest_wait.max(waited);
                    // Attribute each wait to the constraint that stopped further dispatch.
                    if inflight == concurrency {
                        saturated += waited;
                    } else if chain.len() >= 96 && chain_busy {
                        chain_throttled += waited;
                    } else {
                        pool_starved += waited;
                    }
                }
                match result {
                    Ok((chained, last, result)) => {
                        if chained {
                            if last {
                                chain_span += chain_start.elapsed();
                            }
                            chain_busy = !last;
                            from_chain = true;
                        }
                        if last {
                            inflight -= 1;
                            if inflight == 0 {
                                active_batches.store(false, Ordering::Relaxed);
                            }
                        }
                        result?
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if idle && (submitted == MAX_CANDIDATES || exhausted) {
                            break;
                        }
                        Vec::new()
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            };
            let phase = Instant::now();
            let empty = batch.is_empty();
            for mut work in batch.drain(..) {
                worker_time += work.execution_time;
                if from_chain {
                    chain_count += 1;
                    chain_time += work.execution_time;
                }
                bytes += work.charge;
                if bytes > MAX_WORK_BYTES || !self.active() {
                    break;
                }
                let hash = *work.tx.hash();
                let strikes = penalties
                    .get(&hash)
                    .copied()
                    .unwrap_or_default()
                    .saturating_add(1);
                let group = class(&work.tx);
                let pass = usize::from(fetched.contains(&hash));
                let mut reason = 0;
                let t = Instant::now();
                if work.warm_only {
                    chain.push_back((work.tx, work.reads));
                    continue;
                }
                let result = rebase::import(
                    &mut ordered.evm_mut().overlay_db_mut().cache,
                    &mut work.reads,
                    &work.tx,
                    work.result,
                    work.actions.as_deref(),
                    &mut reason,
                );
                nanos[group][pass] += t.elapsed().as_nanos();
                reasons[group][pass][if result.is_some() { 0 } else { reason }] += 1;
                if work.cold {
                    cold += 1;
                    updated.insert(hash, strikes);
                    metrics::counter!("tempo_quitter_cold_total").increment(1);
                }
                let direct = result.is_some();
                let result = if from_chain && !direct {
                    let t = Instant::now();
                    let outcome = ordered
                        .execute_transaction_without_commit(work.tx.transaction.executable());
                    let spent = t.elapsed();
                    serial[group].0 += 1;
                    serial[group].1 += spent.as_nanos();
                    match outcome {
                        Ok(value) => Some(value),
                        Err(error) => {
                            if missing.0.swap(false, Ordering::Relaxed) {
                                divergent += 1;
                                if stragglers.len() < MAX_IDLE_TRANSACTIONS {
                                    stragglers.push_back(work.tx);
                                }
                            } else {
                                invalid += 1;
                            }
                            updated.insert(hash, strikes);
                            misses += 1;
                            tracing::trace!(target:"payload_builder::quitter",%error,%hash,"deferred chain member");
                            ordered.evm_mut().state_mut().clear_transaction_state();
                            continue;
                        }
                    }
                } else {
                    result
                };
                if let Some(result) = result {
                    if !admit(&work.tx, &result) {
                        continue;
                    }
                    if from_chain {
                        for account in result.pending_state().account_changes() {
                            if account.address == NONCE_PRECOMPILE_ADDRESS || account.storage.wiped
                            {
                                continue;
                            }
                            previous
                                .accounts
                                .insert(account.address, account.current.cloned());
                            let view = previous.storage.entry(account.address).or_default();
                            for (&key, slot) in &account.storage.slots {
                                if slot.value.original != slot.value.current
                                    || !account.address.is_tip20()
                                {
                                    view.slots.insert(key, slot.value.current);
                                }
                            }
                        }
                    }
                    redirected_reused += usize::from(fetched.contains(&hash));
                    ordered
                        .evm_mut()
                        .overlay_db_mut()
                        .commit_pending(result.pending_state());
                    post_state.spending.observe(result.pending_state());
                    ready.push((work.tx, result, direct));
                    if direct {
                        reused += 1;
                    } else {
                        retried += 1;
                    }
                } else if !work.tx.transaction.is_payment_v3() && fetched.insert(hash) {
                    // Shared contracts often branch on a changed slot. Run their
                    // second pass in parallel on the live prefix, before spending
                    // ordered time on a retry that can only discover a new key.
                    diverted.push_back((work.tx, work.reads));
                    metrics::counter!("tempo_quitter_diverted_total").increment(1);
                } else {
                    // Never retry in the worker that encountered the conflict. Unrelated
                    // candidates go first; low tips and repeated conflicts wait longer.
                    retries.insert(
                        (
                            progress
                                + backoff(work.tx.transaction.priority_fee_or_price(), strikes),
                            progress,
                        ),
                        work.tx,
                    );
                }
                progress += 1;
            }
            import += phase.elapsed();
            let phase = Instant::now();
            let retry_limit = if idle {
                BATCH
            } else if empty {
                // Check again after a single retry when more results are in flight.
                1
            } else {
                BATCH / 4
            };
            for _ in 0..retry_limit {
                if !self.active()
                    || !retries
                        .first_key_value()
                        .is_some_and(|(&(due, _), _)| due <= progress || empty)
                {
                    break;
                }
                let Some((_, tx)) = retries.pop_first() else {
                    break;
                };
                let group = class(&tx);
                let t = Instant::now();
                let outcome =
                    ordered.execute_transaction_without_commit(tx.transaction.executable());
                serial[group].0 += 1;
                serial[group].1 += t.elapsed().as_nanos();
                match outcome {
                    Ok(result) => {
                        if !admit(&tx, &result) {
                            continue;
                        }
                        ordered
                            .evm_mut()
                            .overlay_db_mut()
                            .commit_pending(result.pending_state());
                        post_state.spending.observe(result.pending_state());
                        ready.push((tx, result, false));
                        retried += 1;
                    }
                    Err(error) => {
                        // A new cold key, invalid nonce, expired key etc. leaves the
                        // transaction in the real pool, with a penalty for the next round.
                        let hash = *tx.hash();
                        if missing.0.swap(false, Ordering::Relaxed) {
                            divergent += 1;
                            if fetched.insert(hash) {
                                diverted.push_back((tx, Inputs::default()));
                                metrics::counter!("tempo_quitter_diverted_total").increment(1);
                            } else if stragglers.len() < MAX_IDLE_TRANSACTIONS {
                                stragglers.push_back(tx);
                            }
                        } else {
                            invalid += 1;
                        }
                        updated.insert(
                            hash,
                            penalties
                                .get(&hash)
                                .copied()
                                .unwrap_or_default()
                                .saturating_add(1),
                        );
                        misses += 1;
                        tracing::trace!(target: "payload_builder::quitter", %error, %hash, "deferred transaction");
                        ordered.evm_mut().state_mut().clear_transaction_state();
                    }
                }
                progress += 1;
            }
            retry_time += phase.elapsed();
            let phase = Instant::now();
            for (tx, result, direct) in ready.drain(..) {
                history
                    .ready
                    .insert(*tx.hash(), tx.transaction.is_payment_v3());
                if send.send((tx, result, direct, misses)).is_err() {
                    break 'prepare;
                }
            }
            publish += phase.elapsed();
        }
        let retired = Instant::now();
        drop(send);
        drop(candidates);
        drop(stop);
        let deferred_general = selector
            .join()
            .map_err(|_| PayloadBuilderError::Other("pool selection panicked".into()))?;
        let writer_time = publisher
            .join()
            .map_err(|_| PayloadBuilderError::Other("prefix writer panicked".into()))??;
        history.claimed = self.closed.load(Ordering::Relaxed);
        debug!(target: "payload_builder::quitter", %head, chain_windows, chain_span_us=chain_span.as_micros(),
            chain_build_us=chain_build.as_micros(), saturated_us=saturated.as_micros(), throttled_us=chain_throttled.as_micros(),
            starved_us=pool_starved.as_micros(), longest_wait_us=longest_wait.as_micros(),
            backlog, available, checks, drain_us=retired.elapsed().as_micros(), "speculation service times");
        debug!(target:"payload_builder::quitter", %head, carried=history.reads.hits.load(Ordering::Relaxed), opens=history.reads.opens.load(Ordering::Relaxed), open_us=history.reads.open_ns.load(Ordering::Relaxed)/1000, next=successor, prior_claimed=prior.claimed, prior_count=prior.ready.len(), mined_count, overlap, overlap_pay, submitted, repeat, repeat_pay, "cross parent sample");
        debug!(target: "payload_builder::quitter", %head, ?reasons, ?nanos, ?serial, "conflict matrix");
        debug!(target: "payload_builder::quitter", ?standby, ?writer_time, %head, submitted, bytes, reused, retried, misses, idle_attempts, ?idle_io,
            chain_count, ?chain_time, queued_chain=chain.len(), ?pool_time, ?parent_time, ?setup, ?dispatch, ?busy_wait, ?idle_wait, ?import, ?retry_time, ?publish, ?worker_time,
            cold, divergent, redirected_reused, invalid, pending_retries = retries.len(), deferred_general, elapsed = ?self.start.elapsed(), "stopped preparing pool prefix");
        Ok(())
    }
}

/// A parent BAL is only a prediction until its header and rebuilt list pass validation.
/// Transactions must never fall through to a different fork's 'latest' state.
#[derive(Clone)]
struct Parent {
    /// Predictions from earlier ordered transactions under this exact head.
    spending: Arc<SpendingHints>,
    /// Valid only for the exact backing hash under this proposal.
    previous: Option<Arc<ParentReads>>,
    /// Immutable values observed after applying this proposal.
    reads: Arc<ParentReads>,
    base: B256,
    header: SealedHeader<TempoHeader>,
    attrs: TempoNextBlockEnvAttributes,
    overlay: Option<Overlay>,
}

#[derive(Clone)]
enum Overlay {
    Local(Arc<BlockExecutionOutput<TempoReceipt>>),
    Received {
        list: Arc<Bal>,
        after: BlockAccessIndex,
    },
}

impl Parent {
    fn new(
        candidate: &SpeculationParent,
        attrs: TempoNextBlockEnvAttributes,
        runtime: &TaskExecutor,
        local: Option<Arc<BlockExecutionOutput<TempoReceipt>>>,
    ) -> Result<Self, PayloadBuilderError> {
        let block = &candidate.block;
        let count = block.body().transactions.len();
        let overlay = if let Some(output) = local {
            Some(Overlay::Local(output))
        } else if let Some(bytes) = &candidate.access_list {
            // An uncommitted overlay must never supply parent values, even to
            // a later round that sees this same header with a different sidecar.
            tempo_evm::consensus::validate_sidecar(block.sealed_block().header(), Some(bytes))
                .map_err(PayloadBuilderError::other)?;
            // Unlike verification, speculation never needs the canonical list again.
            // Transfer the per-slot histories instead of allocating copies for every key.
            let decoded: alloy_eip7928::bal::Bal =
                super::encode::decode_access_list(runtime, bytes.as_ref())
                    .map_err(PayloadBuilderError::other)?;
            decoded
                .validate_structure(count)
                .map_err(PayloadBuilderError::other)?;
            decoded
                .validate_gas_limit(block.gas_limit())
                .map_err(PayloadBuilderError::other)?;
            // This overlay always allows database fallback. A read-only slot
            // and an absent slot both resolve to the same backing value.
            let mut accounts = decoded.into_inner();
            for account in &mut accounts {
                account.storage_reads.clear();
            }
            Some(Overlay::Received {
                list: Arc::new(Bal::try_from(accounts).map_err(PayloadBuilderError::other)?),
                after: BlockAccessIndex::new(count as u64 + 2),
            })
        } else {
            None
        };
        let base = if overlay.is_some() {
            block.parent_hash()
        } else {
            block.hash()
        };
        Ok(Self {
            spending: Arc::default(),
            previous: None,
            reads: Default::default(),
            base,
            header: block.sealed_block().sealed_header().clone(),
            attrs,
            overlay,
        })
    }

    fn open(
        &self,
        provider: &impl StateProviderFactory,
    ) -> Result<ParentSnapshot, PayloadBuilderError> {
        let state = provider.state_by_block_hash(self.base)?;
        let provider: EvmStateProviderBox = Box::new(state.into_evm_state_provider());
        let mut db = CacheDB::new(Db::new(StateProviderDatabase::new(provider)));
        db.insert_block_hash(&U256::from(self.header.number()), &self.header.hash());
        let local = match &self.overlay {
            Some(Overlay::Local(output)) => Some(output.clone()),
            Some(Overlay::Received { list, after }) => {
                db.bal_context.set_bal(Arc::clone(list));
                db.bal_context.set_bal_index(*after);
                db.bal_context.set_allow_db_fallback(true);
                None
            }
            None => None,
        };
        Ok(ParentDb {
            db,
            local,
            previous: self.previous.clone(),
            reads: self.reads.clone(),
        })
    }
}

/// Reads one immutable parent. A local execution bundle includes final system
/// writes, account extensions and deletions that cannot be inferred from a BAL.
struct ParentDb<D> {
    db: CacheDB<D>,
    local: Option<Arc<BlockExecutionOutput<TempoReceipt>>>,
    previous: Option<Arc<ParentReads>>,
    reads: Arc<ParentReads>,
}

impl<D: DynDatabase> DynDatabase for ParentDb<D> {
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        if let Some(account) = self
            .local
            .as_ref()
            .and_then(|block| block.account_state(address))
        {
            return Ok(account.account_info());
        }
        DynDatabase::get_account(&mut self.db, address)
    }

    fn get_code_by_hash(&mut self, hash: &B256) -> DbResult<Bytecode> {
        if let Some(code) = self
            .local
            .as_ref()
            .and_then(|block| block.state.bytecode(hash))
        {
            return Ok(code);
        }
        DynDatabase::get_code_by_hash(&mut self.db, hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> DbResult<U256> {
        let local = self
            .local
            .as_ref()
            .and_then(|block| block.storage(address, *key));
        // A previous read can outlive an EVM account. Only carry slots of
        // permanent precompiles, and always prefer this parent's changes.
        if *address != NONCE_PRECOMPILE_ADDRESS
            && *address != ACCOUNT_KEYCHAIN_ADDRESS
            && !address.is_tip20()
        {
            return local.map_or_else(|| DynDatabase::get_storage(&mut self.db, address, key), Ok);
        }
        let value = if let Some(value) = local {
            value
        } else if let Some(old) = self.previous.as_ref().and_then(|p| p.get(*address, *key))
            && let Ok(overwrite) = self.db.bal_context.bal_storage(address, key)
        {
            self.reads.hits.fetch_add(1, Ordering::Relaxed);
            overwrite.unwrap_or(old)
        } else {
            DynDatabase::get_storage(&mut self.db, address, key)?
        };
        self.reads.insert(*address, *key, value);
        Ok(value)
    }

    fn get_block_hash(&mut self, number: &U256) -> DbResult<B256> {
        DynDatabase::get_block_hash(&mut self.db, number)
    }
}

/// Keep the read set contiguous across the worker boundary. The producer frees
/// its own per-account hash tables instead of passing them to the serial consumer.
#[derive(Default)]
struct Inputs {
    /// Fee keys for conflict resolution on this exact worker result.
    fees: Option<rebase::FeeSlots>,
    /// Observed account metadata, including negative lookups.
    accounts: Vec<(Address, Option<AccountInfo>)>,
    /// Number of consecutive entries in slots per address.
    storage: Vec<(Address, usize)>,
    /// Reads in the same order as storage, including reverted paths.
    slots: Vec<(U256, U256)>,
    /// Immutable contract code by hash.
    contracts: Vec<(B256, Bytecode)>,
    /// Ancestor hashes by number.
    block_hashes: Vec<(U256, B256)>,
}

struct Work {
    /// The initial multicall discovered its inputs but only its ordered pass can commit.
    warm_only: bool,
    tx: BestTransaction,
    reads: Inputs,
    result: Option<TempoTxResult>,
    actions: Option<Vec<StorageAction>>,
    cold: bool,
    charge: usize,
    execution_time: Duration,
}

/// An alternate path can touch an arbitrary number of new keys. Discover them in
/// one more background EVM pass instead of sending one I/O request per instruction.
/// The proposal lock protects only the individual lookup; never the backing read.
/// This is not a consistent snapshot. The consumer checks *every* observed value
/// against its own prefix, just as it does for work based entirely on the parent.
struct PrefixDb<D> {
    /// Same-round predictions only. Never carried into a successor.
    spending: Arc<SpendingHints>,
    redirect: bool,
    predicted: Option<std::rc::Rc<std::cell::RefCell<Cache>>>,
    queue: Queue,
    parent: B256,
    source: D,
}

impl<D> PrefixDb<D> {
    fn lookup<T>(&self, wait: bool, lookup: impl FnOnce(&Cache) -> Option<T>) -> Option<T> {
        let guard = if self.redirect || wait {
            self.queue.0.draft.lock()
        } else {
            self.queue.0.draft.try_lock()?
        };
        let draft = guard.as_ref().filter(|draft| draft.parent == self.parent)?;
        lookup(draft.execution.overlay())
    }
}

impl<D: DynDatabase> DynDatabase for PrefixDb<D> {
    fn get_account(&mut self, address: &Address) -> DbResult<Option<AccountInfo>> {
        if let Some(predicted) = &self.predicted
            && let Some(info) = predicted.borrow().accounts.get(address)
        {
            return Ok(info.clone());
        }
        self.lookup(false, |cache| cache.accounts.get(address).cloned())
            .map_or_else(|| DynDatabase::get_account(&mut self.source, address), Ok)
    }

    fn get_code_by_hash(&mut self, hash: &B256) -> DbResult<Bytecode> {
        if let Some(predicted) = &self.predicted
            && let Some(code) = predicted.borrow().contracts.get(hash)
        {
            return Ok(code.clone());
        }
        self.lookup(false, |cache| cache.contracts.get(hash).cloned())
            .map_or_else(|| DynDatabase::get_code_by_hash(&mut self.source, hash), Ok)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> DbResult<U256> {
        if let Some(predicted) = &self.predicted
            && let Some(value) = predicted
                .borrow()
                .storage
                .get(address)
                .and_then(|v| v.slots.get(key))
                .copied()
        {
            return Ok(value);
        }
        // The published draft can trail ordered execution by several batches.
        // A stale limit changes the receipt, not just the final balance.
        if *address == ACCOUNT_KEYCHAIN_ADDRESS
            && let Some(shard) = self.spending.shards[key.byte(0) as usize % 32].try_lock()
            && let Some(&value) = shard.get(&B256::from(*key))
        {
            return Ok(value);
        }
        self.lookup(self.predicted.is_some() && address.is_tip20(), |cache| {
            let storage = cache.storage.get(address)?;
            storage
                .slots
                .get(key)
                .copied()
                .or_else(|| storage.wiped.then_some(U256::ZERO))
        })
        .map_or_else(|| self.source.get_storage(address, key), Ok)
    }

    fn get_block_hash(&mut self, number: &U256) -> DbResult<B256> {
        DynDatabase::get_block_hash(&mut self.source, number)
    }
}

enum Prediction {
    Independent(Queue),
    Redirect(Queue, Cache),
    Window(Queue, Cache),
}

type ParentSnapshot = ParentDb<Db<StateProviderDatabase<EvmStateProviderBox>>>;
type BatchJob = Box<dyn FnOnce(&mut WorkerState) + Send>;

/// A snapshot belongs to the worker thread, never to a queued job.
#[derive(Default)]
struct WorkerState {
    /// Immutable parent reads only. Each transaction still uses a fresh read set.
    source: Option<ParentSnapshot>,
    /// Trim the cache periodically without reacquiring the provider during a flush.
    batches: usize,
}

impl WorkerState {
    const MAX_BATCHES: usize = 32;

    fn snapshot(
        &mut self,
        provider: &impl StateProviderFactory,
        parent: &Parent,
    ) -> Result<&mut ParentSnapshot, PayloadBuilderError> {
        // A view identifies one exact parent and overlay, not just a height. A
        // re-proposal under a new overlay also starts with a fresh snapshot.
        if self
            .source
            .as_ref()
            .is_some_and(|db| !Arc::ptr_eq(&db.reads, &parent.reads))
        {
            *self = WorkerState::default();
        }
        let source = match &mut self.source {
            Some(source) => source,
            slot @ None => {
                let start = Instant::now();
                let source = slot.insert(parent.open(provider)?);
                parent.reads.opens.fetch_add(1, Ordering::Relaxed);
                parent
                    .reads
                    .open_ns
                    .fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
                source
            }
        };
        // Keep the same consistent read view until this generation retires.
        // Rotating its raw cache must not detach the incoming BAL or local bundle.
        if self.batches == Self::MAX_BATCHES {
            source.db.cache = Cache::default();
            source
                .db
                .insert_block_hash(&U256::from(parent.header.number()), &parent.header.hash());
            self.batches = 0;
        }
        self.batches += 1;
        Ok(source)
    }
}

fn run_worker(jobs: Receiver<BatchJob>) {
    while let Ok(first) = jobs.recv() {
        let mut worker = WorkerState::default();
        first(&mut worker);
        // Never pin a database reader until the next leader term.
        while let Ok(job) = jobs.recv_timeout(Duration::from_millis(8)) {
            job(&mut worker);
        }
    }
}

fn execute_batch(
    worker: &mut WorkerState,
    provider: &impl StateProviderFactory,
    parent: &Parent,
    config: &TempoEvmConfig,
    env: &TempoEvmEnv,
    batch: Vec<BestTransaction>,
    closed: &AtomicBool,
    prediction: Prediction,
    mut stream: impl FnMut(Work) -> bool,
) -> Result<Vec<Work>, PayloadBuilderError> {
    let mut out = Vec::with_capacity(batch.len());
    if closed.load(Ordering::Relaxed) {
        return Ok(out);
    }
    let source = worker.snapshot(provider, parent)?;
    // Only an ordered window streams each result. A redirected batch gets a snapshot too,
    // but delivers its results together on the independent worker channel.
    let redirect = matches!(prediction, Prediction::Redirect(..));
    let streaming = matches!(prediction, Prediction::Window(..));
    let retry = redirect || streaming;
    let (queue, predicted) = match prediction {
        Prediction::Independent(queue) => (queue, None),
        Prediction::Redirect(queue, cache) | Prediction::Window(queue, cache) => (
            queue,
            Some(std::rc::Rc::new(std::cell::RefCell::new(cache))),
        ),
    };
    let db = PrefixDb {
        spending: parent.spending.clone(),
        redirect,
        predicted: predicted.clone(),
        queue,
        parent: parent.header.hash(),
        source,
    };
    let mut evm = BlockExecutorFactory::evm_with_env(config, db, env.clone());
    // Redirected executions also race the fee accumulator.
    // Without their actions a successful redirect needs a third, serial pass.
    config.record_storage_actions(&mut evm);
    let ctx = config
        .context_for_next_block(&parent.header, parent.attrs.clone())
        .map_err(PayloadBuilderError::other)?;
    let mut worker = config.create_executor(evm, ctx);
    let mut charge = 0;
    for tx in batch {
        if closed.load(Ordering::Relaxed) || charge >= MAX_BATCH_BYTES {
            break;
        }
        let start = Instant::now();
        let result = match worker.execute_transaction_without_commit(tx.transaction.executable()) {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::trace!(target: "payload_builder::quitter", %error, gas_limit=tx.gas_limit(), "could not speculate independently");
                worker.evm_mut().state_mut().clear_transaction_state();
                None
            }
        };
        let actions = worker.evm().ext().actions.take_replay();
        let reads = mem::take(&mut worker.evm_mut().overlay_db_mut().cache);
        // A predicted value is only safe to forward once its parent input
        // has appeared earlier in this batch. Import checks those reads even on failure.
        if let (Some(predicted), Some(output)) = (&predicted, &result) {
            let mut overlay = predicted.borrow_mut();
            for account in output.pending_state().account_changes() {
                if account.address == NONCE_PRECOMPILE_ADDRESS || account.storage.wiped {
                    continue;
                }
                let Some(inputs) = reads.storage.get(&account.address) else {
                    continue;
                };
                for (&key, slot) in &account.storage.slots {
                    if slot.value.current != slot.value.original && inputs.slots.contains_key(&key)
                    {
                        overlay
                            .storage
                            .entry(account.address)
                            .or_default()
                            .slots
                            .insert(key, slot.value.current);
                    }
                }
            }
        }
        let bytes = 2048
            + actions
                .as_ref()
                .map_or(0, |a| a.len() * size_of::<StorageAction>())
            + reads.accounts.len() * 640
            + reads.block_hashes.len() * 128
            + reads
                .contracts
                .values()
                .map(|code| code.original_bytes().len())
                .sum::<usize>()
            + reads
                .storage
                .values()
                .map(|s| s.slots.len() * 256)
                .sum::<usize>()
            + result.as_ref().map_or(0, |r| {
                r.result().output.len()
                    + r.result()
                        .logs
                        .iter()
                        .map(|log| 256 + log.data.data.len())
                        .sum::<usize>()
            });
        charge += bytes;
        // Use the independent pass to discover the inputs of dense multicalls.
        // Re-execute them in order against the latest contract state.
        let warm_only = !retry
            && tx.transaction.is_expiring_nonce()
            && !tx.transaction.is_payment_v3()
            && tx
                .transaction
                .inner()
                .as_aa()
                .is_some_and(|a| a.tx().calls.len() > 1)
            && result.as_ref().is_some_and(|output| {
                output
                    .pending_state()
                    .account_changes()
                    .filter(|a| a.address != NONCE_PRECOMPILE_ADDRESS)
                    .flat_map(|a| a.storage.slots.values())
                    .filter(|s| s.value.current != s.value.original)
                    .take(9)
                    .count()
                    >= 9
            });
        let (result, actions) = if warm_only {
            (None, None)
        } else {
            (result, actions)
        };
        let mut slots =
            Vec::with_capacity(reads.storage.values().map(|view| view.slots.len()).sum());
        let storage = reads
            .storage
            .into_iter()
            .map(|(address, view)| {
                let len = view.slots.len();
                slots.extend(view.slots);
                (address, len)
            })
            .collect();
        let reads = Inputs {
            fees: actions
                .as_deref()
                .and_then(|a| rebase::FeeSlots::from_actions(a, env)),
            accounts: reads.accounts.into_iter().collect(),
            storage,
            slots,
            contracts: reads.contracts.into_iter().collect(),
            block_hashes: reads.block_hashes.into_iter().collect(),
        };
        let work = Work {
            warm_only,
            tx,
            reads,
            result,
            actions,
            cold: (retry && !streaming) || start.elapsed() >= COLD,
            charge: bytes,
            execution_time: start.elapsed(),
        };
        if streaming {
            if !stream(work) {
                break;
            }
        } else {
            out.push(work);
        }
    }
    Ok(out)
}

/// Different signatures can name the same sender-scoped replay entry.
fn select_nonce(
    seen: &mut B256Set,
    parent: Option<&ExpiringNonceSet>,
    entry: ExpiringNonce,
) -> bool {
    !parent.is_some_and(|set| set.contains(&entry)) && seen.insert(entry.hash)
}

fn reserve_general(remaining: &mut u64, payment: bool, gas: u64) -> bool {
    if payment {
        return true;
    }
    let Some(left) = remaining.checked_sub(gas) else {
        return false;
    };
    *remaining = left;
    true
}

/// Number of other attempts to yield to. For an idle queue no penalty is necessary.
fn backoff(tip: u128, strikes: u8) -> usize {
    let discount = (tip / 1_000_000_000).min(8) as usize;
    (8usize << strikes.min(9)).div_ceil(1 + discount)
}

/// Installed under the ordered EVM after pre-execution. An absent read is not a zero.
#[derive(Debug, thiserror::Error)]
#[error("speculative transaction diverged outside its resident read set")]
struct MissingRead;

#[derive(Clone, Debug, Default)]
struct NoProvider(Arc<AtomicBool>);

impl Database for NoProvider {
    type Error = MissingRead;
    fn get_account(&mut self, _: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.0.store(true, Ordering::Relaxed);
        Err(MissingRead)
    }
    fn get_code_by_hash(&mut self, _: &B256) -> Result<Bytecode, Self::Error> {
        self.0.store(true, Ordering::Relaxed);
        Err(MissingRead)
    }
    fn get_storage(&mut self, _: &Address, _: &U256) -> Result<U256, Self::Error> {
        self.0.store(true, Ordering::Relaxed);
        Err(MissingRead)
    }
    fn get_block_hash(&mut self, _: &U256) -> Result<B256, Self::Error> {
        self.0.store(true, Ordering::Relaxed);
        Err(MissingRead)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::prewarming::tests::test_tx;
    use evm2::block::{
        AccountUpdate,
        bundle_state::{AccountStatus, BundleAccount, StorageSlot},
    };
    use reth_chainspec::ForkCondition;
    use reth_storage_api::noop::NoopProvider;
    use tempo_chainspec::{TempoHardfork, spec::DEV};
    use tempo_primitives::TempoPrimitives;
    use test_case::test_case;

    fn selection() -> Selection {
        Selection {
            proposer: B256::repeat_byte(1),
            timestamp: 100,
            basefee: 12,
            mined: B256Set::default(),
            skipped: 0,
            buffered: Vec::new(),
            best: Box::new(std::iter::empty()),
            started: Instant::now(),
            scan: Duration::ZERO,
        }
    }

    #[test]
    fn handoff_preserves_order_and_excludes_only_committed_hashes() {
        let sender = Address::repeat_byte(1);
        let mut snapshot = selection();
        let txs = (0..32)
            .map(|nonce| test_tx(sender, nonce))
            .collect::<Vec<_>>();
        snapshot.mined.insert(*txs[0].hash());
        snapshot.mined.insert(*txs[1].hash());
        snapshot.best = Box::new(txs.clone().into_iter());
        snapshot.scan();
        assert_eq!(snapshot.skipped, 2);
        assert_eq!(snapshot.buffered.len(), 2 * BATCH);
        let mut candidates = snapshot.buffered.into_iter().chain(snapshot.best);
        for expected in &txs[2..] {
            assert!(Arc::ptr_eq(&candidates.next().unwrap(), expected));
        }
        assert!(candidates.next().is_none());
    }

    #[test]
    fn handoff_rejects_changes_to_pool_selection_inputs_and_late_delivery() {
        let mut snapshot = selection();
        let proposer = snapshot.proposer;
        assert!(snapshot.matches(proposer, 100, 12, 0));
        assert!(!snapshot.matches(B256::ZERO, 100, 12, 0));
        assert!(!snapshot.matches(proposer, 101, 12, 0));
        assert!(!snapshot.matches(proposer, 100, 13, 0));
        assert!(!snapshot.matches(proposer, 100, 12, 1));
        snapshot.started -= HANDOFF_LIMIT;
        assert!(!snapshot.matches(proposer, 100, 12, 0));
    }

    #[tokio::test]
    async fn handoff_is_consumed_once_and_never_waits_for_a_late_scan() {
        let queue = Queue::default();
        let runtime = TaskExecutor::test();
        let hash = B256::repeat_byte(2);
        let (send, receive) = bounded(1);
        queue.remember(hash, 0, Arc::default(), Some(receive), &runtime);
        send.try_send(selection()).unwrap();
        assert!(queue.take_selection(B256::ZERO).is_none());
        assert!(queue.take_selection(hash).is_some());
        assert!(queue.take_selection(hash).is_none());

        let (send, receive) = bounded(0);
        queue.remember(hash, 0, Arc::default(), Some(receive), &runtime);
        assert!(queue.take_selection(hash).is_none());
        assert!(matches!(
            send.try_send(selection()),
            Err(crossbeam_channel::TrySendError::Disconnected(_))
        ));
    }

    #[test_case(false)]
    #[test_case(true)]
    fn no_prefix_respects_startup_budget(allow_wait: bool) {
        let queue = Queue::default();
        let mut pacing = Duration::ZERO;
        let mut attempts = 0;
        let draft = queue.take(
            &SealedHeader::seal_slow(TempoHeader::default()),
            &mut TempoPayloadAttributes::default(),
            &DEV,
            |candidate, _| {
                assert!(candidate.is_none());
                attempts += 1;
                allow_wait && attempts == 1
            },
            &mut pacing,
            |_| panic!("no draft to stream"),
        );
        assert!(draft.is_none());
        assert_eq!(attempts, if allow_wait { 2 } else { 1 });
        assert_eq!(pacing.is_zero(), !allow_wait);
    }

    #[test]
    fn active_batches_get_a_bounded_grace_period() {
        assert!(!quiet(Duration::from_millis(5), false));
        assert!(quiet(Duration::from_millis(6), false));
        assert!(!quiet(Duration::from_millis(6), true));
        assert!(quiet(Duration::from_millis(25), true));
    }

    #[test]
    fn parent_and_intra_block_replays_do_not_reach_workers() {
        let included = ExpiringNonce {
            hash: B256::repeat_byte(1),
            valid_before: 120,
        };
        let fresh = ExpiringNonce {
            hash: B256::repeat_byte(2),
            valid_before: 120,
        };
        let mut parent = ExpiringNonceSet::default().for_block(true);
        assert_eq!(parent.apply(100, &[included]).unwrap(), Vec::new());
        let mut seen = B256Set::default();
        assert!(!select_nonce(&mut seen, Some(&parent), included));
        assert!(select_nonce(&mut seen, Some(&parent), fresh));
        assert!(!select_nonce(&mut seen, Some(&parent), fresh));
        assert_eq!(seen.len(), 1);
        assert!(select_nonce(&mut B256Set::default(), None, fresh));
    }

    #[test]
    fn a_full_general_lane_does_not_end_the_payment_lane() {
        let mut remaining = 10;
        assert!(!reserve_general(&mut remaining, false, 11));
        assert_eq!(remaining, 10);
        assert!(reserve_general(&mut remaining, false, 10));
        assert_eq!(remaining, 0);
        assert!(reserve_general(&mut remaining, true, 11));
        assert!(!reserve_general(&mut remaining, false, 1));
    }

    #[test_case(19_998, 19, 20_000 => Some(19_999))]
    #[test_case(19_998, 19, 20_499 => Some(19_999))]
    #[test_case(19_998, 19, 20_500 => None)]
    #[test_case(19_999, 19, 20_000 => None)]
    #[test_case(19_998, 20, 20_000 => None)]
    #[test_case(19_998, u64::MAX, 20_000 => None)]
    fn timestamp_freeze_is_monotone_and_bounded(
        parent: u64,
        predicted: u64,
        wall: u64,
    ) -> Option<u64> {
        freeze_timestamp(&DEV, parent, predicted, wall)
    }

    #[test]
    fn timestamp_freeze_cannot_cross_a_fork() {
        let mut spec = DEV.as_ref().clone();
        spec.inner
            .hardforks
            .insert(TempoHardfork::T16, ForkCondition::Timestamp(20));
        assert_eq!(freeze_timestamp(&spec, 19_998, 19, 20_000), None);
    }

    #[test]
    fn root_batches_preserve_original_zero_writes_wipes_and_partial_tails() {
        let mut stream = RootUpdates::default();
        let update = |address, before, after, wiped| StateUpdate {
            accounts: vec![AccountUpdate {
                address,
                original: Some(AccountInfo::default()),
                current: Some(AccountInfo::default()),
                created: false,
                wiped,
                storage: vec![(U256::ONE, StorageSlot::new_changed(before, after))],
            }],
        };
        let a = Address::ZERO;
        let b = Address::with_last_byte(1);
        let two = U256::from(2);
        stream.push(update(a, two, U256::ONE, false));
        stream.push(update(b, two, U256::ONE, false));
        stream.push(update(a, U256::ONE, U256::ZERO, false));
        let wipe = update(a, U256::ZERO, two, true);
        stream.push(wipe.clone());
        let tail = update(a, two, U256::ONE, false);
        stream.push(tail.clone());
        let mut merged = update(a, two, U256::ZERO, false);
        merged
            .accounts
            .extend(update(b, two, U256::ONE, false).accounts);
        assert_eq!(stream.drain(), vec![merged, wipe, tail.clone()]);
        assert!(stream.drain().is_empty());
        for _ in 0..65 {
            stream.push(tail.clone());
        }
        assert_eq!(stream.drain(), vec![tail.clone(), tail]);
    }

    #[test]
    fn speculation_ignores_only_the_subsecond_field() {
        let env = TempoEvmConfig::new(DEV.clone())
            .evm_env(&TempoHeader::default())
            .unwrap();
        let mut prediction = env.block;
        prediction.ext.timestamp_millis_part = 499;
        assert!(compatible(prediction, &env));
        for field in [
            |block: &mut TempoBlockEnv| block.timestamp += U256::ONE,
            |block: &mut TempoBlockEnv| block.number += U256::ONE,
            |block: &mut TempoBlockEnv| block.prevrandao += U256::ONE,
            |block: &mut TempoBlockEnv| block.basefee += U256::ONE,
            |block: &mut TempoBlockEnv| block.gas_limit += U256::ONE,
            |block: &mut TempoBlockEnv| block.beneficiary = Address::repeat_byte(1),
        ] {
            let mut stale = prediction;
            field(&mut stale);
            assert!(!compatible(stale, &env));
        }
    }

    #[test]
    fn fee_discount_does_not_erase_the_repeat_penalty() {
        assert_eq!(backoff(0, 1), 16);
        assert_eq!(backoff(1_000_000_000, 1), 8);
        assert_eq!(backoff(1_000_000_000, 2), 16);
        assert_eq!(backoff(u128::MAX, u8::MAX), 456);
        assert_eq!(backoff(0, u8::MAX), 4096);
    }

    #[test]
    fn spend_spacing_only_delays_repeated_senders_in_the_same_wave() {
        let mut earliest = AddressMap::default();
        assert_eq!(next_spend(&mut earliest, Address::ZERO, 3, 96), 3);
        assert_eq!(next_spend(&mut earliest, Address::ZERO, 4, 96), 99);
        assert_eq!(
            next_spend(&mut earliest, ACCOUNT_KEYCHAIN_ADDRESS, 4, 96),
            4
        );
        assert_eq!(next_spend(&mut earliest, Address::ZERO, 5, 96), 195);
        assert_eq!(next_spend(&mut earliest, Address::ZERO, 500, 96), 500);
    }

    #[test]
    fn parent_reads_preserve_account_and_full_key() {
        let reads = ParentReads::default();
        for i in 0..4096 {
            let key = U256::from_limbs([0, 0, 0, i / 2]);
            reads.insert(Address::repeat_byte((i % 2) as u8), key, U256::from(i));
        }
        assert_eq!(reads.get(Address::ZERO, U256::from(32)), None);
        for i in 0..4096 {
            let key = U256::from_limbs([0, 0, 0, i / 2]);
            assert_eq!(
                reads.get(Address::repeat_byte((i % 2) as u8), key),
                Some(U256::from(i))
            );
        }
    }

    #[test]
    fn parent_read_contention_never_waits_or_overwrites_a_full_shard() {
        let reads = ParentReads::default();
        let address = Address::ZERO;
        let key = U256::ONE;
        reads.insert(address, key, U256::ONE);
        let shard = reads.shard(address, key);
        {
            let _reader = shard.read();
            assert_eq!(reads.get(address, key), Some(U256::ONE));
            reads.insert(address, key, U256::ZERO);
        }
        {
            let mut writer = shard.write();
            assert_eq!(reads.get(address, key), None);
            reads.insert(address, key, U256::ZERO);
            for i in 2..=READS_PER_SHARD {
                writer.insert((address, U256::from(i)), U256::ZERO);
            }
        }
        reads.insert(address, key, U256::ZERO);
        assert_eq!(reads.get(address, key), Some(U256::ONE));
        assert_eq!(shard.read().len(), READS_PER_SHARD);
    }

    #[test]
    fn worker_snapshot_is_bounded_and_follows_the_exact_parent() {
        let provider = NoopProvider::<TempoChainSpec, TempoPrimitives>::new(DEV.clone());
        let header = SealedHeader::seal_slow(TempoHeader::default());
        let mut parent = Parent {
            spending: Default::default(),
            previous: None,
            reads: Default::default(),
            base: header.hash(),
            header,
            attrs: TempoNextBlockEnvAttributes {
                inner: NextBlockEnvAttributes {
                    timestamp: 1,
                    suggested_fee_recipient: Address::ZERO,
                    prev_randao: B256::ZERO,
                    gas_limit: 30_000_000,
                    parent_beacon_block_root: Some(B256::ZERO),
                    withdrawals: Some(Default::default()),
                    extra_data: Default::default(),
                    slot_number: None,
                },
                general_gas_limit: 10_000_000,
                shared_gas_limit: 0,
                timestamp_millis_part: 0,
                consensus_context: None,
            },
            overlay: None,
        };
        let mut worker = WorkerState::default();
        let extra_hash = B256::repeat_byte(11);
        let db = worker.snapshot(&provider, &parent).unwrap();
        db.db.insert_block_hash(&U256::ONE, &extra_hash);
        for _ in 1..WorkerState::MAX_BATCHES {
            let db = worker.snapshot(&provider, &parent).unwrap();
            assert_eq!(db.db.cache.block_hashes[&U256::ONE], extra_hash);
        }
        let fresh = worker.snapshot(&provider, &parent).unwrap();
        assert!(fresh.local.is_none());
        assert!(!fresh.db.cache.block_hashes.contains_key(&U256::ONE));
        assert_eq!(
            fresh.db.cache.block_hashes[&U256::ZERO],
            parent.header.hash()
        );
        assert_eq!(parent.reads.opens.load(Ordering::Relaxed), 1);

        // The hash has not changed, but this view now has a local execution result.
        let output = Arc::new(BlockExecutionOutput::default());
        parent.overlay = Some(Overlay::Local(output.clone()));
        let previous = mem::take(&mut parent.reads);
        let db = worker.snapshot(&provider, &parent).unwrap();
        assert!(Arc::ptr_eq(db.local.as_ref().unwrap(), &output));
        assert!(Arc::ptr_eq(&db.reads, &parent.reads));
        assert_eq!(Arc::strong_count(&previous), 1);
        assert_eq!(parent.reads.opens.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn initial_budget_grows_only_with_new_local_prefixes() {
        let runtime = TaskExecutor::test();
        let queue = Queue::default();
        let seed = NonZeroUsize::new(1024);
        assert_eq!(queue.prefix_limit(None), MAX_RLP_BLOCK_SIZE);
        assert_eq!(queue.prefix_limit(seed), 1024);

        let first = B256::repeat_byte(1);
        queue.remember(first, 1100, Arc::default(), None, &runtime);
        assert_eq!(queue.prefix_limit(seed), 2124);
        queue.remember(first, 1100, Arc::default(), None, &runtime);
        assert_eq!(queue.prefix_limit(seed), 2124);
        queue.remember(B256::repeat_byte(2), 0, Arc::default(), None, &runtime);
        assert_eq!(queue.prefix_limit(seed), 2124);
        queue.remember(B256::repeat_byte(3), 2124, Arc::default(), None, &runtime);
        assert_eq!(queue.prefix_limit(seed), 4248);
        assert_eq!(
            queue.prefix_limit(Some(NonZeroUsize::MAX)),
            MAX_RLP_BLOCK_SIZE
        );

        queue.remember(
            B256::repeat_byte(4),
            MAX_RLP_BLOCK_SIZE,
            Arc::default(),
            None,
            &runtime,
        );
        assert_eq!(queue.prefix_limit(seed), MAX_RLP_BLOCK_SIZE);
    }

    #[tokio::test]
    async fn local_output_is_shared_only_with_the_matching_child() {
        let runtime = TaskExecutor::test();
        let queue = Queue::default();
        let first = B256::repeat_byte(1);
        let second = B256::repeat_byte(2);
        let output = Arc::new(BlockExecutionOutput::default());
        queue.remember(first, 0, output.clone(), None, &runtime);
        assert!(queue.local_output(second).is_none());
        let held = queue.local_output(first).unwrap();
        assert!(Arc::ptr_eq(&held, &output));

        queue.remember(second, 0, Arc::default(), None, &runtime);
        assert!(queue.local_output(first).is_none());
        assert!(!Arc::ptr_eq(&held, &queue.local_output(second).unwrap()));
    }

    #[test]
    fn local_bundle_overrides_reads_and_preserves_deletions_and_code() {
        let mut output = BlockExecutionOutput::default();
        let account = ACCOUNT_KEYCHAIN_ADDRESS;
        let deleted = Address::repeat_byte(8);
        let old = Arc::new(ParentReads::default());
        old.insert(account, U256::ONE, U256::from(17));
        old.insert(account, U256::ZERO, U256::from(12));
        let mut changed = BundleAccount::new(
            Some(AccountInfo::default()),
            Some(AccountInfo::default().with_nonce(2)),
            Default::default(),
            AccountStatus::Changed,
        );
        changed.storage.insert(
            U256::ONE,
            StorageSlot::new_changed(U256::from(17), U256::ZERO),
        );
        output.state.state.insert(account, changed);
        output.state.state.insert(
            deleted,
            BundleAccount::new(
                Some(AccountInfo::default()),
                None,
                Default::default(),
                AccountStatus::Destroyed,
            ),
        );
        let code = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        let code_hash = code.hash_slow();
        output.state.contracts.insert(code_hash, code.clone());
        let missing = NoProvider::default();
        let mut db = ParentDb {
            db: CacheDB::new(Db::new(missing.clone())),
            local: Some(Arc::new(output)),
            previous: Some(old),
            reads: Arc::default(),
        };
        assert_eq!(db.get_account(&account).unwrap().unwrap().nonce, 2);
        assert_eq!(db.get_storage(&account, &U256::ONE).unwrap(), U256::ZERO);
        assert_eq!(
            db.get_storage(&account, &U256::ZERO).unwrap(),
            U256::from(12)
        );
        assert_eq!(db.get_account(&deleted).unwrap(), None);
        assert_eq!(db.get_storage(&deleted, &U256::ONE).unwrap(), U256::ZERO);
        assert_eq!(db.get_code_by_hash(&code_hash).unwrap(), code);
        assert!(!missing.0.load(Ordering::Relaxed));
        assert!(db.get_storage(&account, &U256::from(42)).is_err());
        assert!(missing.0.load(Ordering::Relaxed));
    }

    #[test]
    fn successor_bal_overrides_carried_storage_and_misses_stay_cold() {
        let old = Arc::new(ParentReads::default());
        let address = ACCOUNT_KEYCHAIN_ADDRESS;
        old.insert(address, U256::ONE, U256::from(17));
        old.insert(address, U256::ZERO, U256::from(12));
        let mut pending = evm2::evm::PendingState::default();
        pending.insert_account(
            address,
            Some(AccountInfo::default()),
            Some(AccountInfo::default()),
        );
        pending.insert_storage(address, U256::ONE, U256::from(17), U256::ZERO);
        let mut bal = Bal::default();
        bal.commit(BlockAccessIndex::from_tx_index(0), pending);
        let mut source = CacheDB::new(Db::new(NoProvider::default()));
        source.bal_context.set_bal(Arc::new(bal));
        source.bal_context.set_allow_db_fallback(true);
        source.bal_context.set_bal_index(BlockAccessIndex::new(2));
        let mut db = PrefixDb {
            spending: Arc::default(),
            redirect: false,
            predicted: None,
            parent: B256::ZERO,
            queue: Queue::default(),
            source: ParentDb {
                db: source,
                local: None,
                previous: Some(old),
                reads: Arc::default(),
            },
        };
        assert_eq!(db.get_storage(&address, &U256::ONE).unwrap(), U256::ZERO);
        assert_eq!(
            db.get_storage(&address, &U256::ZERO).unwrap(),
            U256::from(12)
        );
        assert_eq!(db.source.reads.get(address, U256::ONE), Some(U256::ZERO));
        assert!(db.get_storage(&address, &U256::from(2)).is_err());
        let mut limit = evm2::evm::PendingState::default();
        limit.insert_account(
            address,
            Some(AccountInfo::default()),
            Some(AccountInfo::default()),
        );
        limit.insert_storage(address, U256::ZERO, U256::from(12), U256::from(9));
        db.spending.observe(&limit);
        assert_eq!(
            db.get_storage(&address, &U256::ZERO).unwrap(),
            U256::from(9)
        );
        assert_eq!(
            db.source.reads.get(address, U256::ZERO),
            Some(U256::from(12))
        );
        db.spending = Arc::default();
        assert_eq!(
            db.get_storage(&address, &U256::ZERO).unwrap(),
            U256::from(12)
        );
        db.source.previous = None;
        assert!(db.get_storage(&address, &U256::ZERO).is_err());
    }

    #[test]
    fn retry_never_treats_an_unfetched_read_as_zero() {
        let mut db = NoProvider::default();
        let slot = U256::from(12);
        assert!(matches!(
            Database::get_account(&mut db, &Address::ZERO),
            Err(MissingRead)
        ));
        assert!(matches!(
            Database::get_code_by_hash(&mut db, &B256::ZERO),
            Err(MissingRead)
        ));
        assert!(matches!(
            Database::get_block_hash(&mut db, &slot),
            Err(MissingRead)
        ));
        assert!(matches!(
            Database::get_storage(&mut db, &Address::ZERO, &slot),
            Err(MissingRead)
        ));
        assert!(db.0.swap(false, Ordering::Relaxed));
        let mut cache = CacheDB::new(Db::new(db.clone()));
        cache.insert_account_storage(&Address::ZERO, &slot, &U256::ZERO);
        assert_eq!(
            DynDatabase::get_storage(&mut cache, &Address::ZERO, &slot).unwrap(),
            U256::ZERO
        );
        assert!(!db.0.load(Ordering::Relaxed));
    }
}
