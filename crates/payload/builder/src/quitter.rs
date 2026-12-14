//! Prepare transactions while their prospective parent is being verified.
//!
//! A worker gets a read-only snapshot of the parent (or its predecessor with the
//! parent's BAL overlaid at the final index). It executes with full validity checks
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
use crossbeam_channel::{RecvTimeoutError, Sender, bounded};
use evm2::{
    block::StateUpdate,
    bytecode::Bytecode,
    evm::{AccountInfo, Bal, Cache, CacheDB, Database, Db, DbResult, DynDatabase},
};
use parking_lot::{Mutex, RwLock};
use reth_chainspec::ChainSpecProvider;
use reth_evm::{
    BlockExecutor, BlockExecutorFactory, ConfigureEvm, NextBlockEnvAttributes,
    database::StateProviderDatabase,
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
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tempo_chainspec::{TempoChainSpec, TempoHardforks};
use tempo_evm::{
    PreparedExecution, TempoBlockEnv, TempoBlockExecutor, TempoEvmConfig, TempoEvmEnv,
    TempoNextBlockEnvAttributes, TempoStateAccess, TempoTxResult,
};
use tempo_payload_types::TempoPayloadAttributes;
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, nonce::NonceManager, storage::StorageAction,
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
pub(super) struct Queue(Arc<Mutex<Option<Draft>>>);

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
        let concurrency = runtime.prewarming_pool().current_num_threads().clamp(2, 12);
        // The consumer may still be importing the last wave. Keep at most
        // half a wave queued, without increasing the number of workers.
        let (jobs, work) = bounded::<Box<dyn FnOnce() + Send>>(concurrency + concurrency / 2);
        for index in 0..concurrency {
            let work = work.clone();
            if let Err(error) = std::thread::Builder::new()
                .name(format!("quitter-{index}"))
                .spawn(move || {
                    for execute in work {
                        execute();
                    }
                })
            {
                warn!(target: "payload_builder::quitter", %error, "could not start speculation worker");
            }
        }
        drop(work);
        // The next dependent window is already warm. Do not queue it behind
        // the independent batches currently issuing cold reads.
        let (lane, windows) = bounded::<Box<dyn FnOnce() + Send>>(1);
        if let Err(error) = std::thread::Builder::new()
            .name("quitter-chain".into())
            .spawn(move || {
                for execute in windows {
                    execute();
                }
            })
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

    pub(super) fn take(
        &self,
        parent: &SealedHeader<TempoHeader>,
        attributes: &mut TempoPayloadAttributes,
        mut can_stream: impl FnMut(&Draft) -> bool,
        pacing: &mut Duration,
        mut submit: impl FnMut(Vec<StateUpdate>),
    ) -> Option<Draft> {
        let mut slot = self.0.lock();
        let draft = slot
            .as_mut()
            .filter(|draft| draft.parent == parent.hash() && !draft.claimed)?;
        draft.claimed = true;
        let ready_at_claim = draft.count;
        let claimed_at = Instant::now();
        let stream = draft.updates.clone();
        // Spend existing consensus pacing time on streaming committed work,
        // not waiting for any specific transaction or worker. Stop at the
        // first quiet interval, even if the proposal still has budget.
        let mut delivered = 0;
        let mut last_progress = Instant::now();
        loop {
            let current = slot
                .as_ref()
                .filter(|draft| Arc::ptr_eq(&stream, &draft.updates))?;
            if !can_stream(current) {
                break;
            }
            if current.count == delivered {
                if delivered == 0
                    || current.closed.load(Ordering::Relaxed)
                    || last_progress.elapsed() >= Duration::from_millis(6)
                {
                    break;
                }
                drop(slot);
                let tick = Instant::now();
                std::thread::sleep(POLL);
                *pacing += tick.elapsed();
                slot = self.0.lock();
                continue;
            }
            last_progress = Instant::now();
            delivered = current.count;
            let updates = stream.lock().drain();
            drop(slot);
            submit(updates);
            slot = self.0.lock();
        }
        let draft = slot.take()?;
        drop(slot);
        draft.closed.store(true, Ordering::Relaxed);
        // If the wall clock just crossed a second, keep the last millisecond of the
        // prepared second. Do not regress a parent, change forks, or backdate a stale draft.
        let wall = attributes.timestamp_millis();
        if let Some(last) = draft
            .environment
            .timestamp
            .to::<u64>()
            .checked_mul(1000)
            .and_then(|start| start.checked_add(999))
            && last > parent.timestamp_millis()
            && last < wall
            && wall - last <= 500
            && draft.count > 0
        {
            attributes.set_timestamp_millis(last);
        }
        metrics::histogram!("tempo_quitter_ready").record(draft.count as f64);
        tracing::info!(target: "payload_builder::quitter", head=%draft.parent, ready = draft.count, ready_at_claim, claim_us=claimed_at.elapsed().as_micros(),
            reused = draft.reused, retried = draft.retried, misses = draft.misses, delivered,
            "froze pool prefix");
        Some(draft)
    }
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
    /// Movable receipts, block state, overlay, gas counters and in-progress BAL.
    pub(super) execution: PreparedExecution,
    /// State-root stream, in commit order, including pre-execution.
    pub(super) updates: Arc<Mutex<RootUpdates>>,
    /// Only published transactions are sent to this task.
    pub(super) roots_tx: Sender<(BestTransaction, TempoReceipt)>,
    /// Precomputed transaction and receipt roots for exactly this prefix.
    pub(super) roots_rx: oneshot::Receiver<RootsTaskResult>,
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
            ordered.commit_transaction(result)?;
            let receipt = ordered
                .receipts()
                .last()
                .expect("a successful commit appends one receipt");
            self.reverted += u64::from(!receipt.success);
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
}

impl Default for ParentReads {
    fn default() -> Self {
        Self {
            hash: DefaultHashBuilder::default(),
            shards: (0..PARENT_SHARDS).map(|_| RwLock::default()).collect(),
            hits: Default::default(),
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
    jobs: Sender<Box<dyn FnOnce() + Send>>,
    /// One warm worker across all parents. A blocked or unavailable lane falls back to jobs.
    lane: Sender<Box<dyn FnOnce() + Send>>,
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
        let (post_state, source, mined, mut best, pool_time, parent_time) = std::thread::scope(
            |scope| {
                let pool_job = scope.spawn(|| {
                    let t = Instant::now();
                    let transactions = &self.parent.block.body().transactions;
                    let mined = if matches!(&self.parent.block, reth_primitives_traits::SealedOrRecoveredBlock::Sealed(_)) {
                        super::encode::mined_hashes(&self.runtime, transactions)
                    } else {
                        transactions.iter().map(|tx| *tx.tx_hash()).collect()
                    };
                    let hash_time = t.elapsed();
                    let best = self.pool.best_transactions_for_block(
                        BestTransactionsAttributes::new(
                            env.block.basefee.to(),
                            Some(env.block.blob_basefee.to()),
                        ),
                        timestamp,
                    );

                    debug!(target:"payload_builder::quitter", head=%parent.hash(), hash_us=hash_time.as_micros(),
                        pool_us=t.elapsed().saturating_sub(hash_time).as_micros(), "prepared parent exclusion set");
                    (mined, best, t.elapsed())
                });
                let t = Instant::now();
                let mut post_state = Parent::new(&self.parent, attrs.clone(), &self.runtime)?;
                if post_state.list.is_some() && post_state.base == prior.head {
                    post_state.previous = Some(prior.reads.clone());
                }
                post_state.reads = history.reads.clone();
                let source = post_state.open(&self.provider)?;

                let parent_time = t.elapsed();
                let (mined, best, pool_time) = pool_job
                    .join()
                    .map_err(|_| PayloadBuilderError::Other("pool snapshot panicked".into()))?;
                Ok::<_, PayloadBuilderError>((
                    post_state,
                    source,
                    mined,
                    best,
                    pool_time,
                    parent_time,
                ))
            },
        )?;
        let ctx = self
            .evm_config
            .context_for_next_block(parent, attrs)
            .map_err(PayloadBuilderError::other)?;
        let mut evm = BlockExecutorFactory::evm_with_env(&self.evm_config, source, env.clone());
        // This lookup must use the live EVM, just like the pre-execution check: its
        // validator slots are BAL reads at index zero, even on an empty block. Leave
        // the consensus key unset until after the history call because the final
        // boundary DKG outcome is not available until proposal.
        env.block.beneficiary = evm
            .proposer_fee_recipient(env.spec, env.block.number, self.parent.proposer)
            .map_err(PayloadBuilderError::other)?
            .ok_or_else(|| PayloadBuilderError::Other("unknown speculative proposer".into()))?;
        evm.set_block(env.block);
        let mut ordered = self.evm_config.create_executor(evm, ctx);
        let updates = Arc::new(Mutex::new(RootUpdates::default()));
        let publish_stream = updates.clone();
        let stream = updates.clone();
        let track_root = !self.config.skip_state_root;
        if track_root {
            ordered.set_state_hook(move |update| stream.lock().push(update));
        }
        ordered.enable_block_access_list_builder();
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
        let penalties_for_feed = penalties.clone();
        let wave = BATCH * (self.concurrency + self.concurrency / 2);
        let selector = std::thread::Builder::new()
            .name("quitter-pool".into())
            .spawn(move || {
                let penalties = penalties_for_feed;
                let mut seen = B256Set::default();
                let mut delayed = BTreeMap::new();
                let mut spaced = BTreeMap::new();
                let mut earliest = AddressMap::default();
                let mut general = VecDeque::<BestTransaction>::new();
                let mut examined = 0usize;
                let mut offset = 0u32;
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
                        let index = tx.transaction.is_expiring_nonce().then(|| {
                            let index = offset;
                            // MAX_CANDIDATES is far below u32::MAX.
                            offset += 1;
                            index
                        });
                        batch.push((tx, index));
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
        let old = self.target.0.lock().replace(Draft {
            claimed: false,
            parent: head,
            environment: env.block,
            pre_execution,
            closed: self.closed.clone(),
            execution,
            updates,
            roots_tx,
            roots_rx,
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
            for (tx, result, direct, misses) in receive {
                let tick = Instant::now();
                let mut slot = queue.0.lock();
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
                drop(slot);
                work += tick.elapsed();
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
        // Send eviction reads before executing the batch. One worker with a cold
        // contract must not hold every other worker behind its ring reservation.
        let (prefetch, evictions) = bounded(2 * concurrency);
        let mut inflight = 0;
        let mut submitted = 0;
        let mut exhausted = false;
        let mut bytes = 0;
        // Order by eligibility, then FIFO. A repeatedly divergent transaction must
        // not pin a higher-tipped retry behind it just because it arrived first.
        let mut retries = BTreeMap::new();
        let mut diverted = VecDeque::new();
        // Reserve positions only on dispatch. A queued chain must not leave a
        // hole at the front of the eviction window for unrelated transactions.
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
        let mut replays = 0;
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
                let mut snapshot = None;
                let mut batch = Vec::new();
                if chained {
                    batch.reserve(WINDOW);
                    chain_busy = true;
                    chain_start = Instant::now();
                    chain_windows += 1;
                    let mut overlay = mem::take(&mut previous);
                    let live = &ordered.evm_mut().overlay_db_mut().cache;
                    for (tx, inputs) in chain.drain(..chain.len().min(WINDOW)) {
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
                                if address == NONCE_PRECOMPILE_ADDRESS
                                    && key == NonceManager::new().expiring_nonce_ring_ptr.slot()
                                {
                                    continue;
                                }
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
                        batch.push((tx, None));
                    }
                    // The dependent pass can predict one resident victim for the whole
                    // window. Import still moves each reservation to its actual position.
                    let nonce = NonceManager::new();
                    let cursor = nonce.expiring_nonce_ring_ptr.slot();
                    if let Some(storage) = live.storage.get(&NONCE_PRECOMPILE_ADDRESS)
                        && let Some(&position) = storage.slots.get(&cursor)
                        && let Ok(index) = u32::try_from(position)
                        && index < env.spec.expiring_nonce_set_capacity()
                        && let Some(&victim) =
                            storage.slots.get(&nonce.expiring_nonce_ring[index].slot())
                    {
                        let slots = &mut overlay
                            .storage
                            .entry(NONCE_PRECOMPILE_ADDRESS)
                            .or_default()
                            .slots;
                        slots.insert(cursor, position);
                        slots.insert(nonce.expiring_nonce_ring[index].slot(), victim);
                        if !victim.is_zero() {
                            let key = nonce.expiring_nonce_seen[B256::from(victim)].slot();
                            if let Some(&expiry) = storage.slots.get(&key) {
                                slots.insert(key, expiry);
                            }
                        }
                    }
                    snapshot = Some(overlay);
                    chain_build += chain_start.elapsed();
                } else if retry {
                    batch.extend(
                        diverted
                            .drain(..diverted.len().min(BATCH))
                            .map(|tx| (tx, None)),
                    );
                } else if chain.len() < 96 || chain_start.elapsed() > Duration::from_millis(12) {
                    match candidates.try_recv() {
                        Ok(next) => batch = next,
                        Err(crossbeam_channel::TryRecvError::Empty) => {}
                        Err(crossbeam_channel::TryRecvError::Disconnected) => exhausted = true,
                    }
                    submitted += batch.len();
                    if successor {
                        for (tx, _) in &batch {
                            if let Some(payment) = prior.ready.get(tx.hash()) {
                                repeat += 1;
                                repeat_pay += usize::from(*payment);
                            }
                        }
                    }
                }
                if batch.is_empty() {
                    if !chain_busy && !chain.is_empty() && (chain.len() >= WINDOW || inflight == 0)
                    {
                        continue;
                    }
                    break;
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
                let prediction = if retry {
                    Prediction::Redirect(self.target.clone())
                } else {
                    Prediction::Independent {
                        prefix: self.target.clone(),
                        snapshot,
                        prefetch: prefetch.clone(),
                    }
                };
                let span = Span::current();
                let execute: Box<dyn FnOnce() + Send> = Box::new(move || {
                    let _entered = span.enter();
                    let result = execute_batch(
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
                if submitted_job.is_err() {
                    // All workers are still handling old reads. Preserve the published
                    // prefix instead of waiting for capacity on this parent.
                    break 'prepare;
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
            for reads in evictions.try_iter() {
                import_evictions(&mut ordered.evm_mut().overlay_db_mut().cache, reads);
            }
            let empty = batch.is_empty();
            for work in batch.drain(..) {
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
                    work.reads,
                    work.pointer,
                    &work.tx,
                    work.result,
                    work.actions.as_deref(),
                    &env,
                    &mut reason,
                );
                nanos[group][pass] += t.elapsed().as_nanos();
                reasons[group][pass][if result.is_some() { 0 } else { reason }] += 1;
                if work.replay {
                    replays += 1;
                    // An ancestor not yet drained from the pool. Its assigned ring slot
                    // still belongs to the next successful transaction, so retain the reads.
                    continue;
                }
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
                    diverted.push_back(work.tx);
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
                                diverted.push_back(tx);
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
        debug!(target:"payload_builder::quitter", %head, carried=history.reads.hits.load(Ordering::Relaxed), next=successor, prior_claimed=prior.claimed, prior_count=prior.ready.len(), mined_count, overlap, overlap_pay, submitted, repeat, repeat_pay, "cross parent sample");
        debug!(target: "payload_builder::quitter", %head, ?reasons, ?nanos, ?serial, "conflict matrix");
        debug!(target: "payload_builder::quitter", ?standby, ?writer_time, %head, submitted, bytes, reused, retried, misses, idle_attempts, ?idle_io,
            chain_count, ?chain_time, queued_chain=chain.len(), ?pool_time, ?parent_time, ?setup, ?dispatch, ?busy_wait, ?idle_wait, ?import, ?retry_time, ?publish, ?worker_time,
            replays, cold, divergent, redirected_reused, invalid, pending_retries = retries.len(), deferred_general, elapsed = ?self.start.elapsed(), "stopped preparing pool prefix");
        Ok(())
    }
}

/// A parent BAL is only a prediction until its header and rebuilt list pass validation.
/// Transactions must never fall through to a different fork's 'latest' state.
#[derive(Clone)]
struct Parent {
    /// Predictions from earlier ordered transactions under this exact head.
    spending: Arc<SpendingHints>,
    /// Valid only for the exact backing hash under this proposal's BAL.
    previous: Option<Arc<ParentReads>>,
    /// Immutable values observed after applying this proposal's BAL.
    reads: Arc<ParentReads>,
    base: B256,
    header: SealedHeader<TempoHeader>,
    attrs: TempoNextBlockEnvAttributes,
    list: Option<Arc<Bal>>,
    after: BlockAccessIndex,
}

impl Parent {
    fn new(
        candidate: &SpeculationParent,
        attrs: TempoNextBlockEnvAttributes,
        runtime: &TaskExecutor,
    ) -> Result<Self, PayloadBuilderError> {
        let block = &candidate.block;
        let count = block.body().transactions.len();
        let list = if let Some(bytes) = &candidate.access_list {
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
            Some(Arc::new(
                Bal::try_from(accounts).map_err(PayloadBuilderError::other)?,
            ))
        } else {
            None
        };
        let base = if list.is_some() {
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
            list,
            after: BlockAccessIndex::new(count as u64 + 2),
        })
    }

    fn open(
        &self,
        provider: &impl StateProviderFactory,
    ) -> Result<CacheDB<Db<StateProviderDatabase<EvmStateProviderBox>>>, PayloadBuilderError> {
        let state = provider.state_by_block_hash(self.base)?;
        let provider: EvmStateProviderBox = Box::new(state.into_evm_state_provider());
        let mut db = CacheDB::new(Db::new(StateProviderDatabase::new(provider)));
        db.insert_block_hash(&U256::from(self.header.number()), &self.header.hash());
        if let Some(list) = &self.list {
            db.bal_context.set_bal(Arc::clone(list));
            db.bal_context.set_bal_index(self.after);
            db.bal_context.set_allow_db_fallback(true);
        }
        Ok(db)
    }
}

/// Keep the read set contiguous across the worker boundary. The producer frees
/// its own per-account hash tables instead of passing them to the serial consumer.
struct Inputs {
    /// Fee keys for conflict resolution on this exact worker result.
    fees: Option<rebase::FeeSlots>,
    /// If present, the result needs its ring write restored before publication.
    reservation: Option<rebase::Reservation>,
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
    /// The parent already consumed this reservation.
    replay: bool,
    result: Option<TempoTxResult>,
    pointer: Option<U256>,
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
    previous: Option<Arc<ParentReads>>,
    reads: Arc<ParentReads>,
    /// Ring victims and expiries read from this parent for this batch only.
    evictions: Vec<(U256, U256)>,
    redirect: bool,
    predicted: Option<std::rc::Rc<std::cell::RefCell<Cache>>>,
    queue: Queue,
    parent: B256,
    source: CacheDB<D>,
}

impl<D> PrefixDb<D> {
    fn lookup<T>(&self, wait: bool, lookup: impl FnOnce(&Cache) -> Option<T>) -> Option<T> {
        let guard = if self.redirect || wait {
            self.queue.0.lock()
        } else {
            self.queue.0.try_lock()?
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
        .or_else(|| {
            if *address != NONCE_PRECOMPILE_ADDRESS {
                return None;
            }
            self.evictions
                .iter()
                .find_map(|(k, value)| (k == key).then_some(*value))
        })
        .map_or_else(
            || {
                // Only use a parent's read where the current BAL can supersede
                // it. Restrict this to permanent precompiles, not EVM storage
                // whose lifetime may end in a creation or destruction.
                if *address != NONCE_PRECOMPILE_ADDRESS
                    && *address != ACCOUNT_KEYCHAIN_ADDRESS
                    && !address.is_tip20()
                {
                    return DynDatabase::get_storage(&mut self.source, address, key);
                }
                let value = if let Some(old) =
                    self.previous.as_ref().and_then(|p| p.get(*address, *key))
                    && let Ok(overwrite) = self.source.bal_context.bal_storage(address, key)
                {
                    self.reads.hits.fetch_add(1, Ordering::Relaxed);
                    overwrite.unwrap_or(old)
                } else {
                    DynDatabase::get_storage(&mut self.source, address, key)?
                };
                self.reads.insert(*address, *key, value);
                Ok(value)
            },
            Ok,
        )
    }

    fn get_block_hash(&mut self, number: &U256) -> DbResult<B256> {
        DynDatabase::get_block_hash(&mut self.source, number)
    }
}

// The ring and seen keys may already have been updated by the ordered prefix.
fn import_evictions(cache: &mut Cache, reads: Vec<(U256, U256)>) {
    let storage = cache.storage.entry(NONCE_PRECOMPILE_ADDRESS).or_default();
    if !storage.wiped {
        for (key, value) in reads {
            storage.slots.entry(key).or_insert(value);
        }
    }
}

enum Prediction {
    Independent {
        prefix: Queue,
        snapshot: Option<Cache>,
        prefetch: Sender<Vec<(U256, U256)>>,
    },
    Redirect(Queue),
}

fn execute_batch(
    provider: &impl StateProviderFactory,
    parent: &Parent,
    config: &TempoEvmConfig,
    env: &TempoEvmEnv,
    batch: Vec<(BestTransaction, Option<u32>)>,
    closed: &AtomicBool,
    prediction: Prediction,
    mut stream: impl FnMut(Work) -> bool,
) -> Result<Vec<Work>, PayloadBuilderError> {
    let mut out = Vec::with_capacity(batch.len());
    if closed.load(Ordering::Relaxed) {
        return Ok(out);
    }
    let mut source = parent.open(provider)?;
    let ring_key = NonceManager::new().expiring_nonce_ring_ptr.slot();
    let mut evictions = Vec::new();
    let mut prefetched = false;
    let ring = if let Prediction::Independent { prefetch, .. } = &prediction
        && batch.iter().any(|(_, offset)| offset.is_some())
    {
        let ring = DynDatabase::get_storage(&mut source, &NONCE_PRECOMPILE_ADDRESS, &ring_key)
            .map_err(PayloadBuilderError::other)?;
        let nonce = NonceManager::new();
        let mut reads = Vec::with_capacity(batch.len() * 2 + 1);
        reads.push((ring_key, ring));
        for offset in batch.iter().filter_map(|(_, offset)| *offset) {
            if closed.load(Ordering::Relaxed) {
                return Ok(out);
            }
            let index =
                (ring + U256::from(offset)) % U256::from(env.spec.expiring_nonce_set_capacity());
            let key = nonce.expiring_nonce_ring[index.to::<u32>()].slot();
            let victim = DynDatabase::get_storage(&mut source, &NONCE_PRECOMPILE_ADDRESS, &key)
                .map_err(PayloadBuilderError::other)?;
            reads.push((key, victim));
            if !victim.is_zero() {
                let seen = nonce.expiring_nonce_seen[B256::from(victim)].slot();
                let expiry =
                    DynDatabase::get_storage(&mut source, &NONCE_PRECOMPILE_ADDRESS, &seen)
                        .map_err(PayloadBuilderError::other)?;
                reads.push((seen, expiry));
            }
        }
        // A full channel only loses the early hint. The worker still returns its reads.
        // Reuse only as a fallback for the same immutable parent. The worker
        // still records each read, and conflict checking sees the real value.
        evictions = reads;
        prefetched = prefetch.try_send(evictions.clone()).is_ok();
        if !prefetched {
            tracing::trace!(target: "payload_builder::quitter", "skipped early eviction hint");
        }
        ring
    } else {
        U256::ZERO
    };
    let retry = matches!(
        prediction,
        Prediction::Redirect(_)
            | Prediction::Independent {
                snapshot: Some(_),
                ..
            }
    );
    // The first pass consults the published overlay opportunistically. A
    // busy publisher falls through to the parent, never blocking an I/O worker.
    let (queue, predicted) = match prediction {
        Prediction::Redirect(queue) => (queue, None),
        Prediction::Independent {
            prefix: queue,
            snapshot,
            ..
        } => (
            queue,
            snapshot.map(|cache| std::rc::Rc::new(std::cell::RefCell::new(cache))),
        ),
    };
    let streaming = predicted.is_some();
    let db = PrefixDb {
        spending: parent.spending.clone(),
        previous: parent.previous.clone(),
        reads: parent.reads.clone(),
        evictions,
        redirect: retry && !streaming,
        predicted: predicted.clone(),
        queue,
        parent: parent.header.hash(),
        source,
    };
    let mut evm = BlockExecutorFactory::evm_with_env(config, db, env.clone());
    // Redirected executions also race the fee accumulator and ring cursor.
    // Without their actions a successful redirect needs a third, serial pass.
    config.record_storage_actions(&mut evm);
    let ctx = config
        .context_for_next_block(&parent.header, parent.attrs.clone())
        .map_err(PayloadBuilderError::other)?;
    let mut worker = config.create_executor(evm, ctx);
    let mut charge = 0;
    for (tx, offset) in batch {
        if closed.load(Ordering::Relaxed) || charge >= MAX_BATCH_BYTES {
            break;
        }
        let start = Instant::now();
        // A prediction, not a relaxation of nonce checks. The ordered consumer
        // checks this pointer, the old entry and both seen slots before reuse.
        let pointer = offset.map(|offset| {
            let pos =
                (ring + U256::from(offset)) % U256::from(env.spec.expiring_nonce_set_capacity());
            worker.evm_mut().overlay_db_mut().insert_account_storage(
                &NONCE_PRECOMPILE_ADDRESS,
                &ring_key,
                &pos,
            );
            ring
        });
        // When the ordered consumer has the eviction reads, even first-pass
        // workers can leave the ring unassigned. On a full channel retain the
        // original path so the read set still brings back the predicted victim.
        let deferred =
            (streaming || (prefetched && offset.is_some())) && tx.transaction.is_expiring_nonce();
        worker.evm_mut().ext_mut().defer_nonce_ring = deferred;
        if deferred && offset.is_none() {
            DynDatabase::get_storage(
                worker.evm_mut().overlay_db_mut(),
                &NONCE_PRECOMPILE_ADDRESS,
                &ring_key,
            )
            .map_err(PayloadBuilderError::other)?;
        }
        let result = match worker.execute_transaction_without_commit(tx.transaction.executable()) {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::trace!(target: "payload_builder::quitter", %error, gas_limit=tx.gas_limit(), "could not speculate independently");
                worker.evm_mut().state_mut().clear_transaction_state();
                None
            }
        };
        // An invalid transaction may have exited before accessing the predicted ring
        // slot. Without this read, all later reservations can get stuck behind that hole.
        if !prefetched
            && result.is_none()
            && let Some(index) = offset
        {
            let nonce = NonceManager::new();
            let slot =
                (ring + U256::from(index)) % U256::from(env.spec.expiring_nonce_set_capacity());
            let db = worker.evm_mut().overlay_db_mut();
            let key = nonce.expiring_nonce_ring[slot.to::<u32>()].slot();
            let victim = DynDatabase::get_storage(db, &NONCE_PRECOMPILE_ADDRESS, &key)
                .map_err(PayloadBuilderError::other)?;
            if !victim.is_zero() {
                let key = nonce.expiring_nonce_seen[B256::from(victim)].slot();
                DynDatabase::get_storage(db, &NONCE_PRECOMPILE_ADDRESS, &key)
                    .map_err(PayloadBuilderError::other)?;
            }
        }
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
        // The redirect did not reserve a ring entry. Rebase only when its
        // actual nonce-manager read is available to the ordered consumer.
        let pointer = if retry && tx.transaction.is_expiring_nonce() {
            reads
                .storage
                .get(&NONCE_PRECOMPILE_ADDRESS)
                .and_then(|view| view.slots.get(&ring_key))
                .copied()
        } else {
            pointer
        };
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
        let replay = result.is_none()
            && pointer.is_some()
            && tx.transaction.expiring_nonce_hash().is_some_and(|nonce| {
                let key = NonceManager::new().expiring_nonce_seen[nonce].slot();
                reads
                    .storage
                    .get(&NONCE_PRECOMPILE_ADDRESS)
                    .and_then(|view| view.slots.get(&key))
                    .is_some_and(|expiry| *expiry > env.block.timestamp)
            });

        // A dense multicall always runs again on the ordered window. Discard its
        // provisional output here, before copying its entire state for ring rebasing.
        let warm_only = !retry
            && offset.is_some()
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
        let mut reservation = None;
        let result = result.and_then(|result| {
            if deferred {
                pointer?;
                reservation = Some(rebase::deferred(
                    result.pending_state(),
                    tx.transaction.expiring_nonce_hash()?,
                )?);
                return Some(result);
            }
            if pointer.is_some()
                && let Some(hash) = tx.transaction.expiring_nonce_hash()
                && let Some(from) = reads
                    .storage
                    .get(&NONCE_PRECOMPILE_ADDRESS)
                    .and_then(|storage| storage.slots.get(&ring_key))
            {
                result.try_rebase(|state| {
                    reservation = rebase::detach(state, hash, *from);
                    Some(())
                })
            } else {
                Some(result)
            }
        });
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
            reservation,
            accounts: reads.accounts.into_iter().collect(),
            storage,
            slots,
            contracts: reads.contracts.into_iter().collect(),
            block_hashes: reads.block_hashes.into_iter().collect(),
        };
        let work = Work {
            warm_only,
            tx,
            replay,
            reads,
            result,
            pointer,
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

    use evm2::block::{AccountUpdate, bundle_state::StorageSlot};
    use tempo_chainspec::spec::DEV;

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
    fn eviction_hints_never_replace_ordered_writes_or_revive_wiped_storage() {
        let mut cache = Cache::default();
        import_evictions(&mut cache, vec![(U256::ZERO, U256::ONE)]);
        import_evictions(&mut cache, vec![(U256::ZERO, U256::ZERO)]);
        let storage = cache.storage.get_mut(&NONCE_PRECOMPILE_ADDRESS).unwrap();
        assert_eq!(storage.slots[&U256::ZERO], U256::ONE);
        storage.wiped = true;
        import_evictions(&mut cache, vec![(U256::ONE, U256::ONE)]);
        assert!(
            !cache.storage[&NONCE_PRECOMPILE_ADDRESS]
                .slots
                .contains_key(&U256::ONE)
        );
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
            previous: Some(old),
            reads: Arc::default(),
            evictions: Vec::new(),
            redirect: false,
            predicted: None,
            parent: B256::ZERO,
            queue: Queue::default(),
            source,
        };
        assert_eq!(db.get_storage(&address, &U256::ONE).unwrap(), U256::ZERO);
        assert_eq!(
            db.get_storage(&address, &U256::ZERO).unwrap(),
            U256::from(12)
        );
        assert_eq!(db.reads.get(address, U256::ONE), Some(U256::ZERO));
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
        assert_eq!(db.reads.get(address, U256::ZERO), Some(U256::from(12)));
        db.spending = Arc::default();
        assert_eq!(
            db.get_storage(&address, &U256::ZERO).unwrap(),
            U256::from(12)
        );
        db.previous = None;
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
