/// Pool for all transactions: user nonces (nonce_key > 0) and the protocol nonce, both tracked on
/// chain.
use crate::{
    authority_counts::AuthorityCounts, metrics::AA2dPoolMetrics,
    transaction::TempoPooledTransaction,
};
use alloy_consensus::Transaction;
use alloy_primitives::{
    Address, TxHash, U256,
    map::{AddressMap, B256Map, HashMap, HashSet, U256Map, hash_map},
};
use parking_lot::Mutex;
use reth_primitives_traits::{InMemorySize, transaction::error::InvalidTransactionError};
use reth_tracing::tracing::trace;
use reth_transaction_pool::{
    AllPoolTransactions, BestTransactions, GetPooledTransactionLimit, PoolResult, PoolTransaction,
    PriceBumpConfig, Priority, SubPool, SubPoolLimit, TransactionOrigin, ValidPoolTransaction,
    error::{InvalidPoolTransactionError, PoolError, PoolErrorKind},
    pool::{AddedPendingTransaction, AddedTransaction, QueuedReason, size::SizeTracker},
};
use reth_trie_common::bundle_state::BundleAccount;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use tempo_precompiles::NONCE_PRECOMPILE_ADDRESS;

type PoolUpdateResult = (
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
);
type StateUpdateResult = (
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
);

/// Sentinel max_fee value indicating tx.max_fee_per_gas() >= u64::MAX as u128,
/// which falls back to reading u128 directly from the transaction.
const WIDE_MAX_FEE: u64 = u64::MAX;

/// Sentinel submission id marking a free slot in `RegularMeta` and `ExpiringMeta`; never assigned
/// to a transaction.
const DEAD_SUBMISSION_ID: u64 = u64::MAX;

/// Sentinel u32 marking an absent index (indep_pos, protocol_lane, etc.).
const NONE_U32: u32 = u32::MAX;

/// High bit in `HashEntry::tagged_slot` distinguishing expiring slots from regular slots, so both
/// slot ids must stay below it; slot allocation checks this.
const EXPIRING_SLOT_TAG: u32 = 1 << 31;
const SLOT_INDEX_MASK: u32 = !EXPIRING_SLOT_TAG;

/// Number of lanes per CoW page (power of two).
const LANE_PAGE_SHIFT: usize = 5;
const LANE_PAGE_SIZE: usize = 1 << LANE_PAGE_SHIFT;
const LANE_PAGE_MASK: usize = LANE_PAGE_SIZE - 1;

/// Number of expiring transactions per CoW page (power of two).
const EXPIRING_PAGE_SHIFT: usize = 6;
const EXPIRING_PAGE_SIZE: usize = 1 << EXPIRING_PAGE_SHIFT;
const EXPIRING_PAGE_MASK: usize = EXPIRING_PAGE_SIZE - 1;

/// Capacity of the live-update ring buffer: the capacity a `tokio::sync::broadcast` channel of 200
/// rounds up to, so an iterator lags behind the feed exactly when it would with that channel.
const LIVE_RING_CAPACITY: usize = 256;

/// Maximum number of new transactions to drain from the live feed per `next()` call.
const MAX_NEW_TRANSACTIONS_PER_BATCH: usize = 16;

/// Cached fee parameters for branchless 64-bit priority computation without dereferencing Arc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TxFeeInfo {
    /// max_fee_per_gas if < u64::MAX, else WIDE_MAX_FEE sentinel.
    max_fee: u64,
    /// max_priority_fee_per_gas().unwrap_or(max_fee).min(u64::MAX as u128) as u64.
    max_priority_fee: u64,
}

impl TxFeeInfo {
    #[inline]
    fn from_tx(tx: &TempoPooledTransaction) -> Self {
        let raw_max_fee = tx.max_fee_per_gas();
        let raw_prio = tx.max_priority_fee_per_gas().unwrap_or(raw_max_fee);
        Self {
            max_fee: if raw_max_fee < u128::from(WIDE_MAX_FEE) {
                raw_max_fee as u64
            } else {
                WIDE_MAX_FEE
            },
            max_priority_fee: raw_prio.min(u128::from(u64::MAX)) as u64,
        }
    }

    #[inline(always)]
    const fn is_wide(self) -> bool {
        self.max_fee == WIDE_MAX_FEE
    }

    #[inline(always)]
    fn priority_u64_fast(self, base_fee: u64) -> Option<u64> {
        debug_assert!(!self.is_wide());
        let fee = self.max_fee.checked_sub(base_fee)?;
        Some(fee.min(self.max_priority_fee))
    }

    #[inline]
    fn priority_u64_exact(self, tx: &TempoPooledTransaction, base_fee: u64) -> Option<u64> {
        if !self.is_wide() {
            return self.priority_u64_fast(base_fee);
        }
        tx.effective_tip_per_gas(base_fee)
            .map(|p| p.min(u128::from(u64::MAX)) as u64)
    }

    #[inline]
    fn priority_exact(self, tx: &TempoPooledTransaction, base_fee: u64) -> Priority<u64> {
        match self.priority_u64_exact(tx, base_fee) {
            Some(v) => Priority::Value(v),
            None => Priority::None,
        }
    }
}

/// Entry stored inside a lane's sorted transaction vector.
///
/// Caches what eviction and iteration read on every step (nonce, submission id, fees, size,
/// status) next to the transaction so they don't dereference it.
#[derive(Debug, Clone)]
struct LaneTx {
    nonce: u64,
    submission_id: u64,
    fee: TxFeeInfo,
    size: usize,
    slot_idx: u32,
    is_pending: bool,
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
}

/// All transactions for a single `(sender, nonce_key)` lane, sorted ascending by nonce.
///
/// Shared with [`BestAA2dTransactions`] snapshots through its page, so a write to a lane that a
/// live snapshot still holds clones it first; see [`AA2dPool`]'s Snapshots section.
#[derive(Debug, Clone)]
struct LaneTxs {
    seq_id: AASequenceId,
    txs: Vec<LaneTx>,
}

/// One copy-on-write page of `LANE_PAGE_SIZE` regular lanes, indexed by the low bits of the lane id.
#[derive(Debug, Clone)]
struct LanePage {
    lanes: [Option<Arc<LaneTxs>>; LANE_PAGE_SIZE],
}

impl Default for LanePage {
    fn default() -> Self {
        Self {
            lanes: std::array::from_fn(|_| None),
        }
    }
}

/// One copy-on-write page of `EXPIRING_PAGE_SIZE` expiring nonce transactions, indexed by the low
/// bits of the expiring slot id.
#[derive(Debug, Clone)]
struct ExpiringPage {
    txs: [Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>>; EXPIRING_PAGE_SIZE],
}

impl Default for ExpiringPage {
    fn default() -> Self {
        Self {
            txs: std::array::from_fn(|_| None),
        }
    }
}

/// Mutable per-lane metadata, kept flat in `AA2dPool::lane_meta` and indexed by lane id. Not shared
/// with snapshots, so updating it never clones a page.
#[derive(Debug, Clone, Copy)]
struct LaneMeta {
    /// Index in AA2dPool::indep_heads, or NONE_U32 if this lane has no independent head.
    indep_pos: u32,
    /// Position range `[pending_start, pending_end)` of the lane's pending transactions in
    /// `LaneTxs::txs`, or `0..0` when none is pending.
    ///
    /// A lane's pending transactions come before its queued ones, so every transaction in the
    /// range is pending and eviction finds the end of a lane's pending run without walking it.
    /// The exceptions are transient and follow an add whose `on_chain_nonce` disagrees with the
    /// pool's last state update, as when validation races a block: a pending transaction added
    /// ahead of it, or a pending transaction replaced by a parked one. Either can leave a queued
    /// transaction inside the range until the lane's next nonce change recomputes it; see
    /// `AA2dPool::pending_run_end_pos` and `AA2dPool::recompute_lane_pending_range`.
    pending_start: u32,
    /// End of the pending range; see `pending_start`.
    pending_end: u32,
    /// Whether this lane is a 2D lane with nonce_key != 0.
    is_2d: bool,
    /// Whether this lane ID is currently allocated.
    alive: bool,
    /// Whether this 2D lane's NonceManager storage slot is currently in `slot_to_nonce_entry`.
    slot_indexed: bool,
}

impl LaneMeta {
    const fn dead() -> Self {
        Self {
            indep_pos: NONE_U32,
            pending_start: 0,
            pending_end: 0,
            is_2d: false,
            alive: false,
            slot_indexed: false,
        }
    }

    #[inline(always)]
    const fn has_pending(self) -> bool {
        self.pending_start < self.pending_end
    }
}

/// Dense, 32-byte (half cache-line) metadata for one independent lane head: the lane's pending,
/// executable transaction at its on-chain nonce. Snapshots seed their heap from these.
#[derive(Debug, Clone, Copy)]
struct IndepHead {
    fee: TxFeeInfo,
    submission_id: u64,
    lane_id: u32,
    tx_pos: u32,
}

/// Flat metadata for one regular transaction, in `AA2dPool::regular_meta` and indexed by its slot id.
///
/// Eviction checks lazy heap entries against this without touching the lane.
#[derive(Debug, Clone, Copy)]
struct RegularMeta {
    fee: TxFeeInfo,
    submission_id: u64,
    nonce: u64,
    lane_id: u32,
    is_pending: bool,
    alive: bool,
}

impl RegularMeta {
    const fn dead() -> Self {
        Self {
            fee: TxFeeInfo {
                max_fee: 0,
                max_priority_fee: 0,
            },
            submission_id: DEAD_SUBMISSION_ID,
            nonce: 0,
            lane_id: 0,
            is_pending: false,
            alive: false,
        }
    }
}

/// Flat metadata for one expiring nonce transaction (24 bytes), in `AA2dPool::expiring_meta` and
/// indexed by its expiring slot id. A free slot holds `DEAD_SUBMISSION_ID`.
#[derive(Debug, Clone, Copy)]
struct ExpiringMeta {
    fee: TxFeeInfo,
    submission_id: u64,
    /// Whether this expiring transaction's storage slot is currently in `slot_to_nonce_entry`.
    slot_indexed: bool,
}

impl ExpiringMeta {
    const fn dead() -> Self {
        Self {
            fee: TxFeeInfo {
                max_fee: 0,
                max_priority_fee: 0,
            },
            submission_id: DEAD_SUBMISSION_ID,
            slot_indexed: false,
        }
    }

    #[inline(always)]
    const fn is_alive(self) -> bool {
        self.submission_id != DEAD_SUBMISSION_ID
    }
}

/// Compact inline list of u32 IDs (zero heap allocation for 0 or 1 item).
#[derive(Debug, Default, Clone)]
enum SmallU32s {
    #[default]
    Empty,
    One(u32),
    Many(Vec<u32>),
}

impl SmallU32s {
    #[inline]
    fn push(&mut self, id: u32) {
        match self {
            Self::Empty => *self = Self::One(id),
            Self::One(first) => {
                let f = *first;
                *self = Self::Many(vec![f, id]);
            }
            Self::Many(v) => v.push(id),
        }
    }

    #[inline]
    fn remove(&mut self, id: u32) {
        match self {
            Self::Empty => {}
            Self::One(first) => {
                if *first == id {
                    *self = Self::Empty;
                }
            }
            Self::Many(v) => {
                if let Some(pos) = v.iter().position(|&x| x == id) {
                    v.swap_remove(pos);
                    if v.len() == 1 {
                        *self = Self::One(v[0]);
                    } else if v.is_empty() {
                        *self = Self::Empty;
                    }
                }
            }
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn as_slice(&self) -> &[u32] {
        match self {
            Self::Empty => &[],
            Self::One(x) => std::slice::from_ref(x),
            Self::Many(v) => v.as_slice(),
        }
    }
}

/// Per-sender lane index: stores the protocol lane (nonce_key == 0) directly and any
/// 2D lanes (nonce_key != 0) inline.
#[derive(Debug, Clone)]
struct SenderLanes {
    protocol_lane: u32,
    extra_lanes: SmallU32s,
}

impl SenderLanes {
    const fn new() -> Self {
        Self {
            protocol_lane: NONE_U32,
            extra_lanes: SmallU32s::Empty,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.protocol_lane == NONE_U32 && self.extra_lanes.is_empty()
    }
}

/// Entry stored in `by_hash` so hash-based removals jump straight to the transaction's slot.
#[derive(Debug, Clone)]
struct HashEntry {
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
    /// High bit 0 => regular slot_idx; high bit 1 => expiring exp_slot.
    tagged_slot: u32,
}

/// Compact 24-byte eviction min-heap entry.
///
/// Orders by:
/// 1. Priority ascending (lowest priority evicted first, `Priority::None` before any value)
/// 2. Submission ID descending (newer transactions evicted first among same priority)
///
/// This is the inverse of the execution order (where highest priority, oldest submission wins).
/// Newer transactions are evicted first to preserve older transactions that have been waiting
/// longer.
///
/// The priority is computed at the pool's base fee when the entry is pushed; see [`EvictMinHeap`]
/// for when an entry is still valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvictEntry {
    priority: u64,
    inv_sub_id: u64,
    slot_idx: u32,
    has_priority: bool,
}

impl EvictEntry {
    #[inline(always)]
    const fn new(prio: Option<u64>, submission_id: u64, slot_idx: u32) -> Self {
        match prio {
            Some(p) => Self {
                priority: p,
                inv_sub_id: !submission_id,
                slot_idx,
                has_priority: true,
            },
            None => Self {
                priority: 0,
                inv_sub_id: !submission_id,
                slot_idx,
                has_priority: false,
            },
        }
    }

    /// Returns true if self should be evicted strictly before other.
    #[inline(always)]
    const fn is_worse_than(&self, other: &Self) -> bool {
        if self.has_priority != other.has_priority {
            return !self.has_priority;
        }
        if self.priority != other.priority {
            return self.priority < other.priority;
        }
        self.inv_sub_id < other.inv_sub_id
    }

    /// Branchless [`Self::is_worse_than`], for heap sifts, whose child comparisons are
    /// unpredictable. Top-K scans keep the branchy form: most candidates fail its first check.
    #[inline(always)]
    const fn is_worse_than_sift(&self, other: &Self) -> bool {
        let a = ((self.priority as u128) << 64) | self.inv_sub_id as u128;
        let b = ((other.priority as u128) << 64) | other.inv_sub_id as u128;
        (!self.has_priority & other.has_priority)
            | ((self.has_priority == other.has_priority) & (a < b))
    }
}

/// 4-ary min-heap over [`EvictEntry`] with in-place O(N) Floyd heapify.
///
/// The pool's eviction heaps are lazy: removals, demotions and promotions leave old entries in
/// place. An entry is valid only while its slot is alive, has the heap's pending status (regular
/// heaps) and holds the entry's submission id, which changes on replacement and slot reuse.
/// Eviction pops invalid entries as it meets them, and a valid duplicate left by a
/// demote-then-promote cycle is harmless. A heap whose length exceeds twice its live count plus
/// 256 is cleared and marked dirty, which bounds it; a dirty heap takes no pushes and is rebuilt
/// from its slab when eviction next needs it.
/// Minimum live entries before a rebuild uses a bounded Top-K eviction buffer instead of a full
/// heap. Keeps base-fee changes followed by small eviction batches O(N) scan with L1-resident heap.
const EVICT_TOPK_MIN_LIVE: usize = 512;
/// Buffer size for Top-K eviction selection (127 entries in the min-heap + 1 cutoff threshold).
const EVICT_TOPK_SIZE: usize = 128;

#[derive(Debug, Default)]
struct EvictMinHeap {
    data: Vec<EvictEntry>,
    /// When `Some(c)`, `data` holds all live entries strictly worse than `c` (while every
    /// excluded live entry is `>= c`). Once `data` drains empty, the caller upgrades to a full
    /// rebuild.
    cutoff: Option<EvictEntry>,
}

impl EvictMinHeap {
    #[inline]
    fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.data.capacity()
    }

    #[inline]
    fn clear(&mut self) {
        self.data.clear();
        self.cutoff = None;
    }

    #[inline]
    fn shrink_to(&mut self, min_capacity: usize) {
        self.data.shrink_to(min_capacity);
    }

    #[inline]
    fn peek(&self) -> Option<EvictEntry> {
        self.data.first().copied()
    }

    #[inline]
    fn push(&mut self, entry: EvictEntry) {
        if let Some(cutoff) = self.cutoff
            && !entry.is_worse_than(&cutoff)
        {
            return;
        }
        let pos = self.data.len();
        self.data.push(entry);
        self.sift_up(pos);
    }

    /// Sifts down in a binary max-heap (ordered by `!is_worse_than`, so index 0 holds the least-bad
    /// entry in the buffer). Used during O(N) Top-K selection.
    #[inline]
    fn sift_down_max(buf: &mut [EvictEntry], mut pos: usize) {
        let len = buf.len();
        let item = buf[pos];
        loop {
            let left = (pos << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            // Pick the child that is LESS bad (i.e. NOT worse than the other).
            let best = if right < len && buf[left].is_worse_than(&buf[right]) {
                right
            } else {
                left
            };
            // If item is already >= best (i.e. !item.is_worse_than(&best)), done.
            if !item.is_worse_than(&buf[best]) {
                break;
            }
            buf[pos] = buf[best];
            pos = best;
        }
        buf[pos] = item;
    }

    /// Feeds one candidate into a Top-K selection buffer of target size `EVICT_TOPK_SIZE`.
    #[inline]
    fn topk_feed(buf: &mut Vec<EvictEntry>, entry: EvictEntry) {
        if buf.len() < EVICT_TOPK_SIZE {
            buf.push(entry);
            if buf.len() == EVICT_TOPK_SIZE {
                let mut i = (EVICT_TOPK_SIZE >> 1) - 1;
                loop {
                    Self::sift_down_max(buf, i);
                    if i == 0 {
                        break;
                    }
                    i -= 1;
                }
            }
        } else if entry.is_worse_than(&buf[0]) {
            buf[0] = entry;
            Self::sift_down_max(buf, 0);
        }
    }

    /// Finalizes a Top-K selection buffer into a min-heap with its exact cutoff.
    fn finish_topk(&mut self) {
        if self.data.len() == EVICT_TOPK_SIZE {
            // `data[0]` is the least-bad of the K worst entries. Removing it leaves K-1 entries
            // strictly worse than `cutoff`, while every excluded entry is >= `cutoff`.
            let cutoff = self.data.swap_remove(0);
            self.cutoff = Some(cutoff);
        } else {
            self.cutoff = None;
        }
        self.heapify();
    }

    #[inline]
    fn pop(&mut self) -> Option<EvictEntry> {
        let last = self.data.pop()?;
        if self.data.is_empty() {
            return Some(last);
        }
        let top = self.data[0];
        self.data[0] = last;
        self.sift_down(0);
        Some(top)
    }

    /// Re-establishes the 4-ary min-heap invariant in O(N) time in place.
    fn heapify(&mut self) {
        let len = self.data.len();
        if len >= 2 {
            let mut i = (len - 2) >> 2;
            loop {
                self.sift_down(i);
                if i == 0 {
                    break;
                }
                i -= 1;
            }
        }
    }

    #[inline]
    fn sift_up(&mut self, mut pos: usize) {
        let item = self.data[pos];
        while pos > 0 {
            let parent = (pos - 1) >> 2;
            if !item.is_worse_than(&self.data[parent]) {
                break;
            }
            self.data[pos] = self.data[parent];
            pos = parent;
        }
        self.data[pos] = item;
    }

    #[inline]
    fn sift_down(&mut self, mut pos: usize) {
        let len = self.data.len();
        let item = self.data[pos];
        loop {
            let first = (pos << 2) + 1;
            if first >= len {
                break;
            }
            let mut best = first;
            if first + 3 < len {
                if self.data[first + 1].is_worse_than_sift(&self.data[best]) {
                    best = first + 1;
                }
                let mut best2 = first + 2;
                if self.data[first + 3].is_worse_than_sift(&self.data[best2]) {
                    best2 = first + 3;
                }
                if self.data[best2].is_worse_than_sift(&self.data[best]) {
                    best = best2;
                }
            } else {
                for c in (first + 1)..len {
                    if self.data[c].is_worse_than_sift(&self.data[best]) {
                        best = c;
                    }
                }
            }
            if !self.data[best].is_worse_than_sift(&item) {
                break;
            }
            self.data[pos] = self.data[best];
            pos = best;
        }
        self.data[pos] = item;
    }
}

/// Tag bits in BestHeapEntry::payload (bits 62..64).
const BEST_TAG_SHIFT: u32 = 62;
const BEST_TAG_SNAPSHOT_REGULAR: u64 = 0;
const BEST_TAG_SNAPSHOT_EXPIRING: u64 = 1;
const BEST_TAG_LIVE_REGULAR: u64 = 2;
const BEST_TAG_LIVE_EXPIRING: u64 = 3;
const BEST_LANE_MASK: u64 = (1u64 << 30) - 1;

/// Compact 24-byte max-heap entry for [`BestAA2dTransactions`].
///
/// The payload's top two bits tag the entry's source: a snapshot lane position (lane id in bits
/// 32..62, position in the low 32 bits), a snapshot expiring slot, or an index into the live
/// overlay's regular or expiring tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BestHeapEntry {
    priority: u64,
    inv_sub_id: u64,
    payload: u64,
}

impl BestHeapEntry {
    /// Entry for the snapshot transaction at `tx_pos` of lane `lane_id`. Lane ids fit in 30 bits;
    /// lane allocation checks this.
    #[inline(always)]
    const fn snapshot_regular(
        priority: u64,
        submission_id: u64,
        lane_id: u32,
        tx_pos: u32,
    ) -> Self {
        debug_assert!((lane_id as u64) <= BEST_LANE_MASK);
        Self {
            priority,
            inv_sub_id: !submission_id,
            payload: (BEST_TAG_SNAPSHOT_REGULAR << BEST_TAG_SHIFT)
                | ((lane_id as u64) << 32)
                | (tx_pos as u64),
        }
    }

    #[inline(always)]
    const fn snapshot_expiring(priority: u64, submission_id: u64, exp_slot: u32) -> Self {
        Self {
            priority,
            inv_sub_id: !submission_id,
            payload: (BEST_TAG_SNAPSHOT_EXPIRING << BEST_TAG_SHIFT) | (exp_slot as u64),
        }
    }

    #[inline(always)]
    const fn live_regular(priority: u64, submission_id: u64, live_idx: u32) -> Self {
        Self {
            priority,
            inv_sub_id: !submission_id,
            payload: (BEST_TAG_LIVE_REGULAR << BEST_TAG_SHIFT) | (live_idx as u64),
        }
    }

    #[inline(always)]
    const fn live_expiring(priority: u64, submission_id: u64, live_idx: u32) -> Self {
        Self {
            priority,
            inv_sub_id: !submission_id,
            payload: (BEST_TAG_LIVE_EXPIRING << BEST_TAG_SHIFT) | (live_idx as u64),
        }
    }

    #[inline(always)]
    const fn tag(self) -> u64 {
        self.payload >> BEST_TAG_SHIFT
    }

    #[inline(always)]
    const fn lane_id(self) -> u32 {
        ((self.payload >> 32) & BEST_LANE_MASK) as u32
    }

    #[inline(always)]
    const fn tx_pos(self) -> u32 {
        self.payload as u32
    }

    #[inline(always)]
    const fn slot_idx(self) -> u32 {
        self.payload as u32
    }

    /// Returns true if self has strictly higher priority (or older submission on tie) than other.
    #[inline(always)]
    const fn is_better_than(&self, other: &Self) -> bool {
        // Branchless lexicographic (priority, inv_sub_id) compare as one 128-bit comparison.
        let a = ((self.priority as u128) << 64) | self.inv_sub_id as u128;
        let b = ((other.priority as u128) << 64) | other.inv_sub_id as u128;
        a > b
    }
}

/// 4-ary max-heap over [`BestHeapEntry`] supporting O(N) Floyd heapify and fused `replace_top`.
#[derive(Debug, Default)]
struct BestMaxHeap {
    data: Vec<BestHeapEntry>,
}

impl BestMaxHeap {
    fn from_vec(data: Vec<BestHeapEntry>) -> Self {
        let len = data.len();
        let mut heap = Self { data };
        if len >= 2 {
            let mut i = (len - 2) >> 2;
            loop {
                heap.sift_down(i);
                if i == 0 {
                    break;
                }
                i -= 1;
            }
        }
        heap
    }

    #[inline]
    fn peek(&self) -> Option<BestHeapEntry> {
        self.data.first().copied()
    }

    #[inline]
    fn push(&mut self, entry: BestHeapEntry) {
        let pos = self.data.len();
        self.data.push(entry);
        self.sift_up(pos);
    }

    #[inline]
    fn pop(&mut self) -> Option<BestHeapEntry> {
        let last = self.data.pop()?;
        if self.data.is_empty() {
            return Some(last);
        }
        let top = self.data[0];
        self.data[0] = last;
        self.sift_down(0);
        Some(top)
    }

    /// Replaces the root entry in place and sifts down once (avoids pop + push on lane unlock).
    #[inline]
    fn replace_top(&mut self, entry: BestHeapEntry) {
        debug_assert!(!self.data.is_empty());
        self.data[0] = entry;
        self.sift_down(0);
    }

    #[inline]
    fn sift_up(&mut self, mut pos: usize) {
        let item = self.data[pos];
        while pos > 0 {
            let parent = (pos - 1) >> 2;
            if !item.is_better_than(&self.data[parent]) {
                break;
            }
            self.data[pos] = self.data[parent];
            pos = parent;
        }
        self.data[pos] = item;
    }

    #[inline]
    fn sift_down(&mut self, mut pos: usize) {
        let len = self.data.len();
        let item = self.data[pos];
        loop {
            let first = (pos << 2) + 1;
            if first >= len {
                break;
            }
            let mut best = first;
            if first + 3 < len {
                if self.data[first + 1].is_better_than(&self.data[best]) {
                    best = first + 1;
                }
                let mut best2 = first + 2;
                if self.data[first + 3].is_better_than(&self.data[best2]) {
                    best2 = first + 3;
                }
                if self.data[best2].is_better_than(&self.data[best]) {
                    best = best2;
                }
            } else {
                for c in (first + 1)..len {
                    if self.data[c].is_better_than(&self.data[best]) {
                        best = c;
                    }
                }
            }
            if !self.data[best].is_better_than(&item) {
                break;
            }
            self.data[pos] = self.data[best];
            pos = best;
        }
        self.data[pos] = item;
    }
}

/// Broadcast ring of new pending transactions for active [`BestAA2dTransactions`] iterators.
///
/// It replaces a `tokio::sync::broadcast` channel with the same lag behaviour. Iterators check
/// `head_seq` without locking and lock the ring only to drain. The pool sends only while some
/// receiver exists, and the last receiver to drop clears the ring.
#[derive(Debug)]
struct LiveBroadcast {
    head_seq: AtomicU64,
    receiver_count: AtomicUsize,
    ring: Mutex<Vec<Option<AA2dStoredTransaction>>>,
}

impl LiveBroadcast {
    fn new() -> Self {
        Self {
            head_seq: AtomicU64::new(0),
            receiver_count: AtomicUsize::new(0),
            ring: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    fn has_receivers(&self) -> bool {
        self.receiver_count.load(Ordering::Relaxed) > 0
    }

    fn subscribe(self: &Arc<Self>) -> LiveReceiver {
        self.receiver_count.fetch_add(1, Ordering::Relaxed);
        let next_seq = self.head_seq.load(Ordering::Acquire);
        LiveReceiver {
            shared: Arc::clone(self),
            next_seq,
        }
    }

    fn send(&self, tx: AA2dStoredTransaction) {
        let mut ring = self.ring.lock();
        if ring.is_empty() {
            ring.resize(LIVE_RING_CAPACITY, None);
        }
        let seq = self.head_seq.load(Ordering::Relaxed);
        ring[(seq as usize) % LIVE_RING_CAPACITY] = Some(tx);
        self.head_seq.store(seq + 1, Ordering::Release);
    }
}

/// One iterator's cursor into [`LiveBroadcast`].
#[derive(Debug)]
struct LiveReceiver {
    shared: Arc<LiveBroadcast>,
    next_seq: u64,
}

impl LiveReceiver {
    #[inline(always)]
    fn has_pending(&self) -> bool {
        self.shared.head_seq.load(Ordering::Acquire) != self.next_seq
    }

    /// Appends up to `max` transactions this receiver hasn't seen to `out`.
    ///
    /// A receiver more than `LIVE_RING_CAPACITY` behind skips to the oldest one still held. The
    /// skipped notifications are lost to this iterator, which can then still yield a transaction
    /// they replaced, as it would for any replacement that arrives after the iterator was created.
    fn drain_batch(&mut self, out: &mut Vec<AA2dStoredTransaction>, max: usize) {
        let ring = self.shared.ring.lock();
        let head = self.shared.head_seq.load(Ordering::Relaxed);
        if self.next_seq >= head || ring.is_empty() {
            return;
        }
        if head - self.next_seq > LIVE_RING_CAPACITY as u64 {
            self.next_seq = head - LIVE_RING_CAPACITY as u64;
        }
        let to_take = ((head - self.next_seq) as usize).min(max);
        for _ in 0..to_take {
            if let Some(tx) = &ring[(self.next_seq as usize) % LIVE_RING_CAPACITY] {
                out.push(tx.clone());
            }
            self.next_seq += 1;
        }
    }
}

impl Drop for LiveReceiver {
    fn drop(&mut self) {
        if self.shared.receiver_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut ring = self.shared.ring.lock();
            if self.shared.receiver_count.load(Ordering::Acquire) == 0 {
                ring.clear();
            }
        }
    }
}

/// A sub-pool that keeps track of 2D nonce transactions.
///
/// It maintains both pending and queued transactions.
///
/// A 2d nonce transaction is pending if it doesn't have a nonce gap for its nonce key, and is
/// queued if its nonce key set has nonce gaps.
///
/// This pool relies on state changes to track the nonces.
///
/// A sender's non-AA transactions and its AA transactions with nonce key 0 share one lane, whose
/// on-chain nonce is the account's protocol nonce.
///
/// # Layout
///
/// Each `(sender, nonce_key)` lane has a `u32` lane id. Its transactions live in a `LaneTxs`
/// sorted by nonce and its mutable bookkeeping in `LaneMeta`. Each regular transaction has a
/// slot id into `regular_meta` and each expiring nonce transaction one into `expiring_meta`.
/// These slabs are flat vectors indexed by id. Freed ids go on a free list and are reused before
/// a slab grows, so slabs never shrink and are sized by the pool's peak, not its current size.
/// Anything keyed by an id must therefore be cleared when the id is freed; see
/// `slot_to_nonce_entry`.
///
/// A lane's pending transactions occupy one contiguous position range of its vector; see
/// `LaneMeta`.
///
/// # Eviction heaps
///
/// Pending, queued and expiring eviction orders are lazy heaps over slot ids; see
/// `EvictMinHeap` for when an entry is valid and how the heaps stay bounded. Setting a new base
/// fee only marks them dirty, and the next eviction that needs one rebuilds it from its slab.
///
/// # Snapshots
///
/// Lanes and expiring transactions live in two-level copy-on-write page tables
/// (`Arc<Vec<Arc<page>>>`), so `best_transactions` shares them with its iterator in O(1)
/// instead of copying the pool. While a snapshot is alive, the first write to the page table, to a
/// page or to a lane clones it through [`Arc::make_mut`] under the pool's write lock: the table
/// costs one `Arc` bump per page, a page one per slot, and a lane a copy of its up to
/// `max_txs_per_lane` entries. Later writes to the same table, page or lane are in place until
/// the next snapshot.
///
/// # Limitations
///
/// * We assume new AA transactions either create a new nonce key (nonce 0) or use an existing
///   nonce key. To keep track of the known keys by accounts this pool relies on state changes to
///   promote transactions to pending.
#[derive(Debug)]
pub struct AA2dPool {
    /// Keeps track of transactions inserted in the pool.
    ///
    /// This way we can determine when transactions were submitted to the pool. Accepted
    /// insertions take the next id; it skips `DEAD_SUBMISSION_ID`.
    submission_id: u64,
    /// Two-level copy-on-write table of regular lanes, indexed by lane id and shared in O(1) with
    /// [`BestAA2dTransactions`]. `None` until the first lane is allocated.
    lane_pages: Option<Arc<Vec<Arc<LanePage>>>>,
    /// Mutable per-lane metadata, indexed by lane id.
    lane_meta: Vec<LaneMeta>,
    /// Freed lane ids, reused before `lane_meta` grows.
    free_lane_ids: Vec<u32>,
    /// Number of currently allocated lanes.
    active_lane_count: usize,
    /// Monotonically incremented whenever a lane id is freed; lets live best iterators prove an
    /// active lane id still maps to the same `AASequenceId` without scanning all lanes.
    freed_lane_epoch: u64,
    /// Lane id of each 2D lane (`nonce_key != 0`) by `(sender, nonce_key)`. Protocol lanes are
    /// found through `lanes_by_sender`.
    lane_by_seq: HashMap<AASequenceId, u32>,
    /// Per-sender lane index: the protocol lane and any 2D lanes.
    lanes_by_sender: AddressMap<SenderLanes>,
    /// Regular 2D nonce independent, pending, executable transactions, one per lane.
    ///
    /// Expiring nonce transactions are not included here because they are keyed by expiring
    /// nonce hash, not lane.
    indep_heads: Vec<IndepHead>,
    /// Metadata of every regular transaction, indexed by slot id.
    regular_meta: Vec<RegularMeta>,
    /// Freed regular slot ids, reused before `regular_meta` grows.
    free_regular_slots: Vec<u32>,
    /// _All_ transactions by hash, regular and expiring, each with its tagged slot id.
    by_hash: B256Map<HashEntry>,
    /// Two-level copy-on-write table of expiring nonce transactions, indexed by expiring slot id
    /// and shared in O(1) with snapshots. `None` until the first one is added.
    ///
    /// Expiring nonce transactions are always pending and independent. They use expiring nonce
    /// replay protection instead of sequential nonces.
    expiring_pages: Option<Arc<Vec<Arc<ExpiringPage>>>>,
    /// Metadata of every expiring nonce transaction, indexed by expiring slot id.
    expiring_meta: Vec<ExpiringMeta>,
    /// Freed expiring slot ids, reused before `expiring_meta` grows.
    free_expiring_slots: Vec<u32>,
    /// Expiring slot id by expiring nonce hash.
    expiring_by_hash: B256Map<u32>,
    /// Expiring slot ids by sender.
    expiring_by_sender: AddressMap<SmallU32s>,
    /// Pending regular 2D transactions in eviction order; see [`EvictMinHeap`].
    pending_heap: EvictMinHeap,
    /// Whether `pending_heap` must be rebuilt before use.
    pending_heap_dirty: bool,
    /// Queued regular 2D transactions in eviction order; see [`EvictMinHeap`].
    queued_heap: EvictMinHeap,
    /// Whether `queued_heap` must be rebuilt before use.
    queued_heap_dirty: bool,
    /// Expiring nonce transactions in eviction order; see [`EvictMinHeap`].
    ///
    /// Regular 2D transactions use the pending and queued heaps. Expiring nonce transactions are
    /// always pending but have no lane, so they need a separate index. Pending eviction compares
    /// the fronts of `pending_heap` and this heap.
    expiring_heap: EvictMinHeap,
    /// Whether `expiring_heap` must be rebuilt before use.
    expiring_heap_dirty: bool,
    /// Scratch buffer reused while processing nonce state updates.
    state_update_lane_changes: Vec<(u32, u64)>,
    /// Scratch buffer reused while processing included expiring nonce transactions.
    state_update_included_expiring_slots: Vec<u32>,
    /// Reverse index for the `NonceManager` storage slots this pool tracks.
    ///
    /// ```solidity
    ///  mapping(address => mapping(uint256 => uint64)) public nonces
    ///  mapping(bytes32 => bool) public expiring_nonce_seen
    /// ```
    ///
    /// Both mappings share one index so the state-update scan needs a single lookup per changed
    /// slot; see [`NonceSlotEntry`]. Entries hold lane ids and expiring slot ids, which are reused,
    /// so every path that frees a lane or an expiring slot removes its entry first. A stale entry
    /// would apply a later nonce change to whichever lane reuses the id.
    slot_to_nonce_entry: U256Map<NonceSlotEntry>,
    /// 2D lane ids allocated since the last `on_state_updates` sync that may not yet be in
    /// `slot_to_nonce_entry`.
    unindexed_lanes: Vec<u32>,
    /// Expiring slot ids allocated since the last `on_state_updates` sync that may not yet be in
    /// `slot_to_nonce_entry`.
    unindexed_expiring: Vec<u32>,
    /// Set when an unindexed queue exceeded its compaction bound; cleared after a slab scan.
    slots_need_full_scan: bool,
    /// Settings for this sub-pool.
    config: AA2dPoolConfig,
    /// Metrics for tracking pool statistics.
    metrics: AA2dPoolMetrics,
    /// Base fee used for transaction insertion and eviction-order priorities, and by
    /// [`Self::best_transactions`].
    base_fee: u64,
    /// Tracks the number of transactions per authority for DoS protection.
    txs_by_authority: AuthorityCounts,
    /// Number of pending transactions, including expiring nonce transactions.
    pending_count: usize,
    /// Number of queued regular 2D nonce transactions.
    queued_count: usize,
    /// Reported size of pending transactions, including expiring nonce transactions.
    pending_size: SizeTracker,
    /// Reported size of queued regular 2D nonce transactions.
    queued_size: SizeTracker,
    /// Used to broadcast new pending transactions to active [`BestAA2dTransactions`] iterators.
    /// Created by the first snapshot.
    notifier: OnceLock<Arc<LiveBroadcast>>,
}

impl Default for AA2dPool {
    fn default() -> Self {
        Self::new(AA2dPoolConfig::default())
    }
}

impl AA2dPool {
    /// Creates a new instance with the given config. Allocates nothing until the first insertion.
    pub fn new(config: AA2dPoolConfig) -> Self {
        Self {
            submission_id: 0,
            lane_pages: None,
            lane_meta: Vec::new(),
            free_lane_ids: Vec::new(),
            active_lane_count: 0,
            freed_lane_epoch: 0,
            lane_by_seq: HashMap::default(),
            lanes_by_sender: AddressMap::default(),
            indep_heads: Vec::new(),
            regular_meta: Vec::new(),
            free_regular_slots: Vec::new(),
            by_hash: B256Map::default(),
            expiring_pages: None,
            expiring_meta: Vec::new(),
            free_expiring_slots: Vec::new(),
            expiring_by_hash: B256Map::default(),
            expiring_by_sender: AddressMap::default(),
            pending_heap: EvictMinHeap::default(),
            pending_heap_dirty: true,
            queued_heap: EvictMinHeap::default(),
            queued_heap_dirty: true,
            expiring_heap: EvictMinHeap::default(),
            expiring_heap_dirty: true,
            state_update_lane_changes: Vec::new(),
            state_update_included_expiring_slots: Vec::new(),
            slot_to_nonce_entry: U256Map::default(),
            unindexed_lanes: Vec::new(),
            unindexed_expiring: Vec::new(),
            slots_need_full_scan: false,
            config,
            metrics: AA2dPoolMetrics::default(),
            base_fee: 0,
            txs_by_authority: AuthorityCounts::default(),
            pending_count: 0,
            queued_count: 0,
            pending_size: SizeTracker::default(),
            queued_size: SizeTracker::default(),
            notifier: OnceLock::new(),
        }
    }

    /// Returns whether any [`BestAA2dTransactions`] iterator is listening for new pending
    /// transactions.
    #[inline]
    fn has_active_receivers(&self) -> bool {
        self.notifier.get().is_some_and(|n| n.has_receivers())
    }

    /// Broadcasts a new pending transaction to all active [`BestAA2dTransactions`] iterators.
    #[inline]
    fn notify_new_pending_parts(
        &self,
        submission_id: u64,
        hint_lane_id: u32,
        transaction: &Arc<ValidPoolTransaction<TempoPooledTransaction>>,
    ) {
        if let Some(notifier) = self.notifier.get()
            && notifier.has_receivers()
        {
            notifier.send(AA2dStoredTransaction {
                submission_id,
                hint_lane_id,
                freed_lane_epoch: self.freed_lane_epoch,
                transaction: Arc::clone(transaction),
            });
        }
    }

    /// Updates all metrics to reflect the current state of the pool.
    #[inline]
    fn update_metrics(&self) {
        let (pending, queued) = self.pending_and_queued_txn_count();
        let total = self.by_hash.len();
        self.metrics.set_transaction_counts(total, pending, queued);
    }

    /// Returns the base fee the eviction orders are currently keyed against.
    #[cfg(test)]
    pub(crate) const fn base_fee(&self) -> u64 {
        self.base_fee
    }

    /// Sets the base fee used for eviction-order priorities and [`Self::best_transactions`].
    ///
    /// O(1) on a change: it marks the eviction heaps dirty, and the next eviction that needs one
    /// rebuilds it from its slab.
    pub(crate) fn set_base_fee(&mut self, base_fee: u64) {
        if self.base_fee == base_fee {
            return;
        }

        self.base_fee = base_fee;
        self.pending_heap_dirty = true;
        self.queued_heap_dirty = true;
        self.expiring_heap_dirty = true;
    }

    /// Returns the next submission id. Ids increase with every accepted insertion, skip
    /// `DEAD_SUBMISSION_ID` and wrap to 0 after it.
    #[inline]
    fn next_id(&mut self) -> u64 {
        let id = self.submission_id;
        self.submission_id = if id == DEAD_SUBMISSION_ID - 1 {
            0
        } else {
            id + 1
        };
        id
    }

    /// Returns the lane id of `seq_id`, if it has pooled transactions.
    #[inline]
    fn find_lane_id(&self, seq_id: &AASequenceId) -> Option<u32> {
        if seq_id.nonce_key.is_zero() {
            let sender_lanes = self.lanes_by_sender.get(&seq_id.address)?;
            (sender_lanes.protocol_lane != NONE_U32).then_some(sender_lanes.protocol_lane)
        } else {
            self.lane_by_seq.get(seq_id).copied()
        }
    }

    /// Returns the live lane `lane_id`.
    #[inline]
    fn lane_ref(&self, lane_id: u32) -> &LaneTxs {
        let idx = lane_id as usize;
        self.lane_pages.as_ref().expect("lane_pages must exist")[idx >> LANE_PAGE_SHIFT].lanes
            [idx & LANE_PAGE_MASK]
            .as_deref()
            .expect("live lane_id must exist")
    }

    /// Returns the live lane `lane_id` for writing.
    ///
    /// Clones the page table, the lane's page and the lane itself first if a snapshot still shares
    /// them; see [`AA2dPool`]'s Snapshots section.
    #[inline]
    fn lane_mut(&mut self, lane_id: u32) -> &mut LaneTxs {
        let idx = lane_id as usize;
        let pages = Arc::make_mut(self.lane_pages.as_mut().expect("lane_pages must exist"));
        let page = Arc::make_mut(&mut pages[idx >> LANE_PAGE_SHIFT]);
        Arc::make_mut(
            page.lanes[idx & LANE_PAGE_MASK]
                .as_mut()
                .expect("live lane_id must exist"),
        )
    }

    /// Returns the transaction in the live expiring slot `exp_slot`.
    #[inline]
    fn expiring_tx_ref(&self, exp_slot: u32) -> &Arc<ValidPoolTransaction<TempoPooledTransaction>> {
        let idx = exp_slot as usize;
        self.expiring_pages
            .as_ref()
            .expect("expiring_pages must exist")[idx >> EXPIRING_PAGE_SHIFT]
            .txs[idx & EXPIRING_PAGE_MASK]
            .as_ref()
            .expect("live exp_slot must exist")
    }

    /// Allocates an empty lane for `seq_id`, reusing a freed lane id first, and indexes it by
    /// sender and sequence id.
    fn alloc_lane(&mut self, seq_id: AASequenceId) -> u32 {
        let is_2d = !seq_id.nonce_key.is_zero();
        let lane_id = if let Some(id) = self.free_lane_ids.pop() {
            self.lane_meta[id as usize] = LaneMeta {
                indep_pos: NONE_U32,
                pending_start: 0,
                pending_end: 0,
                is_2d,
                alive: true,
                slot_indexed: false,
            };
            id
        } else {
            let id = u32::try_from(self.lane_meta.len())
                .ok()
                .filter(|&id| u64::from(id) <= BEST_LANE_MASK)
                .expect("lane id fits in the 30 bits BestHeapEntry packs it into");
            self.lane_meta.push(LaneMeta {
                indep_pos: NONE_U32,
                pending_start: 0,
                pending_end: 0,
                is_2d,
                alive: true,
                slot_indexed: false,
            });
            id
        };

        let page_idx = (lane_id as usize) >> LANE_PAGE_SHIFT;
        let slot_in_page = (lane_id as usize) & LANE_PAGE_MASK;
        let pages_arc = self.lane_pages.get_or_insert_with(|| Arc::new(Vec::new()));
        let pages = Arc::make_mut(pages_arc);
        if page_idx >= pages.len() {
            pages.resize_with(page_idx + 1, || Arc::new(LanePage::default()));
        }
        let page = Arc::make_mut(&mut pages[page_idx]);
        page.lanes[slot_in_page] = Some(Arc::new(LaneTxs {
            seq_id,
            txs: Vec::new(),
        }));

        self.active_lane_count += 1;
        let sender_entry = self
            .lanes_by_sender
            .entry(seq_id.address)
            .or_insert_with(SenderLanes::new);
        if is_2d {
            sender_entry.extra_lanes.push(lane_id);
            self.lane_by_seq.insert(seq_id, lane_id);
        } else {
            sender_entry.protocol_lane = lane_id;
        }

        lane_id
    }

    /// Frees the emptied lane `lane_id` and drops it from the sender and sequence indexes.
    ///
    /// The caller removes the lane's `slot_to_nonce_entry` entry first, since the id is reused.
    fn free_empty_lane(&mut self, lane_id: u32, seq_id: AASequenceId) {
        self.remove_indep_head(lane_id);
        let is_2d = self.lane_meta[lane_id as usize].is_2d;
        self.lane_meta[lane_id as usize] = LaneMeta::dead();
        self.free_lane_ids.push(lane_id);
        self.active_lane_count -= 1;
        self.freed_lane_epoch = self.freed_lane_epoch.wrapping_add(1);

        let idx = lane_id as usize;
        if let Some(pages_arc) = self.lane_pages.as_mut() {
            let pages = Arc::make_mut(pages_arc);
            let page = Arc::make_mut(&mut pages[idx >> LANE_PAGE_SHIFT]);
            page.lanes[idx & LANE_PAGE_MASK] = None;
        }

        if is_2d {
            self.lane_by_seq.remove(&seq_id);
        }
        if let hash_map::Entry::Occupied(mut entry) = self.lanes_by_sender.entry(seq_id.address) {
            if is_2d {
                entry.get_mut().extra_lanes.remove(lane_id);
            } else if entry.get().protocol_lane == lane_id {
                entry.get_mut().protocol_lane = NONE_U32;
            }
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    /// Stores `meta` in a free regular slot, reusing a freed slot id first, and returns the id.
    #[inline]
    fn alloc_regular_slot(&mut self, meta: RegularMeta) -> u32 {
        if let Some(slot) = self.free_regular_slots.pop() {
            self.regular_meta[slot as usize] = meta;
            slot
        } else {
            let slot = u32::try_from(self.regular_meta.len())
                .ok()
                .filter(|&slot| slot & EXPIRING_SLOT_TAG == 0)
                .expect("regular slot id stays below EXPIRING_SLOT_TAG");
            self.regular_meta.push(meta);
            slot
        }
    }

    /// Frees a regular slot. Heap entries for it become invalid; see [`EvictMinHeap`].
    #[inline]
    fn free_regular_slot(&mut self, slot_idx: u32) {
        self.regular_meta[slot_idx as usize] = RegularMeta::dead();
        self.free_regular_slots.push(slot_idx);
    }

    /// Makes the transaction at `tx_pos` the independent head of `lane_id`, replacing any head
    /// the lane had.
    #[inline]
    fn set_indep_head(&mut self, lane_id: u32, tx_pos: u32, fee: TxFeeInfo, submission_id: u64) {
        let head = IndepHead {
            fee,
            submission_id,
            lane_id,
            tx_pos,
        };
        let pos = self.lane_meta[lane_id as usize].indep_pos;
        if pos == NONE_U32 {
            let new_pos = self.indep_heads.len() as u32;
            self.indep_heads.push(head);
            self.lane_meta[lane_id as usize].indep_pos = new_pos;
        } else {
            self.indep_heads[pos as usize] = head;
        }
    }

    /// Removes the independent head of `lane_id`, if any, in O(1) by swapping the last head in.
    #[inline]
    fn remove_indep_head(&mut self, lane_id: u32) {
        let pos = self.lane_meta[lane_id as usize].indep_pos;
        if pos == NONE_U32 {
            return;
        }
        self.lane_meta[lane_id as usize].indep_pos = NONE_U32;
        self.indep_heads.swap_remove(pos as usize);
        if (pos as usize) < self.indep_heads.len() {
            let moved_lane = self.indep_heads[pos as usize].lane_id;
            self.lane_meta[moved_lane as usize].indep_pos = pos;
        }
    }

    /// Pushes a pending eviction entry, unless the heap is dirty. Clears the heap and marks it dirty
    /// instead once it exceeds twice the pending regular count plus 256.
    #[inline]
    fn push_pending_evict(
        &mut self,
        slot_idx: u32,
        fee: TxFeeInfo,
        submission_id: u64,
        tx: &TempoPooledTransaction,
    ) {
        if self.pending_heap_dirty {
            return;
        }
        let reg_pending = self.pending_count - self.expiring_by_hash.len();
        if self.pending_heap.len() > reg_pending.saturating_mul(2).saturating_add(256) {
            self.pending_heap.clear();
            self.pending_heap_dirty = true;
            return;
        }
        let prio = fee.priority_u64_exact(tx, self.base_fee);
        self.pending_heap
            .push(EvictEntry::new(prio, submission_id, slot_idx));
    }

    /// Pushes a queued eviction entry; see [`Self::push_pending_evict`].
    #[inline]
    fn push_queued_evict(
        &mut self,
        slot_idx: u32,
        fee: TxFeeInfo,
        submission_id: u64,
        tx: &TempoPooledTransaction,
    ) {
        if self.queued_heap_dirty {
            return;
        }
        if self.queued_heap.len() > self.queued_count.saturating_mul(2).saturating_add(256) {
            self.queued_heap.clear();
            self.queued_heap_dirty = true;
            return;
        }
        let prio = fee.priority_u64_exact(tx, self.base_fee);
        self.queued_heap
            .push(EvictEntry::new(prio, submission_id, slot_idx));
    }

    /// Pushes an expiring eviction entry; see [`Self::push_pending_evict`].
    #[inline]
    fn push_expiring_evict(
        &mut self,
        exp_slot: u32,
        fee: TxFeeInfo,
        submission_id: u64,
        tx: &TempoPooledTransaction,
    ) {
        if self.expiring_heap_dirty {
            return;
        }
        let exp_live = self.expiring_by_hash.len();
        if self.expiring_heap.len() > exp_live.saturating_mul(2).saturating_add(256) {
            self.expiring_heap.clear();
            self.expiring_heap_dirty = true;
            return;
        }
        let prio = fee.priority_u64_exact(tx, self.base_fee);
        self.expiring_heap
            .push(EvictEntry::new(prio, submission_id, exp_slot));
    }

    /// Rebuilds the pending heap from `regular_meta` at the current base fee in O(slab length).
    /// When `allow_topk` is true and the subpool is large, builds a bounded Top-K heap instead of
    /// heapifying the entire slab.
    fn rebuild_pending_heap(&mut self, allow_topk: bool) {
        let base_fee = self.base_fee;
        let reg_pending = self.pending_count - self.expiring_by_hash.len();
        self.pending_heap.clear();
        let use_topk = allow_topk && reg_pending > EVICT_TOPK_MIN_LIVE;
        let target_cap = if use_topk {
            EVICT_TOPK_SIZE
        } else {
            reg_pending
        };
        if self.pending_heap.capacity() > reg_pending.saturating_mul(4).saturating_add(4096) {
            self.pending_heap
                .shrink_to(reg_pending.saturating_mul(2).saturating_add(256));
        }
        self.pending_heap.data.reserve(target_cap);
        for (slot_idx, meta) in self.regular_meta.iter().enumerate() {
            if !meta.alive || !meta.is_pending {
                continue;
            }
            let prio = if !meta.fee.is_wide() {
                meta.fee.priority_u64_fast(base_fee)
            } else {
                let lane = self.lane_ref(meta.lane_id);
                let tx = lane
                    .txs
                    .binary_search_by_key(&meta.nonce, |t| t.nonce)
                    .ok()
                    .map(|p| &lane.txs[p].transaction.transaction);
                tx.and_then(|t| meta.fee.priority_u64_exact(t, base_fee))
            };
            let entry = EvictEntry::new(prio, meta.submission_id, slot_idx as u32);
            if use_topk {
                EvictMinHeap::topk_feed(&mut self.pending_heap.data, entry);
            } else {
                self.pending_heap.data.push(entry);
            }
        }
        if use_topk {
            self.pending_heap.finish_topk();
        } else {
            self.pending_heap.heapify();
        }
        self.pending_heap_dirty = false;
    }

    /// Rebuilds the queued heap; see [`Self::rebuild_pending_heap`].
    fn rebuild_queued_heap(&mut self, allow_topk: bool) {
        let base_fee = self.base_fee;
        let queued_live = self.queued_count;
        self.queued_heap.clear();
        let use_topk = allow_topk && queued_live > EVICT_TOPK_MIN_LIVE;
        let target_cap = if use_topk {
            EVICT_TOPK_SIZE
        } else {
            queued_live
        };
        if self.queued_heap.capacity() > queued_live.saturating_mul(4).saturating_add(4096) {
            self.queued_heap
                .shrink_to(queued_live.saturating_mul(2).saturating_add(256));
        }
        self.queued_heap.data.reserve(target_cap);
        for (slot_idx, meta) in self.regular_meta.iter().enumerate() {
            if !meta.alive || meta.is_pending {
                continue;
            }
            let prio = if !meta.fee.is_wide() {
                meta.fee.priority_u64_fast(base_fee)
            } else {
                let lane = self.lane_ref(meta.lane_id);
                let tx = lane
                    .txs
                    .binary_search_by_key(&meta.nonce, |t| t.nonce)
                    .ok()
                    .map(|p| &lane.txs[p].transaction.transaction);
                tx.and_then(|t| meta.fee.priority_u64_exact(t, base_fee))
            };
            let entry = EvictEntry::new(prio, meta.submission_id, slot_idx as u32);
            if use_topk {
                EvictMinHeap::topk_feed(&mut self.queued_heap.data, entry);
            } else {
                self.queued_heap.data.push(entry);
            }
        }
        if use_topk {
            self.queued_heap.finish_topk();
        } else {
            self.queued_heap.heapify();
        }
        self.queued_heap_dirty = false;
    }

    /// Rebuilds the expiring heap from `expiring_meta`; see [`Self::rebuild_pending_heap`].
    fn rebuild_expiring_heap(&mut self, allow_topk: bool) {
        let base_fee = self.base_fee;
        let exp_live = self.expiring_by_hash.len();
        self.expiring_heap.clear();
        let use_topk = allow_topk && exp_live > EVICT_TOPK_MIN_LIVE;
        let target_cap = if use_topk { EVICT_TOPK_SIZE } else { exp_live };
        if self.expiring_heap.capacity() > exp_live.saturating_mul(4).saturating_add(4096) {
            self.expiring_heap
                .shrink_to(exp_live.saturating_mul(2).saturating_add(256));
        }
        self.expiring_heap.data.reserve(target_cap);
        for (exp_slot, meta) in self.expiring_meta.iter().enumerate() {
            if !meta.is_alive() {
                continue;
            }
            let prio = if !meta.fee.is_wide() {
                meta.fee.priority_u64_fast(base_fee)
            } else {
                let tx = self.expiring_tx_ref(exp_slot as u32);
                meta.fee.priority_u64_exact(&tx.transaction, base_fee)
            };
            let entry = EvictEntry::new(prio, meta.submission_id, exp_slot as u32);
            if use_topk {
                EvictMinHeap::topk_feed(&mut self.expiring_heap.data, entry);
            } else {
                self.expiring_heap.data.push(entry);
            }
        }
        if use_topk {
            self.expiring_heap.finish_topk();
        } else {
            self.expiring_heap.heapify();
        }
        self.expiring_heap_dirty = false;
    }

    /// Clears and marks dirty each heap that a bulk removal left over its compaction bound; see
    /// [`EvictMinHeap`].
    #[inline]
    fn maybe_compact_heaps_after_bulk_removal(&mut self) {
        let reg_pending = self.pending_count - self.expiring_by_hash.len();
        if !self.pending_heap_dirty
            && self.pending_heap.len() > reg_pending.saturating_mul(2).saturating_add(256)
        {
            self.pending_heap.clear();
            self.pending_heap_dirty = true;
            if self.pending_heap.capacity() > reg_pending.saturating_mul(4).saturating_add(4096) {
                self.pending_heap
                    .shrink_to(reg_pending.saturating_mul(2).saturating_add(256));
            }
        }
        if !self.queued_heap_dirty
            && self.queued_heap.len() > self.queued_count.saturating_mul(2).saturating_add(256)
        {
            self.queued_heap.clear();
            self.queued_heap_dirty = true;
            if self.queued_heap.capacity()
                > self.queued_count.saturating_mul(4).saturating_add(4096)
            {
                self.queued_heap
                    .shrink_to(self.queued_count.saturating_mul(2).saturating_add(256));
            }
        }
        let exp_live = self.expiring_by_hash.len();
        if !self.expiring_heap_dirty
            && self.expiring_heap.len() > exp_live.saturating_mul(2).saturating_add(256)
        {
            self.expiring_heap.clear();
            self.expiring_heap_dirty = true;
            if self.expiring_heap.capacity() > exp_live.saturating_mul(4).saturating_add(4096) {
                self.expiring_heap
                    .shrink_to(exp_live.saturating_mul(2).saturating_add(256));
            }
        }
    }

    /// Entrypoint for adding a transaction.
    ///
    /// `on_chain_nonce` is expected to be the nonce of the sender at the time of validation.
    /// If transaction is using 2D nonces, this is expected to be the nonce corresponding
    /// to the transaction's nonce key.
    ///
    /// `hardfork` indicates the active Tempo hardfork. When T1 or later, expiring nonce
    /// transactions (nonce_key == U256::MAX) are handled specially. Otherwise, they are
    /// treated as regular 2D nonce transactions.
    ///
    /// Pending insertions enforce the subpool limits and return the evicted transactions in
    /// `discarded`. Queued insertions don't; the caller enforces them with [`Self::discard`].
    pub(crate) fn add_transaction(
        &mut self,
        transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
        on_chain_nonce: u64,
        hardfork: tempo_chainspec::hardfork::TempoHardfork,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        // Handle expiring nonce transactions separately - they use expiring nonce hash as unique ID
        // Only treat as expiring nonce if T1 hardfork is active.
        //
        // No `by_hash` duplicate check needed here: a duplicate transaction maps to the same
        // expiring nonce hash, which `add_expiring_nonce_transaction` rejects.
        if hardfork.is_t1() && transaction.transaction.is_expiring_nonce() {
            return self.add_expiring_nonce_transaction(transaction);
        }

        let tx_hash = *transaction.hash();
        if self.by_hash.contains_key(&tx_hash) {
            return Err(PoolError::new(tx_hash, PoolErrorKind::AlreadyImported));
        }

        let tx_id = transaction.transaction.lane_transaction_id();

        if tx_id.nonce < on_chain_nonce {
            // outdated transaction
            return Err(PoolError::new(
                tx_hash,
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent {
                        tx: tx_id.nonce,
                        state: on_chain_nonce,
                    },
                )),
            ));
        }

        let mut existing_lane_id = self.find_lane_id(&tx_id.seq_id);
        // The current on-chain nonce is admitted even to a full lane, to allow gap filling.
        let lane_count = existing_lane_id.map_or(0, |lid| self.lane_ref(lid).txs.len());
        if lane_count >= self.config.max_txs_per_lane && tx_id.nonce > on_chain_nonce {
            return Err(PoolError::new(
                tx_hash,
                PoolErrorKind::SpammerExceededCapacity(transaction.sender()),
            ));
        }

        // At the per-authority limit, the on-chain nonce of a lane whose transactions wait behind
        // a gap is still added, which makes them executable, in place of the lane's highest nonce.
        // That one must free a slot for each authority at the limit, or the transaction is
        // rejected below. A lane with a nonce at or below the on-chain one still holds
        // transactions the pool hasn't removed as mined, so it has no gap to fill.
        let evicted = if tx_id.nonce == on_chain_nonce
            && let Some(lid) = existing_lane_id
        {
            let should_evict_last = {
                let lane = self.lane_ref(lid);
                if let Some(lowest) = lane.txs.first()
                    && lowest.nonce > tx_id.nonce
                    && !lowest.is_pending
                    && let Some(highest) = lane.txs.last()
                {
                    let freed = highest.transaction.transaction.authorities();
                    let mut at_capacity = transaction
                        .transaction
                        .authorities()
                        .into_iter()
                        .flatten()
                        .filter(|authority| {
                            self.txs_by_authority.get(authority)
                                >= self.config.max_txs_per_authority
                        })
                        .peekable();
                    at_capacity.peek().is_some()
                        && at_capacity.all(|authority| freed.contains(&Some(authority)))
                } else {
                    false
                }
            };
            if should_evict_last {
                let last_pos = self.lane_ref(lid).txs.len() - 1;
                let ev = self.remove_lane_tx_at(lid, last_pos);
                if !self.lane_meta[lid as usize].alive {
                    existing_lane_id = None;
                }
                ev
            } else {
                None
            }
        } else {
            None
        };
        if evicted.is_some() {
            self.metrics.inc_removed(1);
        }

        let fee = TxFeeInfo::from_tx(&transaction.transaction);
        let tx_size = transaction.transaction.size();

        let (lane_id, pos, slot_idx, submission_id, replaced, was_new_lane) = if let Some(lid) =
            existing_lane_id
        {
            // Appends at the lane's end, the common case, skip the binary search.
            let search = {
                let txs = &self.lane_ref(lid).txs;
                if let Some(last) = txs.last() {
                    if tx_id.nonce > last.nonce {
                        Err(txs.len())
                    } else if tx_id.nonce == last.nonce {
                        Ok(txs.len() - 1)
                    } else {
                        txs.binary_search_by_key(&tx_id.nonce, |t| t.nonce)
                    }
                } else {
                    Err(0)
                }
            };
            match search {
                Ok(pos) => {
                    let old_tx = self.lane_ref(lid).txs[pos].transaction.clone();
                    // Ensure the replacement transaction is not underpriced
                    if old_tx
                        .is_replacement_underpriced(&transaction, &self.config.price_bump_config)
                    {
                        return Err(PoolError::new(
                            tx_hash,
                            PoolErrorKind::ReplacementUnderpriced,
                        ));
                    }
                    // The replacement can name a different fee payer or access key, so its
                    // authorities are checked with the replaced transaction's slots released.
                    if let Err(authority) = self.txs_by_authority.try_replace(
                        self.config.max_txs_per_authority,
                        &old_tx.transaction,
                        &transaction.transaction,
                    ) {
                        return Err(PoolError::new(
                            tx_hash,
                            PoolErrorKind::SpammerExceededCapacity(authority),
                        ));
                    }

                    let submission_id = self.next_id();
                    #[cfg(feature = "fuzz")]
                    antithesis_sdk::assert_reachable!(
                        "AA 2D pool replaces a transaction at the same nonce"
                    );

                    // The replacement takes over the replaced transaction's lane position and
                    // slot id. It starts queued and is promoted below if it is executable. The
                    // new submission id invalidates the replaced one's heap entries.
                    let (old_pending, old_size, reuse_slot) = {
                        let entry = &mut self.lane_mut(lid).txs[pos];
                        let old_pending = entry.is_pending;
                        let old_size = entry.size;
                        let reuse_slot = entry.slot_idx;
                        entry.submission_id = submission_id;
                        entry.fee = fee;
                        entry.size = tx_size;
                        entry.is_pending = false;
                        entry.transaction = Arc::clone(&transaction);
                        (old_pending, old_size, reuse_slot)
                    };

                    self.remove_from_subpool(old_pending, old_size);
                    self.queued_count += 1;
                    self.queued_size += tx_size;

                    self.by_hash.remove(old_tx.hash());
                    self.by_hash.insert(
                        tx_hash,
                        HashEntry {
                            transaction: Arc::clone(&transaction),
                            tagged_slot: reuse_slot,
                        },
                    );

                    self.regular_meta[reuse_slot as usize] = RegularMeta {
                        fee,
                        submission_id,
                        nonce: tx_id.nonce,
                        lane_id: lid,
                        is_pending: false,
                        alive: true,
                    };

                    (
                        lid,
                        pos,
                        reuse_slot,
                        submission_id,
                        Some((old_tx, old_pending)),
                        false,
                    )
                }
                Err(insert_pos) => {
                    // Check the per-authority limit for new (non-replacement) transactions
                    if let Err(authority) = self
                        .txs_by_authority
                        .try_add(self.config.max_txs_per_authority, &transaction.transaction)
                    {
                        return Err(PoolError::new(
                            tx_hash,
                            PoolErrorKind::SpammerExceededCapacity(authority),
                        ));
                    }

                    let submission_id = self.next_id();
                    let slot_idx = self.alloc_regular_slot(RegularMeta {
                        fee,
                        submission_id,
                        nonce: tx_id.nonce,
                        lane_id: lid,
                        is_pending: false,
                        alive: true,
                    });
                    let lane_tx = LaneTx {
                        nonce: tx_id.nonce,
                        submission_id,
                        fee,
                        size: tx_size,
                        slot_idx,
                        is_pending: false,
                        transaction: Arc::clone(&transaction),
                    };
                    {
                        let txs = &mut self.lane_mut(lid).txs;
                        if insert_pos == txs.len() {
                            txs.push(lane_tx);
                        } else {
                            txs.insert(insert_pos, lane_tx);
                        }
                    }
                    // The new transaction starts queued. Inserting before the pending range
                    // or inside it shifts the range and the independent head's position.
                    let lm = &mut self.lane_meta[lid as usize];
                    let ip = insert_pos as u32;
                    if lm.pending_start < lm.pending_end {
                        if ip <= lm.pending_start {
                            lm.pending_start += 1;
                            lm.pending_end += 1;
                        } else if ip < lm.pending_end {
                            lm.pending_end += 1;
                        }
                    }
                    if lm.indep_pos != NONE_U32 {
                        let head = &mut self.indep_heads[lm.indep_pos as usize];
                        if head.tx_pos >= ip {
                            head.tx_pos += 1;
                        }
                    }

                    self.queued_count += 1;
                    self.queued_size += tx_size;
                    self.by_hash.insert(
                        tx_hash,
                        HashEntry {
                            transaction: Arc::clone(&transaction),
                            tagged_slot: slot_idx,
                        },
                    );

                    (lid, insert_pos, slot_idx, submission_id, None, false)
                }
            }
        } else {
            if let Err(authority) = self
                .txs_by_authority
                .try_add(self.config.max_txs_per_authority, &transaction.transaction)
            {
                return Err(PoolError::new(
                    tx_hash,
                    PoolErrorKind::SpammerExceededCapacity(authority),
                ));
            }

            let submission_id = self.next_id();
            let lid = self.alloc_lane(tx_id.seq_id);
            let slot_idx = self.alloc_regular_slot(RegularMeta {
                fee,
                submission_id,
                nonce: tx_id.nonce,
                lane_id: lid,
                is_pending: false,
                alive: true,
            });
            self.lane_mut(lid).txs.push(LaneTx {
                nonce: tx_id.nonce,
                submission_id,
                fee,
                size: tx_size,
                slot_idx,
                is_pending: false,
                transaction: Arc::clone(&transaction),
            });
            self.queued_count += 1;
            self.queued_size += tx_size;
            self.by_hash.insert(
                tx_hash,
                HashEntry {
                    transaction: Arc::clone(&transaction),
                    tagged_slot: slot_idx,
                },
            );

            (lid, 0, slot_idx, submission_id, None, true)
        };

        // Cache the nonce key slot for reverse lookup, if this transaction uses 2D nonce. This
        // happens after every check passed, so a rejected transaction leaks no slot entry, and only
        // for a new lane, which keeps its slot until it is freed.
        if was_new_lane && transaction.transaction.is_aa_2d() {
            self.record_2d_slot(lane_id, &transaction.transaction);
        }

        // The transaction is pending if the lane holds every nonce from `on_chain_nonce` up to it.
        // Lane positions are sorted by nonce, so that holds exactly when the position distance
        // equals the nonce distance from the transaction at `on_chain_nonce`.
        let inserted_as_pending = {
            let txs = &self.lane_ref(lane_id).txs;
            let start_pos = if txs[0].nonce == on_chain_nonce {
                Some(0)
            } else if tx_id.nonce == on_chain_nonce {
                Some(pos)
            } else if txs[0].nonce > on_chain_nonce {
                None
            } else {
                txs[..=pos]
                    .binary_search_by_key(&on_chain_nonce, |t| t.nonce)
                    .ok()
            };
            start_pos.is_some_and(|sp| (pos - sp) as u64 == tx_id.nonce - on_chain_nonce)
        };

        // contains transactions directly impacted by the new transaction (filled nonce gap)
        let mut promoted: Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> = Vec::new();
        let has_receivers = self.has_active_receivers();
        let mut promoted_notifications: Vec<AA2dStoredTransaction> = Vec::new();

        if inserted_as_pending {
            let mut newly_pending = 1usize;
            let mut newly_pending_size = tx_size;

            let mut promoted_slots: Vec<(u32, TxFeeInfo, u64)> = Vec::new();
            let mut last_promoted_pos = pos;
            {
                let lane = self.lane_mut(lane_id);
                lane.txs[pos].is_pending = true;
                // Promote the queued run that directly follows. A pending transaction there means
                // the rest of the contiguous sequence is already pending as well.
                let mut next_nonce = tx_id.nonce.saturating_add(1);
                let mut idx = pos + 1;
                while idx < lane.txs.len() {
                    let entry = &mut lane.txs[idx];
                    if entry.nonce != next_nonce || entry.is_pending {
                        break;
                    }
                    entry.is_pending = true;
                    newly_pending += 1;
                    newly_pending_size += entry.size;
                    promoted_slots.push((entry.slot_idx, entry.fee, entry.submission_id));
                    promoted.push(Arc::clone(&entry.transaction));
                    if has_receivers {
                        promoted_notifications.push(AA2dStoredTransaction {
                            submission_id: entry.submission_id,
                            hint_lane_id: lane_id,
                            freed_lane_epoch: 0,
                            transaction: Arc::clone(&entry.transaction),
                        });
                    }
                    last_promoted_pos = idx;
                    next_nonce = entry.nonce.saturating_add(1);
                    idx += 1;
                }
            }

            self.regular_meta[slot_idx as usize].is_pending = true;
            self.pending_count += newly_pending;
            self.queued_count -= newly_pending;
            self.pending_size += newly_pending_size;
            self.queued_size -= newly_pending_size;

            // Merge the new pending run into the lane's pending range. They are adjacent unless
            // `on_chain_nonce` is ahead of the pool's last state update, which can leave a queued
            // transaction between them; see `LaneMeta::pending_start`.
            let lm = &mut self.lane_meta[lane_id as usize];
            let p_start = pos as u32;
            let p_end = (last_promoted_pos + 1) as u32;
            if lm.pending_start == lm.pending_end {
                lm.pending_start = p_start;
                lm.pending_end = p_end;
            } else {
                lm.pending_start = lm.pending_start.min(p_start);
                lm.pending_end = lm.pending_end.max(p_end);
            }

            for (i, (p_slot, p_fee, p_sub)) in promoted_slots.into_iter().enumerate() {
                self.regular_meta[p_slot as usize].is_pending = true;
                self.push_pending_evict(p_slot, p_fee, p_sub, &promoted[i].transaction);
            }
            self.push_pending_evict(slot_idx, fee, submission_id, &transaction.transaction);

            self.metrics.inc_inserted();
            if !promoted.is_empty() {
                self.metrics.inc_promoted(promoted.len());
            }

            // if this is the next nonce in line we can mark it as independent
            if tx_id.nonce == on_chain_nonce {
                self.set_indep_head(lane_id, pos as u32, fee, submission_id);
            }

            // Notify active BestAA2dTransactions iterators about new pending transactions.
            if has_receivers {
                self.notify_new_pending_parts(submission_id, lane_id, &transaction);
                if let Some(notifier) = self.notifier.get() {
                    let epoch = self.freed_lane_epoch;
                    for mut notif in promoted_notifications {
                        notif.freed_lane_epoch = epoch;
                        notifier.send(notif);
                    }
                }
            }

            // Pending insertions enforce the subpool limits. The lane's highest nonce evicted for
            // the gap filler comes first.
            let discarded = if let Some(ev) = evicted {
                let mut d = self.discard();
                d.insert(0, ev);
                d
            } else {
                self.discard()
            };

            return Ok(AddedTransaction::Pending(AddedPendingTransaction {
                transaction,
                replaced: replaced.map(|(tx, _)| tx),
                promoted,
                discarded,
            }));
        }

        // A pending transaction replaced by a parked one leaves the pending range stale.
        if let Some((_, true)) = replaced {
            self.recompute_lane_pending_range(lane_id);
        }

        // Queued insertions don't enforce the subpool limits; the caller runs `discard`.

        self.metrics.inc_inserted();
        self.push_queued_evict(slot_idx, fee, submission_id, &transaction.transaction);

        Ok(AddedTransaction::Parked {
            transaction,
            replaced: replaced.map(|(tx, _)| tx),
            subpool: SubPool::Queued,
            queued_reason: Some(QueuedReason::NonceGap),
            promoted: Vec::new(),
        })
    }

    /// Resets the lane's pending range to span its first through last pending transaction.
    ///
    /// Used when a pending transaction was replaced by a parked one, which happens only when
    /// `on_chain_nonce` disagrees with the pool's last state update. Pending transactions after
    /// the replaced one stay pending, as in a pool without this index, so the range can then hold a
    /// queued transaction until the lane's next nonce change. If the replaced transaction was the
    /// lane's independent head, the head keeps its position with the replaced transaction's fee and
    /// submission id until then, matching the independent set's staleness before this layout.
    fn recompute_lane_pending_range(&mut self, lane_id: u32) {
        let range = {
            let txs = &self.lane_ref(lane_id).txs;
            txs.iter().position(|t| t.is_pending).map(|start| {
                (
                    start as u32,
                    (txs.iter().rposition(|t| t.is_pending).unwrap() + 1) as u32,
                )
            })
        };
        let lm = &mut self.lane_meta[lane_id as usize];
        if let Some((start, end)) = range {
            lm.pending_start = start;
            lm.pending_end = end;
        } else {
            lm.pending_start = 0;
            lm.pending_end = 0;
        }
    }

    /// Adds an expiring nonce transaction to the pool.
    ///
    /// Expiring nonce transactions use the expiring nonce hash as their unique identifier instead
    /// of (sender, nonce_key, nonce). They are always immediately pending since they don't have
    /// sequential nonce dependencies.
    fn add_expiring_nonce_transaction(
        &mut self,
        transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        let tx_hash = *transaction.hash();
        let expiring_nonce_hash = transaction.transaction.precomputed_expiring_nonce_hash();

        if self.expiring_by_hash.contains_key(&expiring_nonce_hash) {
            return Err(PoolError::new(tx_hash, PoolErrorKind::AlreadyImported));
        }

        // Check the per-authority limit
        if let Err(authority) = self
            .txs_by_authority
            .try_add(self.config.max_txs_per_authority, &transaction.transaction)
        {
            return Err(PoolError::new(
                tx_hash,
                PoolErrorKind::SpammerExceededCapacity(authority),
            ));
        }

        let submission_id = self.next_id();
        let fee = TxFeeInfo::from_tx(&transaction.transaction);
        let tx_size = transaction.transaction.size();

        let exp_slot = if let Some(slot) = self.free_expiring_slots.pop() {
            self.expiring_meta[slot as usize] = ExpiringMeta {
                fee,
                submission_id,
                slot_indexed: false,
            };
            slot
        } else {
            let slot = u32::try_from(self.expiring_meta.len())
                .ok()
                .filter(|&slot| slot & EXPIRING_SLOT_TAG == 0)
                .expect("expiring slot id stays below EXPIRING_SLOT_TAG");
            self.expiring_meta.push(ExpiringMeta {
                fee,
                submission_id,
                slot_indexed: false,
            });
            slot
        };

        let page_idx = (exp_slot as usize) >> EXPIRING_PAGE_SHIFT;
        let slot_in_page = (exp_slot as usize) & EXPIRING_PAGE_MASK;
        let pages_arc = self
            .expiring_pages
            .get_or_insert_with(|| Arc::new(Vec::new()));
        let pages = Arc::make_mut(pages_arc);
        if page_idx >= pages.len() {
            pages.resize_with(page_idx + 1, || Arc::new(ExpiringPage::default()));
        }
        let page = Arc::make_mut(&mut pages[page_idx]);
        page.txs[slot_in_page] = Some(Arc::clone(&transaction));

        self.expiring_by_hash.insert(expiring_nonce_hash, exp_slot);
        self.expiring_by_sender
            .entry(transaction.sender())
            .or_default()
            .push(exp_slot);
        self.queue_unindexed_expiring(exp_slot);
        self.by_hash.insert(
            tx_hash,
            HashEntry {
                transaction: Arc::clone(&transaction),
                tagged_slot: exp_slot | EXPIRING_SLOT_TAG,
            },
        );

        self.pending_count += 1;
        self.pending_size += tx_size;

        self.push_expiring_evict(exp_slot, fee, submission_id, &transaction.transaction);

        trace!(target: "txpool", hash = %tx_hash, "Added expiring nonce transaction");
        self.update_metrics();

        // Notify active BestAA2dTransactions iterators about the new pending transaction
        self.notify_new_pending_parts(submission_id, NONE_U32, &transaction);

        // Expiring nonce transactions are always immediately pending
        Ok(AddedTransaction::Pending(AddedPendingTransaction {
            transaction,
            replaced: None,
            promoted: Vec::new(),
            discarded: self.discard(),
        }))
    }

    /// Returns how many pending and queued transactions are in the pool.
    #[inline]
    pub(crate) fn pending_and_queued_txn_count(&self) -> (usize, usize) {
        (self.pending_count, self.queued_count)
    }

    /// Returns the reported size of pending and queued transactions in bytes.
    #[inline]
    pub(crate) fn pending_and_queued_txn_size(&self) -> (usize, usize) {
        (self.pending_size.into(), self.queued_size.into())
    }

    /// Iterates all regular transactions by lane id, each lane in nonce order.
    ///
    /// Lane ids are reused, so lanes come in no particular `(sender, nonce_key)` order.
    fn iter_regular_txs(&self) -> impl Iterator<Item = &LaneTx> + '_ {
        self.lane_pages
            .iter()
            .flat_map(|pages| pages.iter())
            .flat_map(|page| page.lanes.iter())
            .flatten()
            .flat_map(|lane| lane.txs.iter())
    }

    /// Iterates all expiring nonce transactions by expiring slot id.
    fn iter_expiring_txs(
        &self,
    ) -> impl Iterator<Item = &Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.expiring_pages
            .iter()
            .flat_map(|pages| pages.iter())
            .flat_map(|page| page.txs.iter())
            .flatten()
    }

    /// Scans the pool to recompute counts for invariant checks.
    #[cfg(test)]
    fn scan_pending_and_queued_txn_count(&self) -> (usize, usize) {
        let (pending_2d, queued_2d) = self.iter_regular_txs().fold((0, 0), |mut acc, tx| {
            if tx.is_pending {
                acc.0 += 1;
            } else {
                acc.1 += 1;
            }
            acc
        });
        // Expiring nonce txs are always pending
        let expiring_pending = self.expiring_by_hash.len();
        (pending_2d + expiring_pending, queued_2d)
    }

    /// Scans the pool to recompute pending and queued transaction sizes for invariant checks.
    #[cfg(test)]
    fn scan_pending_and_queued_txn_size(&self) -> (usize, usize) {
        let (pending_2d, queued_2d) = self.iter_regular_txs().fold((0, 0), |mut acc, tx| {
            if tx.is_pending {
                acc.0 += tx.size;
            } else {
                acc.1 += tx.size;
            }
            acc
        });
        let expiring_pending = self
            .iter_expiring_txs()
            .map(|tx| tx.transaction.size())
            .sum::<usize>();
        (pending_2d + expiring_pending, queued_2d)
    }

    /// Returns all transactions that were submitted with the given [`TransactionOrigin`].
    pub(crate) fn get_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.by_hash
            .values()
            .filter(move |e| e.transaction.origin == origin)
            .map(|e| Arc::clone(&e.transaction))
    }

    /// Returns all pending transactions that were submitted with the given [`TransactionOrigin`],
    /// regular ones by lane id (see [`Self::iter_regular_txs`]) followed by expiring ones.
    pub(crate) fn get_pending_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let regular = self
            .iter_regular_txs()
            .filter(move |tx| tx.is_pending && tx.transaction.origin == origin)
            .map(|tx| Arc::clone(&tx.transaction));
        // Expiring nonce txs are always pending
        let expiring = self
            .iter_expiring_txs()
            .filter(move |tx| tx.origin == origin)
            .cloned();
        regular.chain(expiring)
    }

    /// Returns all transactions of the address, through the per-sender indexes: its protocol lane,
    /// then its 2D lanes and expiring nonce transactions in index order.
    pub(crate) fn get_transactions_by_sender_iter(
        &self,
        sender: Address,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let regular = self
            .lanes_by_sender
            .get(&sender)
            .into_iter()
            .flat_map(move |sl| {
                let proto = (sl.protocol_lane != NONE_U32).then_some(sl.protocol_lane);
                proto
                    .into_iter()
                    .chain(sl.extra_lanes.as_slice().iter().copied())
            })
            .flat_map(move |lid| self.lane_ref(lid).txs.iter())
            .map(|tx| Arc::clone(&tx.transaction));

        let expiring = self
            .expiring_by_sender
            .get(&sender)
            .into_iter()
            .flat_map(|slots| slots.as_slice().iter().copied())
            .map(move |slot| Arc::clone(self.expiring_tx_ref(slot)));

        regular.chain(expiring)
    }

    /// Returns pending transactions in the address's sequential 2D nonce lane.
    pub(crate) fn get_pending_transactions_by_address_and_nonce_key(
        &self,
        address: Address,
        nonce_key: U256,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let seq_id = AASequenceId::new(address, nonce_key);
        let slice: &[LaneTx] = self
            .find_lane_id(&seq_id)
            .map_or(&[], |lid| self.lane_ref(lid).txs.as_slice());
        slice
            .iter()
            .filter(|tx| tx.is_pending)
            .map(|tx| Arc::clone(&tx.transaction))
    }

    /// Returns the lane's pending and queued transactions with a nonce of at least `nonce`, in
    /// nonce order.
    pub(crate) fn lane_transactions_from(
        &self,
        seq_id: AASequenceId,
        nonce: u64,
    ) -> impl DoubleEndedIterator<Item = &Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let slice: &[LaneTx] = self.find_lane_id(&seq_id).map_or(&[], |lid| {
            let txs = &self.lane_ref(lid).txs;
            let start = txs.partition_point(|tx| tx.nonce < nonce);
            &txs[start..]
        });
        slice.iter().map(|tx| &tx.transaction)
    }

    /// Returns the nonce of the lane's executable head: the lane's on-chain nonce as of the last
    /// state update, while the transaction with that nonce is pooled.
    pub(crate) fn lane_head_nonce(&self, seq_id: &AASequenceId) -> Option<u64> {
        let lid = self.find_lane_id(seq_id)?;
        let indep_pos = self.lane_meta[lid as usize].indep_pos;
        if indep_pos == NONE_U32 {
            return None;
        }
        let tx_pos = self.indep_heads[indep_pos as usize].tx_pos as usize;
        Some(self.lane_ref(lid).txs[tx_pos].nonce)
    }

    /// Returns an iterator over all transaction hashes in this pool.
    pub(crate) fn all_transaction_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.by_hash.keys().copied()
    }

    /// Returns all transactions that are queued, by lane id; see [`Self::iter_regular_txs`].
    pub(crate) fn queued_transactions(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.iter_regular_txs()
            .filter(|tx| !tx.is_pending)
            .map(|tx| Arc::clone(&tx.transaction))
    }

    /// Returns all transactions that are pending: regular ones by lane id (see
    /// [`Self::iter_regular_txs`]), then expiring ones.
    pub(crate) fn pending_transactions(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        // Include both regular pending 2D nonce txs and expiring nonce txs
        let regular_pending = self
            .iter_regular_txs()
            .filter(|tx| tx.is_pending)
            .map(|tx| Arc::clone(&tx.transaction));
        let expiring_pending = self.iter_expiring_txs().cloned();
        regular_pending.chain(expiring_pending)
    }

    /// Appends all transactions to the provided collection, in the order of
    /// [`Self::pending_transactions`] and [`Self::queued_transactions`].
    pub(crate) fn append_all_transactions(
        &self,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        transactions.pending.reserve(self.pending_count);
        transactions.queued.reserve(self.queued_count);

        for tx in self.iter_regular_txs() {
            if tx.is_pending {
                transactions.pending.push(Arc::clone(&tx.transaction));
            } else {
                transactions.queued.push(Arc::clone(&tx.transaction));
            }
        }

        transactions
            .pending
            .extend(self.iter_expiring_txs().cloned());
    }

    /// Appends all transactions from `sender` to the provided collection.
    pub(crate) fn append_all_transactions_by_sender(
        &self,
        sender: Address,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        if let Some(sl) = self.lanes_by_sender.get(&sender) {
            let proto = (sl.protocol_lane != NONE_U32).then_some(sl.protocol_lane);
            for lid in proto
                .into_iter()
                .chain(sl.extra_lanes.as_slice().iter().copied())
            {
                for tx in &self.lane_ref(lid).txs {
                    if tx.is_pending {
                        transactions.pending.push(Arc::clone(&tx.transaction));
                    } else {
                        transactions.queued.push(Arc::clone(&tx.transaction));
                    }
                }
            }
        }
        if let Some(slots) = self.expiring_by_sender.get(&sender) {
            for &slot in slots.as_slice() {
                transactions
                    .pending
                    .push(Arc::clone(self.expiring_tx_ref(slot)));
            }
        }
    }

    /// Returns the best, executable transactions for this sub-pool.
    pub(crate) fn best_transactions(&self) -> BestAA2dTransactions {
        self.best_transactions_with_base_fee(self.base_fee)
    }

    /// Returns the best, executable transactions for this sub-pool at `base_fee`.
    ///
    /// The iterator shares the lane and expiring page tables in O(1) and builds its heap from the
    /// independent heads and the expiring slab. Writes to the pool while it is alive pay the
    /// copy-on-write cost described on [`AA2dPool`], and it subscribes to new pending
    /// transactions until [`BestTransactions::no_updates`].
    pub(crate) fn best_transactions_with_base_fee(&self, base_fee: u64) -> BestAA2dTransactions {
        let live_receiver = Some(
            self.notifier
                .get_or_init(|| Arc::new(LiveBroadcast::new()))
                .subscribe(),
        );
        let lane_pages = self.lane_pages.as_ref().map(Arc::clone);
        let expiring_pages = self.expiring_pages.as_ref().map(Arc::clone);

        let exp_live = self.expiring_by_hash.len();
        let mut heap_vec = Vec::with_capacity(self.indep_heads.len() + exp_live);
        let mut unpayable_lanes = Vec::new();
        let mut unpayable_expiring_count = 0usize;

        for head in &self.indep_heads {
            let prio = if !head.fee.is_wide() {
                head.fee.priority_u64_fast(base_fee)
            } else {
                let tx = &self.lane_ref(head.lane_id).txs[head.tx_pos as usize];
                head.fee
                    .priority_u64_exact(&tx.transaction.transaction, base_fee)
            };
            if let Some(p) = prio {
                heap_vec.push(BestHeapEntry::snapshot_regular(
                    p,
                    head.submission_id,
                    head.lane_id,
                    head.tx_pos,
                ));
            } else {
                unpayable_lanes.push((head.lane_id, head.tx_pos, head.submission_id));
            }
        }

        if exp_live > 0 {
            for (slot_idx, meta) in self.expiring_meta.iter().enumerate() {
                if !meta.is_alive() {
                    continue;
                }
                let prio = if !meta.fee.is_wide() {
                    meta.fee.priority_u64_fast(base_fee)
                } else {
                    let tx = self.expiring_tx_ref(slot_idx as u32);
                    meta.fee.priority_u64_exact(&tx.transaction, base_fee)
                };
                if let Some(p) = prio {
                    heap_vec.push(BestHeapEntry::snapshot_expiring(
                        p,
                        meta.submission_id,
                        slot_idx as u32,
                    ));
                } else {
                    unpayable_expiring_count += 1;
                }
            }
        }

        let heap = BestMaxHeap::from_vec(heap_vec);

        BestAA2dTransactions {
            heap,
            lane_pages,
            expiring_pages,
            unpayable_lanes,
            unpayable_expiring_count,
            invalid_lanes: Vec::new(),
            live_touched_lanes: Vec::new(),
            invalid_seqs: HashSet::default(),
            last_yielded_regular: None,
            popped_log: Vec::new(),
            live_overrides: None,
            live_receiver,
            snap_freed_lane_epoch: self.freed_lane_epoch,
            last_priority: None,
            remaining_hint: self.by_hash.len(),
            base_fee,
        }
    }

    /// Returns the transaction by hash.
    #[inline]
    pub(crate) fn get(
        &self,
        tx_hash: &TxHash,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_hash
            .get(tx_hash)
            .map(|e| Arc::clone(&e.transaction))
    }

    /// Returns the transactions for the given hashes.
    pub(crate) fn get_all<'a, I>(
        &self,
        tx_hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut ret = Vec::new();
        for tx_hash in tx_hashes {
            if let Some(tx) = self.get(tx_hash) {
                ret.push(tx);
            }
        }
        ret
    }

    /// Returns pooled transaction elements for the given hashes while respecting the size limit.
    ///
    /// This method collects transactions from the pool, converts them to pooled format,
    /// and tracks the accumulated size. It stops collecting when the limit is exceeded and skips
    /// transactions that must not be propagated.
    ///
    /// The `accumulated_size` is updated with the total encoded size of returned transactions.
    pub(crate) fn append_pooled_transaction_elements<'a>(
        &self,
        tx_hashes: impl IntoIterator<Item = &'a TxHash>,
        limit: GetPooledTransactionLimit,
        accumulated_size: &mut usize,
        out: &mut Vec<<TempoPooledTransaction as PoolTransaction>::Pooled>,
    ) {
        for tx_hash in tx_hashes {
            let Some(tx) = self
                .by_hash
                .get(tx_hash)
                .map(|e| &e.transaction)
                .filter(|tx| tx.propagate)
            else {
                continue;
            };

            let encoded_len = tx.transaction.encoded_length();
            let Some(pooled) = tx.transaction.clone_into_pooled().ok() else {
                continue;
            };

            *accumulated_size += encoded_len;
            out.push(pooled.into_inner());

            if limit.exceeds(*accumulated_size) {
                break;
            }
        }
    }

    /// Returns an iterator over all senders in this pool: once per sender with lanes and once per
    /// sender with expiring nonce transactions.
    pub(crate) fn senders_iter(&self) -> impl Iterator<Item = &Address> {
        self.lanes_by_sender
            .keys()
            .chain(self.expiring_by_sender.keys())
    }

    /// Removes the transaction at `pos` of lane `lane_id` from all internal sets, freeing the
    /// lane and its nonce slot entry if it empties.
    ///
    /// This does __not__ shift the independent transaction forward or demote descendants.
    fn remove_lane_tx_at(
        &mut self,
        lane_id: u32,
        pos: usize,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let (removed, seq_id, lane_now_empty) = {
            let lane = self.lane_mut(lane_id);
            if pos >= lane.txs.len() {
                return None;
            }
            let tx = if pos + 1 == lane.txs.len() {
                lane.txs.pop().unwrap()
            } else {
                lane.txs.remove(pos)
            };
            let seq_id = lane.seq_id;
            let empty = lane.txs.is_empty();
            (tx, seq_id, empty)
        };

        self.free_regular_slot(removed.slot_idx);
        self.by_hash.remove(removed.transaction.hash());
        self.remove_from_subpool(removed.is_pending, removed.size);
        self.txs_by_authority
            .remove(&removed.transaction.transaction);

        if lane_now_empty {
            if self.lane_meta[lane_id as usize].slot_indexed
                && let Some(slot) = removed.transaction.transaction.nonce_key_slot()
            {
                self.remove_nonce_slot_entry(slot, NonceSlotEntry::Lane(lane_id));
            }
            self.free_empty_lane(lane_id, seq_id);
        } else {
            let p = pos as u32;
            let lm = &mut self.lane_meta[lane_id as usize];
            if lm.pending_start < lm.pending_end {
                if p < lm.pending_start {
                    lm.pending_start -= 1;
                    lm.pending_end -= 1;
                } else if p < lm.pending_end {
                    lm.pending_end -= 1;
                    if lm.pending_start == lm.pending_end {
                        lm.pending_start = 0;
                        lm.pending_end = 0;
                    }
                }
            }
            if lm.indep_pos != NONE_U32 {
                let head_pos = self.indep_heads[lm.indep_pos as usize].tx_pos;
                if head_pos == p {
                    self.remove_indep_head(lane_id);
                } else if head_pos > p {
                    self.indep_heads[lm.indep_pos as usize].tx_pos = head_pos - 1;
                }
            }
        }

        Some(removed.transaction)
    }

    /// Removes the transaction with `nonce` from lane `lane_id`; see [`Self::remove_lane_tx_at`].
    fn remove_lane_tx_by_nonce(
        &mut self,
        lane_id: u32,
        nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let pos = self
            .lane_ref(lane_id)
            .txs
            .binary_search_by_key(&nonce, |t| t.nonce)
            .ok()?;
        self.remove_lane_tx_at(lane_id, pos)
    }

    /// Removes the transaction by its hash from all internal sets.
    ///
    /// This batches demotion by lane to avoid O(N*N) complexity when removing many
    /// transactions from the same sequence.
    pub(crate) fn remove_transactions<'a, I>(
        &mut self,
        tx_hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut txs = Vec::new();
        let mut lanes_to_demote: HashMap<u32, u64> = HashMap::default();

        for tx_hash in tx_hashes {
            let Some(tagged_slot) = self.by_hash.get(tx_hash).map(|entry| entry.tagged_slot) else {
                continue;
            };
            if (tagged_slot & EXPIRING_SLOT_TAG) != 0 {
                if let Some(tx) = self.remove_expiring_slot(tagged_slot & SLOT_INDEX_MASK) {
                    txs.push(tx);
                }
            } else {
                let meta = self.regular_meta[tagged_slot as usize];
                if !meta.alive {
                    continue;
                }
                let lane_id = meta.lane_id;
                let nonce = meta.nonce;
                if let Some(tx) = self.remove_lane_tx_by_nonce(lane_id, nonce) {
                    if self.lane_meta[lane_id as usize].alive {
                        lanes_to_demote
                            .entry(lane_id)
                            .and_modify(|min_n| {
                                if nonce < *min_n {
                                    *min_n = nonce;
                                }
                            })
                            .or_insert(nonce);
                    }
                    txs.push(tx);
                }
            }
        }

        // Demote once per lane, starting from the minimum removed nonce
        for (lane_id, min_nonce) in lanes_to_demote {
            if self.lane_meta[lane_id as usize].alive {
                self.demote_lane_from_nonce(lane_id, min_nonce);
            }
        }

        if !txs.is_empty() {
            self.maybe_compact_heaps_after_bulk_removal();
        }
        txs
    }

    /// Demotes the lane's pending transactions with nonce > `min_nonce` to queued status.
    ///
    /// Called after removing transactions, so descendants don't remain marked as pending when
    /// they're no longer executable due to the nonce gap. Only the pending range is scanned.
    fn demote_lane_from_nonce(&mut self, lane_id: u32, min_nonce: u64) {
        let lm = self.lane_meta[lane_id as usize];
        if !lm.has_pending() {
            return;
        }
        let pending_start = lm.pending_start as usize;
        let pending_end = lm.pending_end as usize;

        let start_idx = {
            let txs = &self.lane_ref(lane_id).txs;
            let rel = txs[pending_start..pending_end].partition_point(|t| t.nonce <= min_nonce);
            pending_start + rel
        };
        if start_idx >= pending_end {
            return;
        }

        let mut demoted_count = 0usize;
        let mut demoted_size = 0usize;
        let base_fee = self.base_fee;
        let push_to_heap = !self.queued_heap_dirty;
        let mut heap_entries = Vec::new();
        let mut demoted_slots = Vec::new();
        {
            let lane = self.lane_mut(lane_id);
            for tx in &mut lane.txs[start_idx..pending_end] {
                if tx.is_pending {
                    tx.is_pending = false;
                    demoted_count += 1;
                    demoted_size += tx.size;
                    demoted_slots.push(tx.slot_idx);
                    if push_to_heap {
                        let prio = tx
                            .fee
                            .priority_u64_exact(&tx.transaction.transaction, base_fee);
                        heap_entries.push(EvictEntry::new(prio, tx.submission_id, tx.slot_idx));
                    }
                }
            }
        }
        for slot_idx in demoted_slots {
            self.regular_meta[slot_idx as usize].is_pending = false;
        }

        if demoted_count > 0 {
            self.pending_count -= demoted_count;
            self.queued_count += demoted_count;
            self.pending_size -= demoted_size;
            self.queued_size += demoted_size;

            let lm = &mut self.lane_meta[lane_id as usize];
            lm.pending_end = start_idx as u32;
            if lm.pending_start >= lm.pending_end {
                lm.pending_start = 0;
                lm.pending_end = 0;
            }
            if !self.queued_heap_dirty {
                if self.queued_heap.len() + heap_entries.len()
                    > self.queued_count.saturating_mul(2).saturating_add(256)
                {
                    self.queued_heap.clear();
                    self.queued_heap_dirty = true;
                } else {
                    for entry in heap_entries {
                        self.queued_heap.push(entry);
                    }
                }
            }
        }
    }

    /// Removes and returns all matching transactions and their dependent transactions from the
    /// pool.
    pub(crate) fn remove_transactions_and_descendants<'a, I>(
        &mut self,
        hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut removed = Vec::new();
        for hash in hashes {
            let Some(tagged_slot) = self.by_hash.get(hash).map(|entry| entry.tagged_slot) else {
                continue;
            };
            if (tagged_slot & EXPIRING_SLOT_TAG) != 0 {
                if let Some(tx) = self.remove_expiring_slot(tagged_slot & SLOT_INDEX_MASK) {
                    removed.push(tx);
                }
                continue;
            }
            let meta = self.regular_meta[tagged_slot as usize];
            if !meta.alive {
                continue;
            }
            let lane_id = meta.lane_id;
            let nonce = meta.nonce;
            let Ok(pos) = self
                .lane_ref(lane_id)
                .txs
                .binary_search_by_key(&nonce, |t| t.nonce)
            else {
                continue;
            };

            let (drained, seq_id, lane_now_empty) = {
                let lane = self.lane_mut(lane_id);
                let drained: Vec<LaneTx> = lane.txs.drain(pos..).collect();
                (drained, lane.seq_id, lane.txs.is_empty())
            };

            let remove_slot = lane_now_empty && self.lane_meta[lane_id as usize].slot_indexed;
            let mut last_nonce_slot = None;
            for tx in drained {
                self.by_hash.remove(tx.transaction.hash());
                if remove_slot && last_nonce_slot.is_none() {
                    last_nonce_slot = tx.transaction.transaction.nonce_key_slot();
                }
                self.free_regular_slot(tx.slot_idx);
                self.remove_from_subpool(tx.is_pending, tx.size);
                self.txs_by_authority.remove(&tx.transaction.transaction);
                removed.push(tx.transaction);
            }

            if lane_now_empty {
                if let Some(slot) = last_nonce_slot {
                    self.remove_nonce_slot_entry(slot, NonceSlotEntry::Lane(lane_id));
                }
                self.free_empty_lane(lane_id, seq_id);
            } else {
                let p = pos as u32;
                let lm = &mut self.lane_meta[lane_id as usize];
                if lm.pending_start < lm.pending_end && p < lm.pending_end {
                    lm.pending_end = p;
                    if lm.pending_start >= lm.pending_end {
                        lm.pending_start = 0;
                        lm.pending_end = 0;
                    }
                }
                if lm.indep_pos != NONE_U32 && self.indep_heads[lm.indep_pos as usize].tx_pos >= p {
                    self.remove_indep_head(lane_id);
                }
            }
        }

        if !removed.is_empty() {
            self.maybe_compact_heaps_after_bulk_removal();
        }
        removed
    }

    /// Removes all transactions from the given sender.
    ///
    /// A lane a snapshot still shares is cloned to move its transactions out.
    pub(crate) fn remove_transactions_by_sender(
        &mut self,
        sender_id: Address,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let mut removed = Vec::new();

        if let Some(sl) = self.lanes_by_sender.remove(&sender_id) {
            let proto = (sl.protocol_lane != NONE_U32).then_some(sl.protocol_lane);
            for lane_id in proto
                .into_iter()
                .chain(sl.extra_lanes.as_slice().iter().copied())
            {
                let (seq_id, txs) = {
                    let idx = lane_id as usize;
                    let pages = Arc::make_mut(self.lane_pages.as_mut().unwrap());
                    let page = Arc::make_mut(&mut pages[idx >> LANE_PAGE_SHIFT]);
                    let lane_arc = page.lanes[idx & LANE_PAGE_MASK].take().unwrap();
                    match Arc::try_unwrap(lane_arc) {
                        Ok(lane) => (lane.seq_id, lane.txs),
                        Err(shared) => (shared.seq_id, shared.txs.clone()),
                    }
                };
                self.remove_indep_head(lane_id);
                let lm = self.lane_meta[lane_id as usize];
                let is_2d = lm.is_2d;
                let slot_indexed = lm.slot_indexed;
                self.lane_meta[lane_id as usize] = LaneMeta::dead();
                self.free_lane_ids.push(lane_id);
                self.active_lane_count -= 1;
                self.freed_lane_epoch = self.freed_lane_epoch.wrapping_add(1);
                if is_2d {
                    self.lane_by_seq.remove(&seq_id);
                }
                let mut nonce_slot = None;
                for tx in txs {
                    if slot_indexed && nonce_slot.is_none() {
                        nonce_slot = tx.transaction.transaction.nonce_key_slot();
                    }
                    self.free_regular_slot(tx.slot_idx);
                    self.by_hash.remove(tx.transaction.hash());
                    self.remove_from_subpool(tx.is_pending, tx.size);
                    self.txs_by_authority.remove(&tx.transaction.transaction);
                    removed.push(tx.transaction);
                }
                if let Some(slot) = nonce_slot {
                    self.remove_nonce_slot_entry(slot, NonceSlotEntry::Lane(lane_id));
                }
            }
        }

        if let Some(slots) = self.expiring_by_sender.remove(&sender_id) {
            for &exp_slot in slots.as_slice() {
                if let Some(tx) = self.remove_expiring_slot_no_sender_update(exp_slot) {
                    removed.push(tx);
                }
            }
        }

        if !removed.is_empty() {
            self.maybe_compact_heaps_after_bulk_removal();
        }
        removed
    }

    /// Updates the internal state based on the state changes of the `NonceManager`
    /// [`NONCE_PRECOMPILE_ADDRESS`].
    ///
    /// This takes changed [`AASequenceId`]s with their current on-chain nonce.
    ///
    /// This will prune mined transactions and promote unblocked transactions if any, returns
    /// `(promoted, mined)`
    #[cfg(test)]
    pub(crate) fn on_nonce_changes(
        &mut self,
        on_chain_ids: HashMap<AASequenceId, u64>,
    ) -> PoolUpdateResult {
        trace!(target: "txpool::2d", ?on_chain_ids, "processing nonce changes");
        let lane_changes: Vec<(u32, u64)> = on_chain_ids
            .into_iter()
            .filter_map(|(seq_id, nonce)| self.find_lane_id(&seq_id).map(|lid| (lid, nonce)))
            .collect();
        self.on_lane_nonce_changes(&lane_changes)
    }

    /// Applies `(lane id, on-chain nonce)` changes: removes each lane's transactions below its
    /// nonce as mined, then marks the gapless run from the nonce pending and everything after it
    /// queued. Returns `(promoted, mined)`.
    ///
    /// The lane's pending range and independent head are recomputed from scratch, which also
    /// repairs a range left stale by an add with a mismatched `on_chain_nonce`.
    fn on_lane_nonce_changes(&mut self, lane_changes: &[(u32, u64)]) -> PoolUpdateResult {
        let mut promoted = Vec::new();
        let mut mined = Vec::new();

        for &(lane_id, on_chain_nonce) in lane_changes {
            if !self.lane_meta[lane_id as usize].alive {
                continue;
            }

            let mined_end = {
                let txs = &self.lane_ref(lane_id).txs;
                txs.partition_point(|t| t.nonce < on_chain_nonce)
            };

            // A fully mined lane is freed whole.
            let total_len = self.lane_ref(lane_id).txs.len();
            if mined_end == total_len {
                let (seq_id, txs) = {
                    let idx = lane_id as usize;
                    let pages = Arc::make_mut(self.lane_pages.as_mut().unwrap());
                    let page = Arc::make_mut(&mut pages[idx >> LANE_PAGE_SHIFT]);
                    let lane_arc = page.lanes[idx & LANE_PAGE_MASK].take().unwrap();
                    match Arc::try_unwrap(lane_arc) {
                        Ok(lane) => (lane.seq_id, lane.txs),
                        Err(shared) => (shared.seq_id, shared.txs.clone()),
                    }
                };
                self.remove_indep_head(lane_id);
                let lm = self.lane_meta[lane_id as usize];
                let is_2d = lm.is_2d;
                let slot_indexed = lm.slot_indexed;
                self.lane_meta[lane_id as usize] = LaneMeta::dead();
                self.free_lane_ids.push(lane_id);
                self.active_lane_count -= 1;
                self.freed_lane_epoch = self.freed_lane_epoch.wrapping_add(1);
                if is_2d {
                    self.lane_by_seq.remove(&seq_id);
                }
                if let hash_map::Entry::Occupied(mut entry) =
                    self.lanes_by_sender.entry(seq_id.address)
                {
                    if is_2d {
                        entry.get_mut().extra_lanes.remove(lane_id);
                    } else if entry.get().protocol_lane == lane_id {
                        entry.get_mut().protocol_lane = NONE_U32;
                    }
                    if entry.get().is_empty() {
                        entry.remove();
                    }
                }
                let mut nonce_slot = None;
                for tx in txs {
                    if slot_indexed && nonce_slot.is_none() {
                        nonce_slot = tx.transaction.transaction.nonce_key_slot();
                    }
                    self.free_regular_slot(tx.slot_idx);
                    self.by_hash.remove(tx.transaction.hash());
                    self.remove_from_subpool(tx.is_pending, tx.size);
                    self.txs_by_authority.remove(&tx.transaction.transaction);
                    mined.push(tx.transaction);
                }
                if let Some(slot) = nonce_slot {
                    self.remove_nonce_slot_entry(slot, NonceSlotEntry::Lane(lane_id));
                }
                continue;
            }

            if mined_end > 0 {
                let drained: Vec<LaneTx> = self.lane_mut(lane_id).txs.drain(0..mined_end).collect();
                for tx in drained {
                    self.free_regular_slot(tx.slot_idx);
                    self.by_hash.remove(tx.transaction.hash());
                    self.remove_from_subpool(tx.is_pending, tx.size);
                    self.txs_by_authority.remove(&tx.transaction.transaction);
                    mined.push(tx.transaction);
                }
            }

            let mut next_nonce = on_chain_nonce;
            let mut newly_pending = 0usize;
            let mut newly_queued = 0usize;
            let mut newly_pending_size = 0usize;
            let mut newly_queued_size = 0usize;
            let mut contiguous_len = 0u32;
            let mut new_head: Option<(TxFeeInfo, u64)> = None;
            let push_pending = !self.pending_heap_dirty;
            let push_queued = !self.queued_heap_dirty;
            let base_fee = self.base_fee;
            let mut new_pending_entries = Vec::new();
            let mut new_queued_entries = Vec::new();
            let mut promoted_slots = Vec::new();
            let mut demoted_slots = Vec::new();

            {
                let lane = self.lane_mut(lane_id);
                for (i, entry) in lane.txs.iter_mut().enumerate() {
                    if entry.nonce == next_nonce {
                        if !entry.is_pending {
                            entry.is_pending = true;
                            newly_pending += 1;
                            newly_pending_size += entry.size;
                            promoted_slots.push(entry.slot_idx);
                            if push_pending {
                                let prio = entry
                                    .fee
                                    .priority_u64_exact(&entry.transaction.transaction, base_fee);
                                new_pending_entries.push(EvictEntry::new(
                                    prio,
                                    entry.submission_id,
                                    entry.slot_idx,
                                ));
                            }
                            promoted.push(Arc::clone(&entry.transaction));
                        }
                        if i == 0 && entry.nonce == on_chain_nonce {
                            new_head = Some((entry.fee, entry.submission_id));
                        }
                        contiguous_len = (i + 1) as u32;
                        next_nonce = next_nonce.saturating_add(1);
                    } else if entry.is_pending {
                        // Gap detected - mark this and all remaining transactions as non-pending
                        #[cfg(feature = "fuzz")]
                        antithesis_sdk::assert_reachable!(
                            "AA 2D pool demotes a pending transaction when its on-chain nonce moves back"
                        );
                        entry.is_pending = false;
                        newly_queued += 1;
                        newly_queued_size += entry.size;
                        demoted_slots.push(entry.slot_idx);
                        if push_queued {
                            let prio = entry
                                .fee
                                .priority_u64_exact(&entry.transaction.transaction, base_fee);
                            new_queued_entries.push(EvictEntry::new(
                                prio,
                                entry.submission_id,
                                entry.slot_idx,
                            ));
                        }
                    }
                }
            }
            for slot_idx in promoted_slots {
                self.regular_meta[slot_idx as usize].is_pending = true;
            }
            for slot_idx in demoted_slots {
                self.regular_meta[slot_idx as usize].is_pending = false;
            }

            self.pending_count = self.pending_count + newly_pending - newly_queued;
            self.queued_count = self.queued_count - newly_pending + newly_queued;
            self.pending_size += newly_pending_size;
            self.pending_size -= newly_queued_size;
            self.queued_size -= newly_pending_size;
            self.queued_size += newly_queued_size;

            let lm = &mut self.lane_meta[lane_id as usize];
            lm.pending_start = 0;
            lm.pending_end = contiguous_len;

            // If no transaction was found at the on-chain nonce, remove any stale independent
            // entry. This handles reorgs where the on-chain nonce decreases.
            if let Some((fee, sub_id)) = new_head {
                self.set_indep_head(lane_id, 0, fee, sub_id);
            } else {
                self.remove_indep_head(lane_id);
            }

            if !new_pending_entries.is_empty() && !self.pending_heap_dirty {
                let reg_pending = self.pending_count - self.expiring_by_hash.len();
                if self.pending_heap.len() + new_pending_entries.len()
                    > reg_pending.saturating_mul(2).saturating_add(256)
                {
                    self.pending_heap.clear();
                    self.pending_heap_dirty = true;
                } else {
                    for e in new_pending_entries {
                        self.pending_heap.push(e);
                    }
                }
            }
            if !new_queued_entries.is_empty() && !self.queued_heap_dirty {
                if self.queued_heap.len() + new_queued_entries.len()
                    > self.queued_count.saturating_mul(2).saturating_add(256)
                {
                    self.queued_heap.clear();
                    self.queued_heap_dirty = true;
                } else {
                    for e in new_queued_entries {
                        self.queued_heap.push(e);
                    }
                }
            }
        }

        if !mined.is_empty() || !promoted.is_empty() {
            self.maybe_compact_heaps_after_bulk_removal();
        }

        (promoted, mined)
    }

    /// Removes lowest-priority transactions if the pool is above capacity.
    ///
    /// This evicts transactions with the lowest priority (based on
    /// [`TempoTipOrdering`](crate::ordering::TempoTipOrdering)) to prevent DoS attacks where
    /// adversaries use vanity addresses with many leading zeroes to avoid eviction.
    ///
    /// Evicts queued transactions first, then pending if either the transaction count or reported
    /// size exceeds the configured subpool limit.
    pub(crate) fn discard(&mut self) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let mut removed = Vec::new();

        if self
            .config
            .queued_limit
            .is_exceeded(self.queued_count, self.queued_size.into())
        {
            self.evict_lowest_priority(false, &mut removed);
        }

        if self
            .config
            .pending_limit
            .is_exceeded(self.pending_count, self.pending_size.into())
        {
            self.evict_lowest_priority(true, &mut removed);
        }

        if !removed.is_empty() {
            #[cfg(feature = "fuzz")]
            antithesis_sdk::assert_reachable!(
                "AA 2D pool evicts transactions over its subpool limits"
            );
            self.metrics.inc_removed(removed.len());
        }

        removed
    }

    /// Returns the front of the pending heap after popping invalid entries; see [`EvictMinHeap`].
    #[inline]
    fn peek_valid_pending(&mut self) -> Option<EvictEntry> {
        loop {
            if let Some(top) = self.pending_heap.peek() {
                let meta = self.regular_meta[top.slot_idx as usize];
                if meta.alive && meta.is_pending && meta.submission_id == !top.inv_sub_id {
                    return Some(top);
                }
                self.pending_heap.pop();
            } else if self.pending_heap.cutoff.is_some() {
                self.rebuild_pending_heap(false);
            } else {
                return None;
            }
        }
    }

    /// Returns the front of the expiring heap after popping invalid entries.
    #[inline]
    fn peek_valid_expiring(&mut self) -> Option<EvictEntry> {
        loop {
            if let Some(top) = self.expiring_heap.peek() {
                let meta = self.expiring_meta[top.slot_idx as usize];
                if meta.is_alive() && meta.submission_id == !top.inv_sub_id {
                    return Some(top);
                }
                self.expiring_heap.pop();
            } else if self.expiring_heap.cutoff.is_some() {
                self.rebuild_expiring_heap(false);
            } else {
                return None;
            }
        }
    }

    /// Pops and returns the first valid entry of the queued heap.
    #[inline]
    fn pop_valid_queued(&mut self) -> Option<EvictEntry> {
        loop {
            if let Some(top) = self.queued_heap.pop() {
                let meta = self.regular_meta[top.slot_idx as usize];
                if meta.alive && !meta.is_pending && meta.submission_id == !top.inv_sub_id {
                    return Some(top);
                }
            } else if self.queued_heap.cutoff.is_some() {
                self.rebuild_queued_heap(false);
            } else {
                return None;
            }
        }
    }

    /// Evicts the lowest-priority transactions from the pool.
    ///
    /// Removes transactions from the requested subpool in eviction order, rebuilding the heaps it
    /// needs first if they are dirty.
    fn evict_lowest_priority(
        &mut self,
        evict_pending: bool,
        removed: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) {
        if evict_pending {
            if self.pending_heap_dirty && self.pending_count > self.expiring_by_hash.len() {
                self.rebuild_pending_heap(true);
            }
            if self.expiring_heap_dirty && !self.expiring_by_hash.is_empty() {
                self.rebuild_expiring_heap(true);
            }

            // For pending eviction, consider both regular 2D txs and expiring nonce txs
            while self
                .config
                .pending_limit
                .is_exceeded(self.pending_count, self.pending_size.into())
            {
                let worst_2d = self.peek_valid_pending();
                let worst_exp = self.peek_valid_expiring();

                match (worst_2d, worst_exp) {
                    (Some(r), Some(e)) => {
                        // Same ordering as the heaps: lower priority first, newer first.
                        if !r.is_worse_than(&e) {
                            self.expiring_heap.pop();
                            if let Some(tx) = self.remove_expiring_slot(e.slot_idx) {
                                removed.push(tx);
                            } else {
                                break;
                            }
                        } else if let Some(tx) = self.evict_2d_pending_slot(r.slot_idx) {
                            removed.push(tx);
                        } else {
                            break;
                        }
                    }
                    (Some(r), None) => {
                        if let Some(tx) = self.evict_2d_pending_slot(r.slot_idx) {
                            removed.push(tx);
                        } else {
                            break;
                        }
                    }
                    (None, Some(e)) => {
                        self.expiring_heap.pop();
                        if let Some(tx) = self.remove_expiring_slot(e.slot_idx) {
                            removed.push(tx);
                        } else {
                            break;
                        }
                    }
                    (None, None) => break,
                }
            }
        } else {
            if self.queued_heap_dirty {
                self.rebuild_queued_heap(true);
            }

            while self
                .config
                .queued_limit
                .is_exceeded(self.queued_count, self.queued_size.into())
            {
                let Some(entry) = self.pop_valid_queued() else {
                    break;
                };
                let meta = self.regular_meta[entry.slot_idx as usize];
                if let Some(tx) = self.remove_lane_tx_by_nonce(meta.lane_id, meta.nonce) {
                    removed.push(tx);
                } else {
                    break;
                }
            }
        }
    }

    /// Evicts the last pending transaction of the run that starts at the pending transaction in
    /// `slot_idx`, which the pending eviction heap selected.
    ///
    /// Evicting from the end of the lane's pending run keeps it contiguous, so eviction never
    /// demotes transactions that would be promoted again once the gap is refilled. When the
    /// selected transaction is itself the run's end, its heap entry is popped here.
    fn evict_2d_pending_slot(
        &mut self,
        slot_idx: u32,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let meta = self.regular_meta[slot_idx as usize];
        let lane_id = meta.lane_id;
        let last_pos = self.pending_run_end_pos(lane_id, meta.nonce)?;
        let evicted_slot = self.lane_ref(lane_id).txs[last_pos].slot_idx;
        if evicted_slot == slot_idx {
            self.pending_heap.pop();
        }
        self.remove_lane_tx_at(lane_id, last_pos)
    }

    /// Returns the lane position of the last pending transaction of the run that starts at the
    /// pending transaction with `nonce`: the last one before the next queued transaction.
    ///
    /// Returns `None` if the lane holds no pending transaction with `nonce`.
    ///
    /// Positions, not nonces, are searched, so the run continues past a nonce gap, as it does for
    /// a transaction added with an older state nonce, such as after a reorg. A lane's pending
    /// range normally holds only pending transactions and this returns its end. A pending
    /// transaction added with an `on_chain_nonce` ahead of the pool's last state update can leave
    /// a queued one inside the range until the next nonce change resets it; the run then stops at
    /// that queued transaction, so it is never evicted as pending. Both searches are `O(log n)`
    /// in the lane's length.
    fn pending_run_end_pos(&self, lane_id: u32, nonce: u64) -> Option<usize> {
        let lm = self.lane_meta[lane_id as usize];
        if !lm.has_pending() {
            return None;
        }
        let range = &self.lane_ref(lane_id).txs[..lm.pending_end as usize];
        let pos = range.binary_search_by_key(&nonce, |t| t.nonce).ok()?;
        if !range[pos].is_pending {
            return None;
        }
        // `range[pos]` is pending, so the run holds at least it.
        Some(pos + range[pos..].partition_point(|t| t.is_pending).max(1) - 1)
    }

    /// Returns the last pending transaction of the run that starts at the pending transaction
    /// `id`; see [`Self::pending_run_end_pos`].
    #[cfg(test)]
    fn pending_run_end(&self, id: &AA2dTransactionId) -> Option<AA2dTransactionId> {
        let lane_id = self.find_lane_id(&id.seq_id)?;
        let pos = self.pending_run_end_pos(lane_id, id.nonce)?;
        Some(AA2dTransactionId::new(
            id.seq_id,
            self.lane_ref(lane_id).txs[pos].nonce,
        ))
    }

    /// Removes the expiring nonce transaction in `exp_slot` from all internal sets.
    fn remove_expiring_slot(
        &mut self,
        exp_slot: u32,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let tx = self.detach_expiring_slot(exp_slot)?;
        self.by_hash.remove(tx.hash());
        if let hash_map::Entry::Occupied(mut entry) = self.expiring_by_sender.entry(tx.sender()) {
            entry.get_mut().remove(exp_slot);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
        Some(tx)
    }

    /// Removes the expiring nonce transaction in `exp_slot`, except from `expiring_by_sender`, for
    /// a caller that already took the sender's entry.
    fn remove_expiring_slot_no_sender_update(
        &mut self,
        exp_slot: u32,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let tx = self.detach_expiring_slot(exp_slot)?;
        self.by_hash.remove(tx.hash());
        Some(tx)
    }

    /// Removes the expiring nonce transaction in `exp_slot` from everything but `by_hash` and
    /// `expiring_by_sender`, and frees the slot. Returns `None`, changing nothing, if the slot
    /// is free.
    fn detach_expiring_slot(
        &mut self,
        exp_slot: u32,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        if !self
            .expiring_meta
            .get(exp_slot as usize)
            .is_some_and(|m| m.is_alive())
        {
            return None;
        }
        let idx = exp_slot as usize;
        let was_slot_indexed = self.expiring_meta[idx].slot_indexed;
        let pages = Arc::make_mut(self.expiring_pages.as_mut()?);
        let page = Arc::make_mut(&mut pages[idx >> EXPIRING_PAGE_SHIFT]);
        let tx = page.txs[idx & EXPIRING_PAGE_MASK].take()?;
        self.expiring_meta[idx] = ExpiringMeta::dead();
        self.free_expiring_slots.push(exp_slot);

        let expiring_hash = tx.transaction.precomputed_expiring_nonce_hash();
        self.expiring_by_hash.remove(&expiring_hash);
        if was_slot_indexed && let Some(slot) = tx.transaction.expiring_nonce_slot() {
            self.remove_nonce_slot_entry(slot, NonceSlotEntry::ExpiringNonce(exp_slot));
        }
        self.txs_by_authority.remove(&tx.transaction);
        self.remove_from_subpool(true, tx.transaction.size());
        Some(tx)
    }

    /// Removes a transaction's count and reported size from its current subpool.
    #[inline]
    fn remove_from_subpool(&mut self, pending: bool, size: usize) {
        if pending {
            self.pending_count -= 1;
            self.pending_size -= size;
        } else {
            self.queued_count -= 1;
            self.queued_size -= size;
        }
    }

    /// Returns a reference to the metrics for this pool.
    pub fn metrics(&self) -> &AA2dPoolMetrics {
        &self.metrics
    }

    /// Returns `true` if the transaction with the given hash is already included in this pool.
    #[inline]
    pub(crate) fn contains(&self, tx_hash: &TxHash) -> bool {
        self.by_hash.contains_key(tx_hash)
    }

    /// Returns hashes of transactions in the pool that can be propagated.
    pub(crate) fn pooled_transactions_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.by_hash
            .values()
            .filter(|e| e.transaction.propagate)
            .map(|e| *e.transaction.hash())
    }

    /// Returns transactions in the pool that can be propagated.
    pub(crate) fn pooled_transactions_iter(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_hash
            .values()
            .filter(|e| e.transaction.propagate)
            .map(|e| Arc::clone(&e.transaction))
    }

    /// Queues a new 2D lane for lazy insertion into `slot_to_nonce_entry` on the next state update.
    #[inline]
    fn record_2d_slot(&mut self, lane_id: u32, _transaction: &TempoPooledTransaction) {
        self.metrics.inc_nonce_key_count(1);
        if self.slots_need_full_scan {
            return;
        }
        if self.unindexed_lanes.len() > self.active_lane_count.saturating_mul(2).saturating_add(256)
        {
            self.unindexed_lanes.clear();
            self.unindexed_lanes.shrink_to(256);
            self.slots_need_full_scan = true;
            return;
        }
        self.unindexed_lanes.push(lane_id);
    }

    /// Queues a new expiring slot for lazy insertion into `slot_to_nonce_entry` on the next state
    /// update.
    #[inline]
    fn queue_unindexed_expiring(&mut self, exp_slot: u32) {
        if self.slots_need_full_scan {
            return;
        }
        let exp_live = self.expiring_by_hash.len();
        if self.unindexed_expiring.len() > exp_live.saturating_mul(2).saturating_add(256) {
            self.unindexed_expiring.clear();
            self.unindexed_expiring.shrink_to(256);
            self.slots_need_full_scan = true;
            return;
        }
        self.unindexed_expiring.push(exp_slot);
    }

    /// Flushes all live unindexed 2D lanes and expiring slots into `slot_to_nonce_entry`.
    fn sync_nonce_slot_index(&mut self) {
        if self.slots_need_full_scan {
            self.unindexed_lanes.clear();
            self.unindexed_expiring.clear();
            for lane_id in 0..self.lane_meta.len() {
                let lm = self.lane_meta[lane_id];
                if !lm.alive || !lm.is_2d || lm.slot_indexed {
                    continue;
                }
                let lid = lane_id as u32;
                if let Some(slot) = self.lane_ref(lid).txs[0]
                    .transaction
                    .transaction
                    .nonce_key_slot()
                {
                    let previous = self
                        .slot_to_nonce_entry
                        .insert(slot, NonceSlotEntry::Lane(lid));
                    debug_assert!(
                        previous.is_none_or(|p| matches!(p, NonceSlotEntry::Lane(_))),
                        "2D nonce lane slot is also tracked as an expiring nonce slot"
                    );
                    self.lane_meta[lane_id].slot_indexed = true;
                }
            }
            for exp_slot in 0..self.expiring_meta.len() {
                let meta = self.expiring_meta[exp_slot];
                if !meta.is_alive() || meta.slot_indexed {
                    continue;
                }
                let slot_u32 = exp_slot as u32;
                if let Some(slot) = self
                    .expiring_tx_ref(slot_u32)
                    .transaction
                    .expiring_nonce_slot()
                {
                    let previous = self
                        .slot_to_nonce_entry
                        .insert(slot, NonceSlotEntry::ExpiringNonce(slot_u32));
                    debug_assert!(
                        previous.is_none_or(|p| matches!(p, NonceSlotEntry::ExpiringNonce(_))),
                        "expiring nonce slot is also tracked as a 2D nonce lane slot"
                    );
                    self.expiring_meta[exp_slot].slot_indexed = true;
                }
            }
            self.slots_need_full_scan = false;
            return;
        }

        if !self.unindexed_lanes.is_empty() {
            let mut lanes = std::mem::take(&mut self.unindexed_lanes);
            for lid in lanes.drain(..) {
                let lm = self.lane_meta[lid as usize];
                if !lm.alive || !lm.is_2d || lm.slot_indexed {
                    continue;
                }
                if let Some(slot) = self.lane_ref(lid).txs[0]
                    .transaction
                    .transaction
                    .nonce_key_slot()
                {
                    let previous = self
                        .slot_to_nonce_entry
                        .insert(slot, NonceSlotEntry::Lane(lid));
                    debug_assert!(
                        previous.is_none_or(|p| matches!(p, NonceSlotEntry::Lane(_))),
                        "2D nonce lane slot is also tracked as an expiring nonce slot"
                    );
                    self.lane_meta[lid as usize].slot_indexed = true;
                }
            }
            self.unindexed_lanes = lanes;
        }

        if !self.unindexed_expiring.is_empty() {
            let mut exps = std::mem::take(&mut self.unindexed_expiring);
            for exp_slot in exps.drain(..) {
                let meta = self.expiring_meta[exp_slot as usize];
                if !meta.is_alive() || meta.slot_indexed {
                    continue;
                }
                if let Some(slot) = self
                    .expiring_tx_ref(exp_slot)
                    .transaction
                    .expiring_nonce_slot()
                {
                    let previous = self
                        .slot_to_nonce_entry
                        .insert(slot, NonceSlotEntry::ExpiringNonce(exp_slot));
                    debug_assert!(
                        previous.is_none_or(|p| matches!(p, NonceSlotEntry::ExpiringNonce(_))),
                        "expiring nonce slot is also tracked as a 2D nonce lane slot"
                    );
                    self.expiring_meta[exp_slot as usize].slot_indexed = true;
                }
            }
            self.unindexed_expiring = exps;
        }
    }

    /// Removes a tracked nonce slot, keeping it if it no longer tracks `expected`.
    #[inline]
    fn remove_nonce_slot_entry(&mut self, slot: U256, expected: NonceSlotEntry) {
        let hash_map::Entry::Occupied(entry) = self.slot_to_nonce_entry.entry(slot) else {
            return;
        };
        debug_assert_eq!(
            entry.get(),
            &expected,
            "nonce slot tracks a different entry than the transaction it is removed for"
        );
        if entry.get() == &expected {
            entry.remove();
        }
    }

    /// Processes account nonce and nonce-precompile storage updates and updates internal state
    /// accordingly.
    ///
    /// Returns the promoted transactions, the ones left below their lane's nonce or whose
    /// expiring nonce was used, and the ones evicted over the subpool limits.
    pub(crate) fn on_state_updates(
        &mut self,
        state: &AddressMap<BundleAccount>,
    ) -> StateUpdateResult {
        let mut lane_changes = std::mem::take(&mut self.state_update_lane_changes);
        let mut included_expiring_slots =
            std::mem::take(&mut self.state_update_included_expiring_slots);
        lane_changes.clear();
        included_expiring_slots.clear();

        // Protocol nonce lanes follow the account nonce, which has no `NonceManager` slot.
        if !self.lanes_by_sender.is_empty() {
            for (address, account) in state {
                if let Some(sl) = self.lanes_by_sender.get(address)
                    && sl.protocol_lane != NONE_U32
                {
                    let nonce = account.info.as_ref().map_or(0, |info| info.nonce);
                    lane_changes.push((sl.protocol_lane, nonce));
                }
            }
        }

        // Process known nonce slot changes. A slot tracks either a 2D nonce lane or an expiring
        // nonce transaction, so one lookup per changed slot is enough.
        if let Some(nonce_state) = state.get(&NONCE_PRECOMPILE_ADDRESS)
            && !nonce_state.storage.is_empty()
        {
            self.sync_nonce_slot_index();
            if !self.slot_to_nonce_entry.is_empty() {
                for (slot, value) in &nonce_state.storage {
                    match self.slot_to_nonce_entry.get(slot) {
                        Some(&NonceSlotEntry::Lane(lane_id)) => {
                            lane_changes.push((lane_id, value.present_value.saturating_to()));
                        }
                        // Detect included expiring nonce transactions via their
                        // `expiring_nonce_seen` slot being set to a non-zero value.
                        Some(&NonceSlotEntry::ExpiringNonce(exp_slot))
                            if !value.present_value.is_zero() =>
                        {
                            included_expiring_slots.push(exp_slot);
                        }
                        _ => {}
                    }
                }
            }
        }

        let (promoted, mut mined) = self.on_lane_nonce_changes(&lane_changes);

        // Remove included expiring nonce transactions
        for exp_slot in included_expiring_slots.drain(..) {
            if let Some(tx) = self.remove_expiring_slot(exp_slot) {
                mined.push(tx);
            }
        }
        lane_changes.clear();
        self.state_update_lane_changes = lane_changes;
        self.state_update_included_expiring_slots = included_expiring_slots;

        let discarded = self.discard();

        // Record metrics for all changes
        if !promoted.is_empty() {
            self.metrics.inc_promoted(promoted.len());
        }
        if !mined.is_empty() {
            self.metrics.inc_removed(mined.len());
        }
        self.update_metrics();

        #[cfg(feature = "fuzz")]
        antithesis_sdk::assert_always!(
            self.pending_count + self.queued_count == self.by_hash.len(),
            "AA 2D pool counts match by_hash after a state update",
            &serde_json::json!({
                "by_hash": self.by_hash.len(),
                "pending_count": self.pending_count,
                "queued_count": self.queued_count,
                "expiring_nonce": self.expiring_by_hash.len(),
            })
        );

        (promoted, mined, discarded)
    }

    #[cfg(test)]
    fn test_get_regular(&self, id: &AA2dTransactionId) -> Option<&LaneTx> {
        let lid = self.find_lane_id(&id.seq_id)?;
        let lane = self.lane_ref(lid);
        let pos = lane.txs.binary_search_by_key(&id.nonce, |t| t.nonce).ok()?;
        Some(&lane.txs[pos])
    }

    #[cfg(test)]
    fn test_regular_len(&self) -> usize {
        self.by_hash.len() - self.expiring_by_hash.len()
    }

    #[cfg(test)]
    fn test_has_indep(&self, seq_id: &AASequenceId) -> bool {
        self.find_lane_id(seq_id)
            .is_some_and(|lid| self.lane_meta[lid as usize].indep_pos != NONE_U32)
    }

    #[cfg(test)]
    fn test_get_indep(
        &self,
        seq_id: &AASequenceId,
    ) -> Option<&Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let lid = self.find_lane_id(seq_id)?;
        let ip = self.lane_meta[lid as usize].indep_pos;
        if ip == NONE_U32 {
            return None;
        }
        let pos = self.indep_heads[ip as usize].tx_pos as usize;
        Some(&self.lane_ref(lid).txs[pos].transaction)
    }

    #[cfg(test)]
    fn test_indep_len(&self) -> usize {
        self.indep_heads.len()
    }

    #[cfg(test)]
    fn test_lane_len(&self, seq_id: &AASequenceId) -> Option<usize> {
        self.find_lane_id(seq_id)
            .map(|lid| self.lane_ref(lid).txs.len())
    }

    #[cfg(test)]
    fn test_active_lanes(&self) -> usize {
        self.active_lane_count
    }

    #[cfg(test)]
    fn test_lane_txs(&self, seq_id: &AASequenceId) -> Vec<(AA2dTransactionId, bool)> {
        self.find_lane_id(seq_id)
            .map(|lid| {
                self.lane_ref(lid)
                    .txs
                    .iter()
                    .map(|t| (AA2dTransactionId::new(*seq_id, t.nonce), t.is_pending))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn test_expiring_len(&self) -> usize {
        self.expiring_by_hash.len()
    }

    /// Returns the expiring nonce hashes that the expiring eviction heap holds a valid entry for,
    /// building the heap first if it is dirty.
    #[cfg(test)]
    fn test_expiring_eviction_hashes(&mut self) -> Vec<alloy_primitives::B256> {
        if self.expiring_heap_dirty || self.expiring_heap.cutoff.is_some() {
            self.rebuild_expiring_heap(false);
        }
        let mut seen: HashSet<u32> = HashSet::default();
        self.expiring_heap
            .data
            .iter()
            .filter(|e| {
                let m = self.expiring_meta[e.slot_idx as usize];
                m.is_alive() && m.submission_id == !e.inv_sub_id && seen.insert(e.slot_idx)
            })
            .map(|e| {
                self.expiring_tx_ref(e.slot_idx)
                    .transaction
                    .precomputed_expiring_nonce_hash()
            })
            .collect()
    }

    /// Returns how many transactions the pending and queued eviction heaps hold a valid entry
    /// for, building each heap first if it is dirty.
    #[cfg(test)]
    fn test_regular_eviction_lens(&mut self) -> (usize, usize) {
        if self.pending_heap_dirty || self.pending_heap.cutoff.is_some() {
            self.rebuild_pending_heap(false);
        }
        if self.queued_heap_dirty || self.queued_heap.cutoff.is_some() {
            self.rebuild_queued_heap(false);
        }
        let valid = |heap: &EvictMinHeap, pending: bool| {
            heap.data
                .iter()
                .filter(|e| {
                    let m = self.regular_meta[e.slot_idx as usize];
                    m.alive && m.is_pending == pending && m.submission_id == !e.inv_sub_id
                })
                .map(|e| e.slot_idx)
                .collect::<HashSet<u32>>()
                .len()
        };
        (
            valid(&self.pending_heap, true),
            valid(&self.queued_heap, false),
        )
    }

    /// Asserts that all assumptions are valid.
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        let mut live_lanes = 0usize;
        let mut regular_total = 0usize;
        let mut live_regular_slots: HashSet<u32> = HashSet::default();
        let mut expected_indep = 0usize;

        for (lane_id, lm) in self.lane_meta.iter().enumerate() {
            let lid = lane_id as u32;
            let page_lane = self
                .lane_pages
                .as_ref()
                .and_then(|pages| pages.get(lane_id >> LANE_PAGE_SHIFT))
                .and_then(|page| page.lanes[lane_id & LANE_PAGE_MASK].as_ref());

            if !lm.alive {
                assert!(
                    page_lane.is_none(),
                    "dead lane_id {lid} still has LaneTxs in lane_pages"
                );
                assert_eq!(lm.indep_pos, NONE_U32);
                continue;
            }
            live_lanes += 1;
            let lane = page_lane.expect("alive lane_id must exist in lane_pages");
            assert!(
                !lane.txs.is_empty(),
                "alive lane_id {lid} must not be empty"
            );
            assert_eq!(self.find_lane_id(&lane.seq_id), Some(lid));
            assert_eq!(lm.is_2d, !lane.seq_id.nonce_key.is_zero());
            if lm.is_2d
                && lm.slot_indexed
                && let Some(slot) = lane.txs[0].transaction.transaction.nonce_key_slot()
            {
                assert_eq!(
                    self.slot_to_nonce_entry.get(&slot),
                    Some(&NonceSlotEntry::Lane(lid)),
                    "2D lane {lid} does not track its nonce slot"
                );
            }

            // Eviction's pending run search stops at a queued transaction, so a queued transaction
            // never sits between two pending ones in a lane, and the pending range spans exactly
            // the lane's pending transactions.
            let mut seen_pending = false;
            let mut seen_queued_after_pending = false;
            let mut first_pending: Option<usize> = None;
            let mut last_pending: Option<usize> = None;

            for (pos, tx) in lane.txs.iter().enumerate() {
                regular_total += 1;
                if pos > 0 {
                    assert!(
                        lane.txs[pos - 1].nonce < tx.nonce,
                        "lane {lid} nonces not strictly increasing"
                    );
                }
                if tx.is_pending {
                    assert!(
                        !seen_queued_after_pending,
                        "queued tx sits between pending txs in lane {lid}"
                    );
                    if first_pending.is_none() {
                        first_pending = Some(pos);
                    }
                    last_pending = Some(pos);
                    seen_pending = true;
                } else if seen_pending {
                    seen_queued_after_pending = true;
                }

                let tx_id = tx.transaction.transaction.lane_transaction_id();
                assert_eq!(tx_id.seq_id, lane.seq_id);
                assert_eq!(tx_id.nonce, tx.nonce);

                let meta = self.regular_meta[tx.slot_idx as usize];
                assert!(meta.alive, "slot {} marked dead", tx.slot_idx);
                assert_eq!(meta.lane_id, lid);
                assert_eq!(meta.nonce, tx.nonce);
                assert_eq!(meta.is_pending, tx.is_pending);
                assert_eq!(meta.submission_id, tx.submission_id);
                assert_eq!(meta.fee, tx.fee);
                assert!(live_regular_slots.insert(tx.slot_idx));

                let hash_entry = self
                    .by_hash
                    .get(tx.transaction.hash())
                    .expect("lane tx missing from by_hash");
                assert_eq!(hash_entry.tagged_slot, tx.slot_idx);
                assert_eq!(hash_entry.transaction.hash(), tx.transaction.hash());
            }

            match (first_pending, last_pending) {
                (Some(s), Some(e)) => {
                    assert_eq!(lm.pending_start, s as u32);
                    assert_eq!(lm.pending_end, (e + 1) as u32);
                }
                _ => {
                    assert_eq!(lm.pending_start, 0);
                    assert_eq!(lm.pending_end, 0);
                }
            }

            if lm.indep_pos != NONE_U32 {
                expected_indep += 1;
                let head = self.indep_heads[lm.indep_pos as usize];
                assert_eq!(head.lane_id, lid);
                let head_tx = &lane.txs[head.tx_pos as usize];
                assert!(head_tx.is_pending, "independent head must be pending");
                assert_eq!(head.submission_id, head_tx.submission_id);
                assert_eq!(head.fee, head_tx.fee);
            }
        }

        assert_eq!(live_lanes, self.active_lane_count);
        assert_eq!(expected_indep, self.indep_heads.len());

        let alive_meta_count = self.regular_meta.iter().filter(|m| m.alive).count();
        assert_eq!(alive_meta_count, live_regular_slots.len());
        assert_eq!(alive_meta_count, regular_total);

        let mut alive_exp = 0usize;
        for (slot_idx, meta) in self.expiring_meta.iter().enumerate() {
            let slot = slot_idx as u32;
            let page_tx = self
                .expiring_pages
                .as_ref()
                .and_then(|pages| pages.get(slot_idx >> EXPIRING_PAGE_SHIFT))
                .and_then(|page| page.txs[slot_idx & EXPIRING_PAGE_MASK].as_ref());
            if !meta.is_alive() {
                assert!(page_tx.is_none());
                continue;
            }
            alive_exp += 1;
            let tx = page_tx.expect("alive exp_slot must have tx in expiring_pages");
            assert!(tx.transaction.is_expiring_nonce());
            let exp_hash = tx.transaction.precomputed_expiring_nonce_hash();
            assert_eq!(self.expiring_by_hash.get(&exp_hash), Some(&slot));
            let hash_entry = self
                .by_hash
                .get(tx.hash())
                .expect("expiring tx missing from by_hash");
            assert_eq!(hash_entry.tagged_slot, slot | EXPIRING_SLOT_TAG);
            if meta.slot_indexed
                && let Some(nonce_slot) = tx.transaction.expiring_nonce_slot()
            {
                assert_eq!(
                    self.slot_to_nonce_entry.get(&nonce_slot),
                    Some(&NonceSlotEntry::ExpiringNonce(slot)),
                    "expiring slot {slot} does not track its nonce slot"
                );
            }
        }
        assert_eq!(alive_exp, self.expiring_by_hash.len());
        assert_eq!(regular_total + alive_exp, self.by_hash.len());

        // A lazy heap keeps stale entries. An entry is valid while its slot is alive, in the heap's
        // subpool and holds the entry's submission id. A clean heap holds a valid entry, with its
        // priority at the current base fee, for every transaction of its subpool.
        let assert_heap_order = |name: &str, heap: &EvictMinHeap| {
            for i in 1..heap.data.len() {
                let parent = (i - 1) >> 2;
                assert!(
                    !heap.data[i].is_worse_than(&heap.data[parent]),
                    "{name} min-heap invariant violated at {i}"
                );
            }
        };
        let assert_current_priority =
            |name: &str, entry: &EvictEntry, tx: &TempoPooledTransaction| {
                let expected = reth_transaction_pool::TransactionOrdering::priority(
                    &crate::ordering::TempoTipOrdering::default(),
                    tx,
                    self.base_fee,
                );
                let got = if entry.has_priority {
                    Priority::Value(entry.priority)
                } else {
                    Priority::None
                };
                assert_eq!(
                    got, expected,
                    "stale priority in {name} for slot {}",
                    entry.slot_idx
                );
            };
        for (name, heap, dirty, pending, live) in [
            (
                "pending_heap",
                &self.pending_heap,
                self.pending_heap_dirty,
                true,
                self.pending_count - self.expiring_by_hash.len(),
            ),
            (
                "queued_heap",
                &self.queued_heap,
                self.queued_heap_dirty,
                false,
                self.queued_count,
            ),
        ] {
            if dirty {
                continue;
            }
            assert_heap_order(name, heap);
            let mut valid: HashSet<u32> = HashSet::default();
            for e in &heap.data {
                let m = self.regular_meta[e.slot_idx as usize];
                if !(m.alive && m.is_pending == pending && m.submission_id == !e.inv_sub_id) {
                    continue;
                }
                if let Some(cutoff) = heap.cutoff {
                    assert!(e.is_worse_than(&cutoff), "{name} holds entry >= cutoff");
                }
                let lane = self.lane_ref(m.lane_id);
                let pos = lane
                    .txs
                    .binary_search_by_key(&m.nonce, |t| t.nonce)
                    .expect("valid heap entry resolves to a lane transaction");
                assert_current_priority(name, e, &lane.txs[pos].transaction.transaction);
                valid.insert(e.slot_idx);
            }
            let expected_live = if let Some(cutoff) = heap.cutoff {
                self.regular_meta
                    .iter()
                    .enumerate()
                    .filter(|(idx, m)| {
                        if !(m.alive && m.is_pending == pending) {
                            return false;
                        }
                        let prio = if !m.fee.is_wide() {
                            m.fee.priority_u64_fast(self.base_fee)
                        } else {
                            let lane = self.lane_ref(m.lane_id);
                            lane.txs
                                .binary_search_by_key(&m.nonce, |t| t.nonce)
                                .ok()
                                .and_then(|p| {
                                    m.fee.priority_u64_exact(
                                        &lane.txs[p].transaction.transaction,
                                        self.base_fee,
                                    )
                                })
                        };
                        EvictEntry::new(prio, m.submission_id, *idx as u32).is_worse_than(&cutoff)
                    })
                    .count()
            } else {
                live
            };
            assert_eq!(
                valid.len(),
                expected_live,
                "{name} misses live transactions"
            );
        }
        if !self.expiring_heap_dirty {
            assert_heap_order("expiring_heap", &self.expiring_heap);
            let mut valid: HashSet<u32> = HashSet::default();
            for e in &self.expiring_heap.data {
                let m = self.expiring_meta[e.slot_idx as usize];
                if !(m.is_alive() && m.submission_id == !e.inv_sub_id) {
                    continue;
                }
                if let Some(cutoff) = self.expiring_heap.cutoff {
                    assert!(
                        e.is_worse_than(&cutoff),
                        "expiring_heap holds entry >= cutoff"
                    );
                }
                assert_current_priority(
                    "expiring_heap",
                    e,
                    &self.expiring_tx_ref(e.slot_idx).transaction,
                );
                valid.insert(e.slot_idx);
            }
            let expected_live = if let Some(cutoff) = self.expiring_heap.cutoff {
                self.expiring_meta
                    .iter()
                    .enumerate()
                    .filter(|(idx, m)| {
                        if !m.is_alive() {
                            return false;
                        }
                        let prio = if !m.fee.is_wide() {
                            m.fee.priority_u64_fast(self.base_fee)
                        } else {
                            m.fee.priority_u64_exact(
                                &self.expiring_tx_ref(*idx as u32).transaction,
                                self.base_fee,
                            )
                        };
                        EvictEntry::new(prio, m.submission_id, *idx as u32).is_worse_than(&cutoff)
                    })
                    .count()
            } else {
                self.expiring_by_hash.len()
            };
            assert_eq!(
                valid.len(),
                expected_live,
                "expiring_heap misses live transactions"
            );
        }

        // Every tracked nonce slot names a live lane or expiring slot of the transaction it was
        // recorded for: entries are removed before their ids are freed and reused. The reverse
        // direction is checked per lane and per expiring slot above.
        for (slot, entry) in &self.slot_to_nonce_entry {
            match *entry {
                NonceSlotEntry::Lane(lane_id) => {
                    assert!(
                        self.lane_meta
                            .get(lane_id as usize)
                            .is_some_and(|lm| lm.alive && lm.is_2d && lm.slot_indexed),
                        "nonce slot {slot} tracks lane {lane_id}, which is not a live indexed 2D lane"
                    );
                    assert_eq!(
                        self.lane_ref(lane_id).txs[0]
                            .transaction
                            .transaction
                            .nonce_key_slot(),
                        Some(*slot),
                        "nonce slot {slot} tracks lane {lane_id} of another nonce key"
                    );
                }
                NonceSlotEntry::ExpiringNonce(exp_slot) => {
                    assert!(
                        self.expiring_meta
                            .get(exp_slot as usize)
                            .is_some_and(|m| m.is_alive() && m.slot_indexed),
                        "nonce slot {slot} tracks dead or unindexed expiring slot {exp_slot}"
                    );
                    assert_eq!(
                        self.expiring_tx_ref(exp_slot)
                            .transaction
                            .expiring_nonce_slot(),
                        Some(*slot),
                        "nonce slot {slot} tracks expiring slot {exp_slot} of another transaction"
                    );
                }
            }
        }

        let (pending_count, queued_count) = self.pending_and_queued_txn_count();
        let (scanned_pending, scanned_queued) = self.scan_pending_and_queued_txn_count();
        assert_eq!(
            (pending_count, queued_count),
            (scanned_pending, scanned_queued),
            "cached counts ({pending_count}, {queued_count}) != scanned counts ({scanned_pending}, {scanned_queued})"
        );
        assert_eq!(pending_count + queued_count, self.by_hash.len());

        let (pending_size, queued_size) = self.pending_and_queued_txn_size();
        let (scanned_pending_size, scanned_queued_size) = self.scan_pending_and_queued_txn_size();
        assert_eq!(
            (pending_size, queued_size),
            (scanned_pending_size, scanned_queued_size),
            "cached sizes ({pending_size}, {queued_size}) != scanned sizes ({scanned_pending_size}, {scanned_queued_size})"
        );

        assert!(pending_count <= self.config.pending_limit.max_txs);
        assert!(queued_count <= self.config.queued_limit.max_txs);
        assert!(pending_size <= self.config.pending_limit.max_size);
        assert!(queued_size <= self.config.queued_limit.max_size);
    }
}

/// What a tracked `NonceManager` storage slot belongs to.
///
/// A slot is either the `nonces` entry of a regular 2D nonce lane or the `expiring_nonce_seen`
/// entry of an expiring nonce transaction. The two mappings live at different storage roots, so a
/// slot can never be both; insertion asserts this in debug builds.
///
/// Both variants hold reusable ids, so an entry is removed before its id is freed; see
/// `AA2dPool::slot_to_nonce_entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceSlotEntry {
    /// `nonces[account][nonce_key]`, identifying the lane id the slot tracks.
    Lane(u32),
    /// `expiring_nonce_seen[hash]`, identifying the expiring slot id of the transaction it tracks.
    ExpiringNonce(u32),
}

/// Default maximum number of transactions per authority in the AA 2D pool.
///
/// This limit prevents a single account from monopolizing pool capacity.
pub const DEFAULT_MAX_TXS_PER_AUTHORITY: usize = 64;

/// Default maximum number of pending and queued transactions in one regular 2D nonce lane.
pub const DEFAULT_MAX_TXS_PER_LANE: usize = 1024;

/// Settings for the [`AA2dPool`]
#[derive(Debug, Clone)]
pub struct AA2dPoolConfig {
    /// Price bump (in %) for the transaction pool underpriced check.
    pub price_bump_config: PriceBumpConfig,
    /// Maximum number of pending (executable) transactions
    pub pending_limit: SubPoolLimit,
    /// Maximum number of queued (non-executable) transactions
    pub queued_limit: SubPoolLimit,
    /// Maximum number of transactions naming the same authority: as sender, key authorization
    /// signer, separate fee payer or access key.
    ///
    /// Bounds how many pooled transactions one account can invalidate with a single state
    /// change (DoS protection). At the limit, the on-chain nonce of a lane whose transactions
    /// wait behind a gap is still added in place of the lane's highest nonce, if that frees a
    /// slot for each authority at the limit, to allow gap filling.
    pub max_txs_per_authority: usize,
    /// Admission limit for pending plus queued transactions per `(sender, nonce_key)` lane.
    /// The current on-chain nonce is admitted even at capacity to allow gap filling.
    /// Expiring nonce transactions are independent and do not use this limit.
    pub max_txs_per_lane: usize,
}

impl Default for AA2dPoolConfig {
    fn default() -> Self {
        Self {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit::default(),
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        }
    }
}

/// A pooled transaction with its submission id, as sent to live iterators.
#[derive(Debug, Clone)]
struct AA2dStoredTransaction {
    submission_id: u64,
    hint_lane_id: u32,
    freed_lane_epoch: u64,
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
}

/// Live regular transaction stored inside [`LiveOverrides`].
#[derive(Debug, Clone)]
struct LiveRegularTx {
    submission_id: u64,
    fee: TxFeeInfo,
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
}

/// Overlay of the transactions an iterator received from the live feed, on top of its snapshot.
///
/// The snapshot is immutable, so a live transaction is kept here and supersedes the snapshot
/// entry with the same id, if any, by marking it popped. The overlay is created by the first live
/// transaction an iterator drains, which costs `O(lanes)` to build `seq_to_lane`, and from then on
/// every pop checks `popped_snapshot`. Its tables only grow during the iterator's life and are
/// bounded by the snapshot size plus the live transactions received.
#[derive(Debug)]
struct LiveOverrides {
    /// Lane id of each snapshot lane by sequence id, built lazily only if a lane was freed since
    /// the snapshot and a live transaction's `hint_lane_id` missed.
    seq_to_lane: Option<HashMap<AASequenceId, u32>>,
    /// Snapshot `(lane_id, tx_pos)` entries already popped or superseded by a live transaction.
    popped_snapshot: HashSet<(u32, u32)>,
    /// Live regular transactions, superseding snapshot entries with the same id.
    by_id: HashMap<AA2dTransactionId, LiveRegularTx>,
    /// Heap payload table for `BEST_TAG_LIVE_REGULAR`: `(id, submission_id, snap_lane_id)`
    /// where `snap_lane_id` is `NONE_U32` if the sequence wasn't in the snapshot.
    live_regular_entries: Vec<(AA2dTransactionId, u64, u32)>,
    /// Heap payload table for `BEST_TAG_LIVE_EXPIRING`; `None` once yielded.
    live_expiring_txs: Vec<Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>>>,
    /// Live regular txs that could not pay `base_fee`, invalidated once the heap runs empty.
    unpayable_live: Vec<(AA2dTransactionId, u64)>,
    /// Scratch buffer for draining live batches.
    batch_buf: Vec<AA2dStoredTransaction>,
}

/// A snapshot of the sub-pool containing all executable transactions.
///
/// It shares the pool's lane and expiring page tables (see [`AA2dPool`]'s Snapshots section) and
/// keeps one max-heap of candidates: each lane's next transaction and every expiring one. Popping
/// a lane's transaction pushes, or replaces the top with, the lane's next nonce. Until a live
/// transaction arrives, `next` reads only the heap and the snapshot. After that it switches for
/// good to the [`LiveOverrides`] path.
#[derive(Debug)]
pub(crate) struct BestAA2dTransactions {
    /// Max-heap of payable candidates: highest priority first, then oldest submission.
    heap: BestMaxHeap,
    /// Snapshot of the regular lanes, shared copy-on-write with the pool.
    lane_pages: Option<Arc<Vec<Arc<LanePage>>>>,
    /// Snapshot of the expiring nonce transactions, shared copy-on-write with the pool.
    expiring_pages: Option<Arc<Vec<Arc<ExpiringPage>>>>,
    /// Snapshot regular candidates that can't pay `base_fee`, as `(lane_id, tx_pos,
    /// submission_id)`. Their lanes are invalidated once the heap runs empty.
    unpayable_lanes: Vec<(u32, u32, u64)>,
    /// Number of snapshot expiring transactions that can't pay `base_fee`.
    unpayable_expiring_count: usize,
    /// Bitset of invalidated snapshot lane ids, allocated by the first invalidation.
    invalid_lanes: Vec<u64>,
    /// Bitset of snapshot lane ids that have been touched by a live update; untouched lanes stay
    /// on the fast `replace_top` path without touching `popped_snapshot` or `live.by_id`.
    live_touched_lanes: Vec<u64>,
    /// Sequences of yielded transactions marked invalid whose snapshot lane id wasn't at hand,
    /// such as live-only ones.
    invalid_seqs: HashSet<AASequenceId>,
    /// `(Arc::as_ptr(&tx) as usize, lane_id)` of the regular transaction yielded last, so
    /// `mark_invalid` finds its lane in O(1) without dereferencing `tx.hash()` on every `next()`.
    last_yielded_regular: Option<(usize, u32)>,
    /// Snapshot `(lane_id, tx_pos)` popped on the fast path while the live feed is open, drained
    /// into `LiveOverrides::popped_snapshot` when a live regular transaction arrives.
    popped_log: Vec<(u32, u32)>,
    /// Overlay for live transactions, created by the first one.
    live_overrides: Option<Box<LiveOverrides>>,
    /// Live feed of new pending transactions arriving after this iterator was created; `None`
    /// after [`BestTransactions::no_updates`].
    live_receiver: Option<LiveReceiver>,
    /// `AA2dPool::freed_lane_epoch` when this snapshot was created.
    snap_freed_lane_epoch: u64,
    /// Priority of the most recently yielded transaction, used to maintain ordering invariant.
    last_priority: Option<Priority<u64>>,
    /// Upper bound for `size_hint()`.
    remaining_hint: usize,
    /// Base fee used to filter and prioritize this block-building snapshot.
    base_fee: u64,
}

impl BestAA2dTransactions {
    #[inline(always)]
    fn get_lane(&self, lane_id: u32) -> &LaneTxs {
        let idx = lane_id as usize;
        self.lane_pages.as_ref().expect("lane_pages must exist")[idx >> LANE_PAGE_SHIFT].lanes
            [idx & LANE_PAGE_MASK]
            .as_deref()
            .expect("snapshot lane_id must exist")
    }

    #[inline(always)]
    fn get_expiring_tx(&self, exp_slot: u32) -> &Arc<ValidPoolTransaction<TempoPooledTransaction>> {
        let idx = exp_slot as usize;
        self.expiring_pages
            .as_ref()
            .expect("expiring_pages must exist")[idx >> EXPIRING_PAGE_SHIFT]
            .txs[idx & EXPIRING_PAGE_MASK]
            .as_ref()
            .expect("snapshot exp_slot must exist")
    }

    #[inline(always)]
    fn is_lane_invalid_fast(&self, lane_id: u32) -> bool {
        if self.invalid_lanes.is_empty() {
            return false;
        }
        let word = (lane_id as usize) >> 6;
        word < self.invalid_lanes.len() && ((self.invalid_lanes[word] >> (lane_id & 63)) & 1) != 0
    }

    #[inline]
    fn set_invalid_lane(&mut self, lane_id: u32) {
        let word = (lane_id as usize) >> 6;
        if word >= self.invalid_lanes.len() {
            self.invalid_lanes.resize(word + 1, 0);
        }
        self.invalid_lanes[word] |= 1u64 << (lane_id & 63);
    }

    #[inline(always)]
    fn is_lane_live_touched(&self, lane_id: u32) -> bool {
        if self.live_touched_lanes.is_empty() {
            return false;
        }
        let word = (lane_id as usize) >> 6;
        word < self.live_touched_lanes.len()
            && ((self.live_touched_lanes[word] >> (lane_id & 63)) & 1) != 0
    }

    #[inline]
    fn set_lane_live_touched(&mut self, lane_id: u32) {
        let word = (lane_id as usize) >> 6;
        if word >= self.live_touched_lanes.len() {
            self.live_touched_lanes.resize(word + 1, 0);
        }
        self.live_touched_lanes[word] |= 1u64 << (lane_id & 63);
    }

    /// Returns the live overlay, allocating it without scanning snapshot lanes.
    fn ensure_live_overrides(&mut self) -> &mut LiveOverrides {
        if self.live_overrides.is_none() {
            self.live_overrides = Some(Box::new(LiveOverrides {
                seq_to_lane: None,
                popped_snapshot: HashSet::default(),
                by_id: HashMap::default(),
                live_regular_entries: Vec::new(),
                live_expiring_txs: Vec::new(),
                unpayable_live: Vec::new(),
                batch_buf: Vec::new(),
            }));
        }
        self.live_overrides.as_deref_mut().unwrap()
    }

    /// Flushes any fast-path popped snapshot entries into `LiveOverrides::popped_snapshot`.
    #[inline]
    fn flush_popped_log(&mut self) {
        if !self.popped_log.is_empty()
            && let Some(live) = self.live_overrides.as_deref_mut()
        {
            live.popped_snapshot.extend(self.popped_log.drain(..));
        }
    }

    /// Resolves `seq_id` to its snapshot lane id in O(1) using `hint_lane_id` and
    /// `freed_lane_epoch`, falling back to a lazy full `seq_to_lane` scan only if a lane was
    /// freed since snapshot creation and the hint missed.
    fn resolve_snapshot_lane(
        &mut self,
        seq_id: &AASequenceId,
        hint_lane_id: u32,
        tx_epoch: u64,
    ) -> Option<u32> {
        let Some(pages) = &self.lane_pages else {
            return None;
        };
        if hint_lane_id != NONE_U32 {
            let idx = hint_lane_id as usize;
            let page_idx = idx >> LANE_PAGE_SHIFT;
            if let Some(page) = pages.get(page_idx)
                && let Some(lane) = &page.lanes[idx & LANE_PAGE_MASK]
                && &lane.seq_id == seq_id
            {
                return Some(hint_lane_id);
            }
        }
        // If no lane was freed between snapshot creation and this broadcast, any sequence present
        // in the snapshot still owns its original lane id, so a hint miss proves absence.
        if tx_epoch == self.snap_freed_lane_epoch {
            return None;
        }
        let live = self.live_overrides.as_deref_mut().unwrap();
        let map = live.seq_to_lane.get_or_insert_with(|| {
            let mut m = HashMap::default();
            for (p_idx, page) in pages.iter().enumerate() {
                let base = p_idx << LANE_PAGE_SHIFT;
                for (slot, lane_opt) in page.lanes.iter().enumerate() {
                    if let Some(lane) = lane_opt {
                        m.insert(lane.seq_id, (base + slot) as u32);
                    }
                }
            }
            m
        });
        map.get(seq_id).copied()
    }

    /// Drains up to `MAX_NEW_TRANSACTIONS_PER_BATCH` new pending transactions from the live feed
    /// and inserts them, creating the live overlay if needed.
    ///
    /// A transaction with priority above the last yielded one is stashed: kept in `by_id` for nonce
    /// chain lookups but not pushed, so yields never go up in priority. A live transaction whose
    /// lane predecessor is still unpopped waits until that one unlocks it.
    fn add_new_transactions(&mut self) {
        let Some(rx) = &mut self.live_receiver else {
            return;
        };
        if !rx.has_pending() {
            return;
        }
        let mut batch = {
            let live = self.ensure_live_overrides();
            std::mem::take(&mut live.batch_buf)
        };
        batch.clear();
        self.live_receiver
            .as_mut()
            .unwrap()
            .drain_batch(&mut batch, MAX_NEW_TRANSACTIONS_PER_BATCH);

        let mut flushed_log = false;
        for stored in batch.drain(..) {
            let fee = TxFeeInfo::from_tx(&stored.transaction.transaction);
            let priority = fee.priority_exact(&stored.transaction.transaction, self.base_fee);
            let process = !matches!(&self.last_priority, Some(last) if &priority > last);

            // Expiring nonce transactions have no lane, so a processable one is a candidate at once.
            if stored.transaction.transaction.is_expiring_nonce() {
                if process && let Priority::Value(p) = priority {
                    let live = self.live_overrides.as_deref_mut().unwrap();
                    let idx = live.live_expiring_txs.len() as u32;
                    live.live_expiring_txs.push(Some(stored.transaction));
                    self.heap
                        .push(BestHeapEntry::live_expiring(p, stored.submission_id, idx));
                    self.remaining_hint += 1;
                }
                continue;
            }

            if !flushed_log {
                self.flush_popped_log();
                flushed_log = true;
            }

            // A live update may replace a transaction that was already in the snapshot. Marking
            // the snapshot entry popped and overwriting `by_id` means the same id can never be
            // yielded twice.
            let id = stored.transaction.transaction.lane_transaction_id();
            let snap_lane_id = self.resolve_snapshot_lane(
                &id.seq_id,
                stored.hint_lane_id,
                stored.freed_lane_epoch,
            );
            if let Some(lid) = snap_lane_id {
                self.set_lane_live_touched(lid);
            }

            let (was_present_unpopped, has_ancestor) = {
                let live = self.live_overrides.as_deref_mut().unwrap();
                let in_live = live.by_id.contains_key(&id);
                let snap_pos = snap_lane_id.and_then(|lane_id| {
                    let idx = lane_id as usize;
                    let lane = self.lane_pages.as_ref().unwrap()[idx >> LANE_PAGE_SHIFT].lanes
                        [idx & LANE_PAGE_MASK]
                        .as_deref()
                        .unwrap();
                    lane.txs
                        .binary_search_by_key(&id.nonce, |t| t.nonce)
                        .ok()
                        .map(|p| (lane_id, p as u32))
                });
                let in_snap_unpopped = if let Some(sp) = snap_pos {
                    live.popped_snapshot.insert(sp)
                } else {
                    false
                };
                live.by_id.insert(
                    id,
                    LiveRegularTx {
                        submission_id: stored.submission_id,
                        fee,
                        transaction: stored.transaction,
                    },
                );
                let has_ancestor = if id.nonce == 0 {
                    false
                } else {
                    let prev_id = AA2dTransactionId::new(id.seq_id, id.nonce - 1);
                    if live.by_id.contains_key(&prev_id) {
                        true
                    } else if let Some(lane_id) = snap_lane_id {
                        let idx = lane_id as usize;
                        let lane = self.lane_pages.as_ref().unwrap()[idx >> LANE_PAGE_SHIFT].lanes
                            [idx & LANE_PAGE_MASK]
                            .as_deref()
                            .unwrap();
                        lane.txs
                            .binary_search_by_key(&prev_id.nonce, |t| t.nonce)
                            .ok()
                            .is_some_and(|p| !live.popped_snapshot.contains(&(lane_id, p as u32)))
                    } else {
                        false
                    }
                };
                (in_live || in_snap_unpopped, has_ancestor)
            };

            if !was_present_unpopped {
                self.remaining_hint += 1;
            }

            // Only push as a candidate if no ancestor is still waiting to be yielded.
            if process && !has_ancestor {
                let live = self.live_overrides.as_deref_mut().unwrap();
                match priority {
                    Priority::Value(p) => {
                        let idx = live.live_regular_entries.len() as u32;
                        live.live_regular_entries.push((
                            id,
                            stored.submission_id,
                            snap_lane_id.unwrap_or(NONE_U32),
                        ));
                        self.heap
                            .push(BestHeapEntry::live_regular(p, stored.submission_id, idx));
                    }
                    Priority::None => {
                        live.unpayable_live.push((id, stored.submission_id));
                    }
                }
            }
        }

        if let Some(live) = self.live_overrides.as_deref_mut() {
            live.batch_buf = batch;
        }
    }

    /// Called when the heap runs empty: drops the candidates that couldn't pay `base_fee` and
    /// invalidates their lanes, so nothing after them is yielded.
    fn drain_unpayable_on_empty(&mut self) {
        self.flush_popped_log();
        if self.unpayable_expiring_count > 0 {
            self.remaining_hint = self
                .remaining_hint
                .saturating_sub(self.unpayable_expiring_count);
            self.unpayable_expiring_count = 0;
        }
        let unpayable_lanes = std::mem::take(&mut self.unpayable_lanes);
        for (lane_id, tx_pos, _sub_id) in unpayable_lanes {
            let already_superseded = self
                .live_overrides
                .as_deref_mut()
                .is_some_and(|live| !live.popped_snapshot.insert((lane_id, tx_pos)));
            if already_superseded {
                continue;
            }
            self.remaining_hint = self.remaining_hint.saturating_sub(1);
            if !self.is_lane_invalid_fast(lane_id) {
                self.set_invalid_lane(lane_id);
            }
        }
        if let Some(live) = self.live_overrides.as_deref_mut() {
            let unpayable_live = std::mem::take(&mut live.unpayable_live);
            for (id, sub_id) in unpayable_live {
                let matches = live
                    .by_id
                    .get(&id)
                    .is_some_and(|tx| tx.submission_id == sub_id);
                if matches {
                    live.by_id.remove(&id);
                    self.remaining_hint = self.remaining_hint.saturating_sub(1);
                    self.invalid_seqs.insert(id.seq_id);
                }
            }
        }
    }

    /// Advance transaction that just got unlocked, if any: pushes `next_id`, preferring a live
    /// transaction over the snapshot one.
    fn unlock_next_with_live(
        &mut self,
        next_id: AA2dTransactionId,
        snap_lane_id: Option<u32>,
        next_pos_hint: Option<u32>,
    ) {
        if let Some((fee, sub_id, tx_arc)) = self
            .live_overrides
            .as_deref()
            .unwrap()
            .by_id
            .get(&next_id)
            .map(|t| (t.fee, t.submission_id, Arc::clone(&t.transaction)))
        {
            let prio = fee.priority_u64_exact(&tx_arc.transaction, self.base_fee);
            let live = self.live_overrides.as_deref_mut().unwrap();
            match prio {
                Some(p) => {
                    let idx = live.live_regular_entries.len() as u32;
                    live.live_regular_entries.push((
                        next_id,
                        sub_id,
                        snap_lane_id.unwrap_or(NONE_U32),
                    ));
                    self.heap.push(BestHeapEntry::live_regular(p, sub_id, idx));
                }
                None => {
                    live.unpayable_live.push((next_id, sub_id));
                }
            }
            return;
        }

        let snap = snap_lane_id.and_then(|lane_id| {
            let lane = self.get_lane(lane_id);
            if let Some(next_pos) = next_pos_hint {
                lane.txs
                    .get(next_pos as usize)
                    .filter(|t| t.nonce == next_id.nonce)
                    .map(|_| (lane_id, next_pos))
            } else {
                lane.txs
                    .binary_search_by_key(&next_id.nonce, |t| t.nonce)
                    .ok()
                    .map(|p| (lane_id, p as u32))
            }
        });

        if let Some((lane_id, next_pos)) = snap {
            if self
                .live_overrides
                .as_deref()
                .unwrap()
                .popped_snapshot
                .contains(&(lane_id, next_pos))
            {
                return;
            }
            let next_tx = &self.get_lane(lane_id).txs[next_pos as usize];
            match next_tx
                .fee
                .priority_u64_exact(&next_tx.transaction.transaction, self.base_fee)
            {
                Some(p) => {
                    self.heap.push(BestHeapEntry::snapshot_regular(
                        p,
                        next_tx.submission_id,
                        lane_id,
                        next_pos,
                    ));
                }
                None => {
                    self.unpayable_lanes
                        .push((lane_id, next_pos, next_tx.submission_id));
                }
            }
        }
    }

    #[cfg(test)]
    fn test_live_independent_ids(&self) -> Vec<AA2dTransactionId> {
        let mut out = Vec::new();
        for &e in &self.heap.data {
            match e.tag() {
                BEST_TAG_SNAPSHOT_REGULAR => {
                    let lane_id = e.lane_id();
                    let tx_pos = e.tx_pos();
                    if self
                        .live_overrides
                        .as_deref()
                        .is_some_and(|l| l.popped_snapshot.contains(&(lane_id, tx_pos)))
                    {
                        continue;
                    }
                    let lane = self.get_lane(lane_id);
                    out.push(AA2dTransactionId::new(
                        lane.seq_id,
                        lane.txs[tx_pos as usize].nonce,
                    ));
                }
                BEST_TAG_LIVE_REGULAR => {
                    let live = self.live_overrides.as_deref().unwrap();
                    let (id, sub_id, _) = live.live_regular_entries[e.slot_idx() as usize];
                    if live
                        .by_id
                        .get(&id)
                        .is_some_and(|t| t.submission_id == sub_id)
                    {
                        out.push(id);
                    }
                }
                _ => {}
            }
        }
        out
    }
}

impl Iterator for BestAA2dTransactions {
    type Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(rx) = &self.live_receiver
                && rx.has_pending()
            {
                self.add_new_transactions();
            }

            let Some(top) = self.heap.peek() else {
                self.drain_unpayable_on_empty();
                return None;
            };

            match top.tag() {
                BEST_TAG_SNAPSHOT_REGULAR => {
                    let lane_id = top.lane_id();
                    let tx_pos = top.tx_pos();

                    // Untouched snapshot lanes stay on the fast replace_top path even after live
                    // updates have arrived for other lanes.
                    if !self.is_lane_live_touched(lane_id) {
                        if self.is_lane_invalid_fast(lane_id) {
                            self.heap.pop();
                            self.remaining_hint = self.remaining_hint.saturating_sub(1);
                            if self.live_receiver.is_some() {
                                self.popped_log.push((lane_id, tx_pos));
                            }
                            continue;
                        }

                        let lane = self.get_lane(lane_id);
                        if !self.invalid_seqs.is_empty() && self.invalid_seqs.contains(&lane.seq_id)
                        {
                            self.set_invalid_lane(lane_id);
                            self.heap.pop();
                            self.remaining_hint = self.remaining_hint.saturating_sub(1);
                            if self.live_receiver.is_some() {
                                self.popped_log.push((lane_id, tx_pos));
                            }
                            continue;
                        }

                        let cur_tx = &lane.txs[tx_pos as usize];
                        let tx_arc = Arc::clone(&cur_tx.transaction);
                        let cur_nonce = cur_tx.nonce;

                        let next_pos = tx_pos + 1;
                        let unlock = cur_nonce.checked_add(1).and_then(|next_nonce| {
                            let next_tx = lane.txs.get(next_pos as usize)?;
                            if next_tx.nonce != next_nonce {
                                return None;
                            }
                            let prio = if !next_tx.fee.is_wide() {
                                next_tx.fee.priority_u64_fast(self.base_fee)
                            } else {
                                next_tx.fee.priority_u64_exact(
                                    &next_tx.transaction.transaction,
                                    self.base_fee,
                                )
                            };
                            Some((prio, next_tx.submission_id))
                        });

                        match unlock {
                            Some((Some(prio), next_sub_id)) => {
                                self.heap.replace_top(BestHeapEntry::snapshot_regular(
                                    prio,
                                    next_sub_id,
                                    lane_id,
                                    next_pos,
                                ));
                            }
                            Some((None, next_sub_id)) => {
                                self.heap.pop();
                                self.unpayable_lanes.push((lane_id, next_pos, next_sub_id));
                            }
                            None => {
                                self.heap.pop();
                            }
                        }

                        self.remaining_hint = self.remaining_hint.saturating_sub(1);
                        if self.live_receiver.is_some() {
                            self.popped_log.push((lane_id, tx_pos));
                            self.last_priority = Some(Priority::Value(top.priority));
                        }
                        self.last_yielded_regular = Some((Arc::as_ptr(&tx_arc) as usize, lane_id));
                        return Some(tx_arc);
                    }

                    // Live-touched snapshot lane: coordinate with popped_snapshot and live.by_id.
                    self.heap.pop();
                    let newly_popped = self
                        .live_overrides
                        .as_deref_mut()
                        .unwrap()
                        .popped_snapshot
                        .insert((lane_id, tx_pos));
                    if !newly_popped {
                        continue;
                    }
                    self.remaining_hint = self.remaining_hint.saturating_sub(1);
                    let seq_id = self.get_lane(lane_id).seq_id;
                    if self.is_lane_invalid_fast(lane_id)
                        || (!self.invalid_seqs.is_empty() && self.invalid_seqs.contains(&seq_id))
                    {
                        continue;
                    }
                    let (tx_arc, cur_nonce) = {
                        let cur = &self.get_lane(lane_id).txs[tx_pos as usize];
                        (Arc::clone(&cur.transaction), cur.nonce)
                    };
                    if let Some(next_nonce) = cur_nonce.checked_add(1) {
                        self.unlock_next_with_live(
                            AA2dTransactionId::new(seq_id, next_nonce),
                            Some(lane_id),
                            Some(tx_pos + 1),
                        );
                    }
                    if self.live_receiver.is_some() {
                        self.last_priority = Some(Priority::Value(top.priority));
                    }
                    self.last_yielded_regular = Some((Arc::as_ptr(&tx_arc) as usize, lane_id));
                    return Some(tx_arc);
                }
                BEST_TAG_SNAPSHOT_EXPIRING => {
                    self.heap.pop();
                    let tx_arc = Arc::clone(self.get_expiring_tx(top.slot_idx()));
                    self.remaining_hint = self.remaining_hint.saturating_sub(1);
                    if self.live_receiver.is_some() {
                        self.last_priority = Some(Priority::Value(top.priority));
                    }
                    self.last_yielded_regular = None;
                    return Some(tx_arc);
                }
                BEST_TAG_LIVE_EXPIRING => {
                    self.heap.pop();
                    let Some(tx) = self
                        .live_overrides
                        .as_deref_mut()
                        .unwrap()
                        .live_expiring_txs[top.slot_idx() as usize]
                        .take()
                    else {
                        continue;
                    };
                    self.remaining_hint = self.remaining_hint.saturating_sub(1);
                    if self.live_receiver.is_some() {
                        self.last_priority = Some(Priority::Value(top.priority));
                    }
                    self.last_yielded_regular = None;
                    return Some(tx);
                }
                BEST_TAG_LIVE_REGULAR => {
                    self.heap.pop();
                    let live_idx = top.slot_idx() as usize;
                    let (id, entry_sub_id, snap_lid_raw) =
                        self.live_overrides.as_deref().unwrap().live_regular_entries[live_idx];
                    let Some(live_tx) = ({
                        let live = self.live_overrides.as_deref_mut().unwrap();
                        if live
                            .by_id
                            .get(&id)
                            .is_some_and(|t| t.submission_id == entry_sub_id)
                        {
                            live.by_id.remove(&id)
                        } else {
                            None
                        }
                    }) else {
                        continue;
                    };
                    self.remaining_hint = self.remaining_hint.saturating_sub(1);
                    let snap_lane_id = (snap_lid_raw != NONE_U32).then_some(snap_lid_raw);
                    let is_invalid = (!self.invalid_seqs.is_empty()
                        && self.invalid_seqs.contains(&id.seq_id))
                        || snap_lane_id.is_some_and(|lid| self.is_lane_invalid_fast(lid));
                    if is_invalid {
                        continue;
                    }
                    if let Some(next_nonce) = id.nonce.checked_add(1) {
                        self.unlock_next_with_live(
                            AA2dTransactionId::new(id.seq_id, next_nonce),
                            snap_lane_id,
                            None,
                        );
                    }
                    if self.live_receiver.is_some() {
                        self.last_priority = Some(Priority::Value(top.priority));
                    }
                    self.last_yielded_regular =
                        snap_lane_id.map(|lid| (Arc::as_ptr(&live_tx.transaction) as usize, lid));
                    return Some(live_tx.transaction);
                }
                _ => unreachable!(),
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining_hint))
    }
}

impl BestTransactions for BestAA2dTransactions {
    fn mark_invalid(&mut self, transaction: &Self::Item, _kind: InvalidPoolTransactionError) {
        // Skip invalidation for expiring nonce transactions - they are independent
        // and should not block other expiring nonce txs from the same sender
        if transaction.transaction.is_expiring_nonce() {
            return;
        }
        if let Some((last_ptr, lane_id)) = self.last_yielded_regular
            && last_ptr == Arc::as_ptr(transaction) as usize
        {
            self.set_invalid_lane(lane_id);
            if self.live_overrides.is_some() {
                self.invalid_seqs
                    .insert(transaction.transaction.lane_transaction_id().seq_id);
            }
            return;
        }
        let seq_id = transaction.transaction.lane_transaction_id().seq_id;
        self.invalid_seqs.insert(seq_id);
        if let Some(live) = self.live_overrides.as_deref()
            && let Some(map) = &live.seq_to_lane
            && let Some(&lid) = map.get(&seq_id)
        {
            self.set_invalid_lane(lid);
        }
    }

    fn no_updates(&mut self) {
        self.live_receiver.take();
        self.last_priority.take();
        self.popped_log.clear();
    }

    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

/// Key for identifying a unique sender sequence in 2D nonce system.
///
/// This combines the sender address with its nonce key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct AASequenceId {
    /// The sender address.
    pub address: Address,
    /// The nonce key for 2D nonce transactions.
    pub nonce_key: U256,
}

impl AASequenceId {
    /// Creates a new instance with the address and nonce key.
    pub const fn new(address: Address, nonce_key: U256) -> Self {
        Self { address, nonce_key }
    }
}

/// Unique identifier for an AA transaction.
///
/// Identified by its sender, nonce key and nonce for that nonce key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct AA2dTransactionId {
    /// Uniquely identifies the accounts nonce key sequence
    pub(crate) seq_id: AASequenceId,
    /// The nonce in that sequence
    pub(crate) nonce: u64,
}

impl AA2dTransactionId {
    /// Creates a new identifier.
    pub(crate) const fn new(seq_id: AASequenceId, nonce: u64) -> Self {
        Self { seq_id, nonce }
    }

    /// Returns the next transaction in the sequence.
    #[cfg(test)]
    pub(crate) fn unlocks(&self) -> Self {
        Self::new(self.seq_id, self.nonce.saturating_add(1))
    }

    /// Returns the nonce key sequence of this transaction.
    pub fn seq_id(&self) -> &AASequenceId {
        &self.seq_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{TxBuilder, sponsor, wrap_valid_tx};
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Address, B256, Bytes, Signature, U256};
    use alloy_signer_local::PrivateKeySigner;
    use evm2::evm::AccountInfo;
    use reth_primitives_traits::Recovered;
    use reth_transaction_pool::PoolTransaction;
    use reth_trie_common::bundle_state::{AccountStatus, StorageSlot};
    use std::collections::HashSet;
    use tempo_chainspec::{hardfork::TempoHardfork, spec::TEMPO_T1_BASE_FEE};
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::{TempoTransaction, tempo_transaction::Call},
    };

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn insert_pending(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Create a transaction with nonce_key=1, nonce=0 (should be pending)
        let tx = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Add the transaction to the pool
        let result = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);

        // Should be added as pending
        assert!(result.is_ok(), "Transaction should be added successfully");
        let added = result.unwrap();
        assert!(
            matches!(added, AddedTransaction::Pending(_)),
            "Transaction should be pending, got: {added:?}"
        );

        // Verify pool state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Should have 1 pending transaction");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn insert_with_nonce_gap_then_fill(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Step 1: Insert transaction with nonce=1 (creates a gap, should be queued)
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let tx1_hash = *valid_tx1.hash();

        let result1 = pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1);

        // Should be queued due to nonce gap
        assert!(
            result1.is_ok(),
            "Transaction 1 should be added successfully"
        );
        let added1 = result1.unwrap();
        assert!(
            matches!(
                added1,
                AddedTransaction::Parked {
                    subpool: SubPool::Queued,
                    ..
                }
            ),
            "Transaction 1 should be queued due to nonce gap, got: {added1:?}"
        );

        // Verify pool state after first insert
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 0, "Should have 0 pending transactions");
        assert_eq!(queued_count, 1, "Should have 1 queued transaction");

        // Verify tx1 is NOT in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx1_id = AA2dTransactionId::new(seq_id, 1);
        assert!(
            !pool.test_has_indep(&tx1_id.seq_id),
            "Transaction 1 should not be in independent set yet"
        );

        pool.assert_invariants();

        // Step 2: Insert transaction with nonce=0 (fills the gap)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let tx0_hash = *valid_tx0.hash();

        let result0 = pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1);

        // Should be pending and promote tx1
        assert!(
            result0.is_ok(),
            "Transaction 0 should be added successfully"
        );
        let added0 = result0.unwrap();

        // Verify it's pending and promoted tx1
        match added0 {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(pending.transaction.hash(), &tx0_hash, "Should be tx0");
                assert_eq!(
                    pending.promoted.len(),
                    1,
                    "Should have promoted 1 transaction"
                );
                assert_eq!(
                    pending.promoted[0].hash(),
                    &tx1_hash,
                    "Should have promoted tx1"
                );
            }
            _ => panic!("Transaction 0 should be pending, got: {added0:?}"),
        }

        // Verify pool state after filling the gap
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 2, "Should have 2 pending transactions");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        // Verify both transactions are now pending
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.test_get_regular(&tx0_id).unwrap().is_pending,
            "Transaction 0 should be pending"
        );
        assert!(
            pool.test_get_regular(&tx1_id).unwrap().is_pending,
            "Transaction 1 should be pending after promotion"
        );

        // Verify tx0 (at on-chain nonce) is in independent set
        assert!(
            pool.test_has_indep(&tx0_id.seq_id),
            "Transaction 0 should be in independent set (at on-chain nonce)"
        );

        // Verify the independent transaction for this sequence is tx0, not tx1
        let independent_tx = pool.test_get_indep(&seq_id).unwrap();
        assert_eq!(
            independent_tx.hash(),
            &tx0_hash,
            "Independent transaction should be tx0, not tx1"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn replace_pending_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Step 1: Insert initial pending transaction with lower gas price
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx_low = wrap_valid_tx(tx_low, TransactionOrigin::Local);
        let tx_low_hash = *valid_tx_low.hash();

        let result_low = pool.add_transaction(Arc::new(valid_tx_low), 0, TempoHardfork::T1);

        // Should be pending (at on-chain nonce)
        assert!(
            result_low.is_ok(),
            "Initial transaction should be added successfully"
        );
        let added_low = result_low.unwrap();
        assert!(
            matches!(added_low, AddedTransaction::Pending(_)),
            "Initial transaction should be pending"
        );

        // Verify initial state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Should have 1 pending transaction");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        // Verify tx_low is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.test_has_indep(&tx_id.seq_id),
            "Initial transaction should be in independent set"
        );

        // Verify the transaction in independent set is tx_low
        let independent_tx = pool.test_get_indep(&tx_id.seq_id).unwrap();
        assert_eq!(
            independent_tx.hash(),
            &tx_low_hash,
            "Independent set should contain tx_low"
        );

        pool.assert_invariants();

        // Step 2: Replace with higher gas price transaction
        // Price bump needs to be at least 10% higher (default price bump config)
        let tx_high = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_200_000_000)
            .max_fee(2_400_000_000)
            .build();
        let valid_tx_high = wrap_valid_tx(tx_high, TransactionOrigin::Local);
        let tx_high_hash = *valid_tx_high.hash();

        let result_high = pool.add_transaction(Arc::new(valid_tx_high), 0, TempoHardfork::T1);

        // Should successfully replace
        assert!(
            result_high.is_ok(),
            "Replacement transaction should be added successfully"
        );
        let added_high = result_high.unwrap();

        // Verify it's pending and replaced the old transaction
        match added_high {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(
                    pending.transaction.hash(),
                    &tx_high_hash,
                    "Should be tx_high"
                );
                assert!(
                    pending.replaced.is_some(),
                    "Should have replaced a transaction"
                );
                assert_eq!(
                    pending.replaced.as_ref().unwrap().hash(),
                    &tx_low_hash,
                    "Should have replaced tx_low"
                );
            }
            _ => panic!("Replacement transaction should be pending, got: {added_high:?}"),
        }

        // Verify pool state - still 1 pending, 0 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 1,
            "Should still have 1 pending transaction after replacement"
        );
        assert_eq!(queued_count, 0, "Should still have 0 queued transactions");

        // Verify old transaction is no longer in the pool
        assert!(
            !pool.contains(&tx_low_hash),
            "Old transaction should be removed from pool"
        );

        // Verify new transaction is in the pool
        assert!(
            pool.contains(&tx_high_hash),
            "New transaction should be in pool"
        );

        // Verify independent set is updated with new transaction
        assert!(
            pool.test_has_indep(&tx_id.seq_id),
            "Transaction ID should still be in independent set"
        );

        let independent_tx_after = pool.test_get_indep(&tx_id.seq_id).unwrap();
        assert_eq!(
            independent_tx_after.hash(),
            &tx_high_hash,
            "Independent set should now contain tx_high (not tx_low)"
        );

        // Verify the transaction in by_id is the new one
        let tx_in_pool = pool.test_get_regular(&tx_id).unwrap();
        assert_eq!(
            tx_in_pool.transaction.hash(),
            &tx_high_hash,
            "Transaction in by_id should be tx_high"
        );
        assert!(tx_in_pool.is_pending, "Transaction should be pending");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn on_chain_nonce_update_with_gaps(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Insert transactions with nonces: 0, 1, 3, 4, 6
        // Expected initial state:
        // - 0, 1: pending (consecutive from on-chain nonce 0)
        // - 3, 4, 6: queued (gaps at nonce 2 and 5)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx6 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(6).build();

        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let valid_tx3 = wrap_valid_tx(tx3, TransactionOrigin::Local);
        let valid_tx4 = wrap_valid_tx(tx4, TransactionOrigin::Local);
        let valid_tx6 = wrap_valid_tx(tx6, TransactionOrigin::Local);

        let tx0_hash = *valid_tx0.hash();
        let tx1_hash = *valid_tx1.hash();
        let tx3_hash = *valid_tx3.hash();
        let tx4_hash = *valid_tx4.hash();
        let tx6_hash = *valid_tx6.hash();

        // Add all transactions
        pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx3), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx4), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx6), 0, TempoHardfork::T1)
            .unwrap();

        // Verify initial state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 2,
            "Should have 2 pending transactions (0, 1)"
        );
        assert_eq!(
            queued_count, 3,
            "Should have 3 queued transactions (3, 4, 6)"
        );

        // Verify tx0 is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.test_has_indep(&tx0_id.seq_id),
            "Transaction 0 should be in independent set"
        );

        pool.assert_invariants();

        // Step 1: Simulate mining block with nonces 0 and 1
        // New on-chain nonce becomes 2
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 2u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Verify mined transactions
        assert_eq!(mined.len(), 2, "Should have mined 2 transactions (0, 1)");
        let mined_hashes: HashSet<_> = mined.iter().map(|tx| tx.hash()).collect();
        assert!(
            mined_hashes.contains(&&tx0_hash),
            "Transaction 0 should be mined"
        );
        assert!(
            mined_hashes.contains(&&tx1_hash),
            "Transaction 1 should be mined"
        );

        // No transactions should be promoted (there's a gap at nonce 2)
        assert_eq!(
            promoted.len(),
            0,
            "No transactions should be promoted (gap at nonce 2)"
        );

        // Verify pool state after mining
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 0,
            "Should have 0 pending transactions (gap at nonce 2)"
        );
        assert_eq!(
            queued_count, 3,
            "Should have 3 queued transactions (3, 4, 6)"
        );

        // Verify mined transactions are removed
        assert!(!pool.contains(&tx0_hash), "Transaction 0 should be removed");
        assert!(!pool.contains(&tx1_hash), "Transaction 1 should be removed");

        // Verify remaining transactions are still in pool
        assert!(pool.contains(&tx3_hash), "Transaction 3 should remain");
        assert!(pool.contains(&tx4_hash), "Transaction 4 should remain");
        assert!(pool.contains(&tx6_hash), "Transaction 6 should remain");

        // Verify all remaining transactions are queued (not pending)
        let tx3_id = AA2dTransactionId::new(seq_id, 3);
        let tx4_id = AA2dTransactionId::new(seq_id, 4);
        let tx6_id = AA2dTransactionId::new(seq_id, 6);

        assert!(
            !pool.test_get_regular(&tx3_id).unwrap().is_pending,
            "Transaction 3 should be queued (gap at nonce 2)"
        );
        assert!(
            !pool.test_get_regular(&tx4_id).unwrap().is_pending,
            "Transaction 4 should be queued"
        );
        assert!(
            !pool.test_get_regular(&tx6_id).unwrap().is_pending,
            "Transaction 6 should be queued"
        );

        // Verify independent set is empty (no transaction at on-chain nonce)
        assert!(
            (pool.test_indep_len() == 0),
            "Independent set should be empty (gap at on-chain nonce 2)"
        );

        pool.assert_invariants();

        // Step 2: Simulate mining block with nonce 2
        // New on-chain nonce becomes 3
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // No transactions should be mined (nonce 2 was never in pool)
        assert_eq!(
            mined.len(),
            0,
            "No transactions should be mined (nonce 2 was never in pool)"
        );

        // Transactions 3 and 4 should be promoted
        assert_eq!(promoted.len(), 2, "Transactions 3 and 4 should be promoted");
        let promoted_hashes: HashSet<_> = promoted.iter().map(|tx| tx.hash()).collect();
        assert!(
            promoted_hashes.contains(&&tx3_hash),
            "Transaction 3 should be promoted"
        );
        assert!(
            promoted_hashes.contains(&&tx4_hash),
            "Transaction 4 should be promoted"
        );

        // Verify pool state after second update
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 2,
            "Should have 2 pending transactions (3, 4)"
        );
        assert_eq!(queued_count, 1, "Should have 1 queued transaction (6)");

        // Verify transactions 3 and 4 are now pending
        assert!(
            pool.test_get_regular(&tx3_id).unwrap().is_pending,
            "Transaction 3 should be pending"
        );
        assert!(
            pool.test_get_regular(&tx4_id).unwrap().is_pending,
            "Transaction 4 should be pending"
        );

        // Verify transaction 6 is still queued
        assert!(
            !pool.test_get_regular(&tx6_id).unwrap().is_pending,
            "Transaction 6 should still be queued (gap at nonce 5)"
        );

        // Verify transaction 3 is the independent transaction (at on-chain nonce)
        assert!(
            pool.test_has_indep(&tx3_id.seq_id),
            "Transaction 3 should be in independent set (at on-chain nonce 3)"
        );

        // Verify the independent transaction is tx3 specifically, not tx4 or tx6
        let independent_tx = pool.test_get_indep(&seq_id).unwrap();
        assert_eq!(
            independent_tx.hash(),
            &tx3_hash,
            "Independent transaction should be tx3 (nonce 3), not tx4 or tx6"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reject_outdated_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Create a transaction with nonce 3 (outdated)
        let tx = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Try to insert it and specify the on-chain nonce 5, making it outdated
        let result = pool.add_transaction(Arc::new(valid_tx), 5, TempoHardfork::T1);

        // Should fail with nonce error
        assert!(result.is_err(), "Should reject outdated transaction");

        let err = result.unwrap_err();
        assert!(
            matches!(
                err.kind,
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent { tx: 3, state: 5 }
                ))
            ),
            "Should fail with NonceNotConsistent error, got: {:?}",
            err.kind
        );

        // Pool should remain empty
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 0, "Pool should be empty");
        assert_eq!(queued_count, 0, "Pool should be empty");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn replace_with_insufficient_price_bump(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender
        let sender = Address::random();

        // Insert initial transaction
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx_low = wrap_valid_tx(tx_low, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx_low), 0, TempoHardfork::T1)
            .unwrap();

        // Try to replace with only 5% price bump (default requires 10%)
        let tx_insufficient = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_050_000_000)
            .max_fee(2_100_000_000)
            .build();
        let valid_tx_insufficient = wrap_valid_tx(tx_insufficient, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx_insufficient), 0, TempoHardfork::T1);

        // Should fail with ReplacementUnderpriced
        assert!(
            result.is_err(),
            "Should reject replacement with insufficient price bump"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::ReplacementUnderpriced),
            "Should fail with ReplacementUnderpriced, got: {:?}",
            err.kind
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn fill_gap_in_middle(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        let sender = Address::random();

        // Insert transactions: 0, 1, 3, 4 (gap at 2)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: 0, 1 pending | 3, 4 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 2, "Should have 2 pending (0, 1)");
        assert_eq!(queued_count, 2, "Should have 2 queued (3, 4)");

        // Fill the gap with nonce 2
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should successfully add tx2");

        // Verify tx3 and tx4 were promoted
        match result.unwrap() {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(pending.promoted.len(), 2, "Should promote tx3 and tx4");
            }
            _ => panic!("tx2 should be added as pending"),
        }

        // Verify all transactions are now pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 5, "All 5 transactions should be pending");
        assert_eq!(queued_count, 0, "No transactions should be queued");

        // Verify tx0 is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.test_has_indep(&tx0_id.seq_id),
            "tx0 should be in independent set"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn remove_pending_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        let sender = Address::random();

        // Insert consecutive transactions: 0, 1, 2
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();

        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        let tx1_hash = *valid_tx1.hash();

        pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        // All should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 3, "All 3 should be pending");
        assert_eq!(queued_count, 0, "None should be queued");

        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx1_id = AA2dTransactionId::new(seq_id, 1);
        let tx2_id = AA2dTransactionId::new(seq_id, 2);

        // Verify tx2 is pending before removal
        assert!(
            pool.test_get_regular(&tx2_id).unwrap().is_pending,
            "tx2 should be pending before removal"
        );

        // Remove tx1 (creates a gap)
        let removed = pool.remove_transactions([&tx1_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove tx1");

        // Verify tx1 is removed from pool
        assert!(
            !pool.test_get_regular(&tx1_id).is_some(),
            "tx1 should be removed"
        );
        assert!(!pool.contains(&tx1_hash), "tx1 should be removed");

        // Verify tx0 and tx2 remain
        assert_eq!(
            pool.test_regular_len(),
            2,
            "Should have 2 transactions left"
        );

        // Verify tx2 is now demoted to queued since tx1 removal creates a gap
        assert!(
            !pool.test_get_regular(&tx2_id).unwrap().is_pending,
            "tx2 should be demoted to queued after tx1 removal creates a gap"
        );

        // Verify counts: tx0 is pending, tx2 is queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Only tx0 should be pending");
        assert_eq!(queued_count, 1, "tx2 should be queued");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO, U256::random())]
    #[test_case::test_case(U256::random(), U256::ZERO)]
    #[test_case::test_case(U256::random(), U256::random())]
    fn multiple_senders_independent_set(nonce_key_a: U256, nonce_key_b: U256) {
        let mut pool = AA2dPool::default();

        // Set up two senders with different nonce keys
        let sender_a = Address::random();
        let sender_b = Address::random();

        // Insert transactions for both senders
        // Sender A: [0, 1]
        let tx_a0 = TxBuilder::aa(sender_a).nonce_key(nonce_key_a).build();
        let tx_a1 = TxBuilder::aa(sender_a)
            .nonce_key(nonce_key_a)
            .nonce(1)
            .build();

        // Sender B: [0, 1]
        let tx_b0 = TxBuilder::aa(sender_b).nonce_key(nonce_key_b).build();
        let tx_b1 = TxBuilder::aa(sender_b)
            .nonce_key(nonce_key_b)
            .nonce(1)
            .build();

        let valid_tx_a0 = wrap_valid_tx(tx_a0, TransactionOrigin::Local);
        let valid_tx_a1 = wrap_valid_tx(tx_a1, TransactionOrigin::Local);
        let valid_tx_b0 = wrap_valid_tx(tx_b0, TransactionOrigin::Local);
        let valid_tx_b1 = wrap_valid_tx(tx_b1, TransactionOrigin::Local);

        let tx_a0_hash = *valid_tx_a0.hash();

        pool.add_transaction(Arc::new(valid_tx_a0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_a1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_b0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_b1), 0, TempoHardfork::T1)
            .unwrap();

        // Both senders' tx0 should be in independent set
        let sender_a_id = AASequenceId::new(sender_a, nonce_key_a);
        let sender_b_id = AASequenceId::new(sender_b, nonce_key_b);
        let tx_a0_id = AA2dTransactionId::new(sender_a_id, 0);
        let tx_b0_id = AA2dTransactionId::new(sender_b_id, 0);

        assert_eq!(
            pool.test_indep_len(),
            2,
            "Should have 2 independent transactions"
        );
        assert!(
            pool.test_has_indep(&tx_a0_id.seq_id),
            "Sender A's tx0 should be independent"
        );
        assert!(
            pool.test_has_indep(&tx_b0_id.seq_id),
            "Sender B's tx0 should be independent"
        );

        // All 4 transactions should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 4, "All 4 transactions should be pending");
        assert_eq!(queued_count, 0, "No transactions should be queued");

        // Simulate mining sender A's tx0
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(sender_a_id, 1u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Only sender A's tx0 should be mined
        assert_eq!(mined.len(), 1, "Only sender A's tx0 should be mined");
        assert_eq!(mined[0].hash(), &tx_a0_hash, "Should mine tx_a0");

        // No transactions should be promoted (tx_a1 was already pending)
        assert_eq!(
            promoted.len(),
            0,
            "No transactions should be promoted (tx_a1 was already pending)"
        );

        // Verify independent set now has A's tx1 and B's tx0
        let tx_a1_id = AA2dTransactionId::new(sender_a_id, 1);
        assert_eq!(
            pool.test_indep_len(),
            2,
            "Should still have 2 independent transactions"
        );
        assert!(
            pool.test_has_indep(&tx_a1_id.seq_id),
            "Sender A's tx1 should now be independent"
        );
        assert!(
            pool.test_has_indep(&tx_b0_id.seq_id),
            "Sender B's tx0 should still be independent"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn concurrent_replacements_same_nonce(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert initial transaction at nonce 0 with gas prices 1_000_000_000, 2_000_000_000
        let tx0 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let tx0_hash = *tx0.hash();
        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1);
        assert!(result.is_ok());
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);

        // Try to replace with slightly higher gas (1_050_000_000, 2_100_000_000 = ~5% bump) - should fail (< 10% bump)
        let tx0_replacement1 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_050_000_000)
            .max_fee(2_100_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx0_replacement1, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1);
        assert!(result.is_err(), "Should reject insufficient price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);
        assert!(
            pool.contains(&tx0_hash),
            "Original tx should still be present"
        );

        // Replace with sufficient bump (1_100_000_000, 2_200_000_000 = 10% bump)
        let tx0_replacement2 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let tx0_replacement2_hash = *tx0_replacement2.hash();
        let valid_tx2 = wrap_valid_tx(tx0_replacement2, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should accept 10% price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1, "Pool size should remain 1");
        assert!(!pool.contains(&tx0_hash), "Old tx should be removed");
        assert!(
            pool.contains(&tx0_replacement2_hash),
            "New tx should be present"
        );

        // Try to replace with even higher gas (1_500_000_000, 3_000_000_000 = ~36% bump over original)
        let tx0_replacement3 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_500_000_000)
            .max_fee(3_000_000_000)
            .build();
        let tx0_replacement3_hash = *tx0_replacement3.hash();
        let valid_tx3 = wrap_valid_tx(tx0_replacement3, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx3), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should accept higher price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);
        assert!(
            !pool.contains(&tx0_replacement2_hash),
            "Previous tx should be removed"
        );
        assert!(
            pool.contains(&tx0_replacement3_hash),
            "Highest priority tx should win"
        );

        // Verify independent set has the final replacement
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(pool.test_has_indep(&tx0_id.seq_id));

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn long_gap_chain(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert transactions with large gaps: [0, 5, 10, 15]
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx10 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(10).build();
        let tx15 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(15).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx10, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx15, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 4);

        // Only tx0 should be pending, rest should be queued
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(pool.test_get_regular(&tx0_id).unwrap().is_pending);
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 5))
                .unwrap()
                .is_pending
        );
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 10))
                .unwrap()
                .is_pending
        );
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending
        );
        assert_eq!(pool.test_indep_len(), 1);

        // Fill gap [1,2,3,4]
        for nonce in 1..=4 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 8);

        // Now [0,1,2,3,4,5] should be pending
        for nonce in 0..=5 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.test_get_regular(&id).unwrap().is_pending,
                "Nonce {nonce} should be pending"
            );
        }
        // [10, 15] should still be queued
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 10))
                .unwrap()
                .is_pending
        );
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending
        );

        // Fill gap [6,7,8,9]
        for nonce in 6..=9 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 12);

        // Now [0..=10] should be pending
        for nonce in 0..=10 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.test_get_regular(&id).unwrap().is_pending,
                "Nonce {nonce} should be pending"
            );
        }
        // Only [15] should be queued
        assert!(
            !pool
                .test_get_regular(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending
        );

        // Fill final gap [11,12,13,14]
        for nonce in 11..=14 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 16);

        // All should be pending now
        for nonce in 0..=15 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.test_get_regular(&id).unwrap().is_pending,
                "Nonce {nonce} should be pending"
            );
        }

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn remove_from_middle_of_chain(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert continuous sequence [0,1,2,3,4]
        for nonce in 0..=4 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 5);

        // All should be pending
        for nonce in 0..=4 {
            assert!(
                pool.test_get_regular(&AA2dTransactionId::new(seq_id, nonce))
                    .unwrap()
                    .is_pending
            );
        }

        // Remove nonce 2 from the middle
        let tx2_id = AA2dTransactionId::new(seq_id, 2);
        let tx2_hash = *pool.test_get_regular(&tx2_id).unwrap().transaction.hash();
        let removed = pool.remove_transactions([&tx2_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove transaction");

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 4);

        // Transaction 2 should be gone
        assert!(!pool.test_get_regular(&tx2_id).is_some());

        // Note: Current implementation doesn't automatically re-scan after removal
        // So we verify that the removal succeeded but don't expect automatic gap detection
        // Transactions [0,1,3,4] remain in their current state

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn independent_set_after_multiple_promotions(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Start with gaps: insert [0, 2, 4]
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Only tx0 should be in independent set
        assert_eq!(pool.test_indep_len(), 1);
        assert!(pool.test_has_indep(&seq_id));

        // Verify initial state: tx0 pending, tx2 and tx4 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1);
        assert_eq!(queued_count, 2);

        // Fill first gap: insert [1]
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now [0, 1, 2] should be pending, tx4 still queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 3);
        assert_eq!(queued_count, 1);

        // Still only tx0 in independent set
        assert_eq!(pool.test_indep_len(), 1);
        assert!(pool.test_has_indep(&seq_id));

        // Fill second gap: insert [3]
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now all [0,1,2,3,4] should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 5);
        assert_eq!(queued_count, 0);

        // Simulate mining [0,1]
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 2u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined [0,1], no promotions (already pending)
        assert_eq!(mined.len(), 2);
        assert_eq!(promoted.len(), 0);

        // Now tx2 should be in independent set
        assert_eq!(pool.test_indep_len(), 1);
        assert!(pool.test_has_indep(&seq_id));

        // Verify [2,3,4] remain in pool
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 3);

        pool.assert_invariants();
    }

    #[test]
    fn stress_test_many_senders() {
        let mut pool = AA2dPool::default();
        const NUM_SENDERS: usize = 100;
        const TXS_PER_SENDER: u64 = 5;

        // Create 100 senders, each with 5 transactions
        let mut senders = Vec::new();
        for i in 0..NUM_SENDERS {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let nonce_key = U256::from(i);
            senders.push((sender, nonce_key));

            // Insert transactions [0,1,2,3,4] for each sender
            for nonce in 0..TXS_PER_SENDER {
                let tx = TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .build();
                pool.add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
            }
        }

        // Verify pool size
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count + queued_count,
            NUM_SENDERS * TXS_PER_SENDER as usize
        );

        // Each sender should have all transactions pending
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            for nonce in 0..TXS_PER_SENDER {
                let id = AA2dTransactionId::new(seq_id, nonce);
                assert!(pool.test_get_regular(&id).unwrap().is_pending);
            }
        }

        // Independent set should have exactly NUM_SENDERS transactions (one per sender at nonce 0)
        assert_eq!(pool.test_indep_len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx0_id = AA2dTransactionId::new(seq_id, 0);
            assert!(
                pool.test_has_indep(&tx0_id.seq_id),
                "Sender {sender:?} should have tx0 in independent set"
            );
        }

        // Simulate mining first transaction for each sender
        let mut on_chain_ids = HashMap::default();
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            on_chain_ids.insert(seq_id, 1u64);
        }

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined NUM_SENDERS transactions
        assert_eq!(mined.len(), NUM_SENDERS);
        // No promotions - transactions [1,2,3,4] were already pending
        assert_eq!(promoted.len(), 0);

        // Pool size should be reduced
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count + queued_count,
            NUM_SENDERS * (TXS_PER_SENDER - 1) as usize
        );

        // Independent set should still have NUM_SENDERS transactions (now at nonce 1)
        assert_eq!(pool.test_indep_len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx1_id = AA2dTransactionId::new(seq_id, 1);
            assert!(
                pool.test_has_indep(&tx1_id.seq_id),
                "Sender {sender:?} should have tx1 in independent set"
            );
        }

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn on_chain_nonce_update_to_queued_tx_with_gaps(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Start with gaps: insert [0, 3, 5]
        // This creates: tx0 (pending), tx3 (queued), tx5 (queued)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Only tx0 should be in independent set
        assert_eq!(pool.test_indep_len(), 1);
        assert!(pool.test_has_indep(&seq_id));

        // Verify initial state: tx0 pending, tx3 and tx5 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Only tx0 should be pending");
        assert_eq!(queued_count, 2, "tx3 and tx5 should be queued");

        // Fill gaps to get [0, 1, 2, 3, 5]
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now [0,1,2,3] should be pending, tx5 still queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 4, "Transactions [0,1,2,3] should be pending");
        assert_eq!(queued_count, 1, "tx5 should still be queued");

        // Still only tx0 in independent set (at on-chain nonce 0)
        assert_eq!(pool.test_indep_len(), 1);
        assert!(pool.test_has_indep(&seq_id));

        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);
        let (_promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined [0,1,2]
        assert_eq!(mined.len(), 3, "Should mine transactions [0,1,2]");

        // tx3 was already pending, so no promotions expected
        // After mining, tx3 should be in independent set
        assert_eq!(
            pool.test_indep_len(),
            1,
            "Should have one independent transaction"
        );
        let key = AA2dTransactionId::new(seq_id, 3);
        assert!(
            pool.test_has_indep(&key.seq_id),
            "tx3 should be in independent set"
        );

        // Verify remaining pool state
        let (_pending_count, _queued_count) = pool.pending_and_queued_txn_count();
        // Should have tx3 (pending at on-chain nonce) and tx5 (queued due to gap at 4)

        pool.assert_invariants();

        // Now insert tx4 to fill the gap between tx3 and tx5
        // This is where the original test failure occurred
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // After inserting tx4, we should have [3, 4, 5] all in the pool
        let (_pending_count_after, _queued_count_after) = pool.pending_and_queued_txn_count();
        pool.assert_invariants();
    }

    #[test]
    fn append_pooled_transaction_elements_respects_limit() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        // Add 3 transactions with consecutive nonces
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx0_hash = *tx0.hash();
        let tx0_len = tx0.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx1_hash = *tx1.hash();
        let tx1_len = tx1.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx2_hash = *tx2.hash();
        let tx2_len = tx2.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Test with no limit - should return all 3 transactions
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::None,
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(elements.len(), 3, "Should return all 3 transactions");
        assert_eq!(
            accumulated,
            tx0_len + tx1_len + tx2_len,
            "Should accumulate all sizes"
        );

        // Test with a soft limit - stops after exceeding (not at) the limit
        // A limit of tx0_len - 1 means we stop after tx0 is added (since tx0_len > limit)
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            1,
            "Should stop after first tx exceeds limit"
        );
        assert_eq!(accumulated, tx0_len, "Should accumulate first tx size");

        // Test with limit that allows exactly 2 transactions before exceeding
        // A limit of tx0_len + tx1_len - 1 means we stop after tx1 is added
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len + tx1_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            2,
            "Should stop after second tx exceeds limit"
        );
        assert_eq!(
            accumulated,
            tx0_len + tx1_len,
            "Should accumulate first two tx sizes"
        );

        // Test with pre-accumulated size that causes immediate stop after first tx
        let mut accumulated = tx0_len;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len + tx1_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            1,
            "Should return 1 transaction when pre-accumulated size causes early stop"
        );
        assert_eq!(
            accumulated,
            tx0_len + tx1_len,
            "Should add to pre-accumulated size"
        );
    }

    #[test]
    fn append_pooled_transaction_elements_skips_non_propagatable() {
        let mut pool = AA2dPool::default();
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .build();
        let tx_hash = *tx.hash();
        let mut tx = wrap_valid_tx(tx, TransactionOrigin::Local);
        tx.propagate = false;
        pool.add_transaction(Arc::new(tx), 0, TempoHardfork::T1)
            .unwrap();

        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx_hash],
            GetPooledTransactionLimit::None,
            &mut accumulated,
            &mut elements,
        );
        assert!(elements.is_empty());
        assert_eq!(accumulated, 0);
    }
    // ============================================
    // Helper function tests
    // ============================================

    #[test]
    fn test_2d_pool_helpers() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).build();
        let tx_hash = *tx.hash();

        assert!(!pool.contains(&tx_hash));
        assert!(pool.get(&tx_hash).is_none());

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert!(pool.contains(&tx_hash));
        let retrieved = pool.get(&tx_hash);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().hash(), &tx_hash);
    }

    #[test]
    fn test_pool_get_all() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).build();
        let tx1 = TxBuilder::aa(sender).nonce(1).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let fake_hash = alloy_primitives::B256::random();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes = [tx0_hash, tx1_hash, fake_hash];
        let results = pool.get_all(hashes.iter());

        assert_eq!(results.len(), 2); // Only the two real transactions
    }

    #[test]
    fn test_pool_senders_iter() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let senders: Vec<_> = pool.senders_iter().collect();
        assert_eq!(senders.len(), 2);
        assert!(senders.contains(&&sender1));
        assert!(senders.contains(&&sender2));
    }

    #[test]
    fn test_pool_pending_and_queued_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Pending: tx0, tx1, tx2 (consecutive nonces starting from on-chain nonce 0)
        let tx0 = TxBuilder::aa(sender).build();
        let tx1 = TxBuilder::aa(sender).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce(2).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let tx2_hash = *tx2.hash();

        // Queued: tx5, tx6, tx7 (gap after tx2)
        let tx5 = TxBuilder::aa(sender).nonce(5).build();
        let tx6 = TxBuilder::aa(sender).nonce(6).build();
        let tx7 = TxBuilder::aa(sender).nonce(7).build();
        let tx5_hash = *tx5.hash();
        let tx6_hash = *tx6.hash();
        let tx7_hash = *tx7.hash();

        for tx in [tx0, tx1, tx2, tx5, tx6, tx7] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let pending: Vec<_> = pool.pending_transactions().collect();
        assert_eq!(pending.len(), 3);
        let pending_hashes: HashSet<_> = pending.iter().map(|tx| *tx.hash()).collect();
        assert!(pending_hashes.contains(&tx0_hash));
        assert!(pending_hashes.contains(&tx1_hash));
        assert!(pending_hashes.contains(&tx2_hash));

        let queued: Vec<_> = pool.queued_transactions().collect();
        assert_eq!(queued.len(), 3);
        let queued_hashes: HashSet<_> = queued.iter().map(|tx| *tx.hash()).collect();
        assert!(queued_hashes.contains(&tx5_hash));
        assert!(queued_hashes.contains(&tx6_hash));
        assert!(queued_hashes.contains(&tx7_hash));
    }

    #[test]
    fn test_append_all_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let expiring_sender = Address::random();

        let tx0 = TxBuilder::aa(sender).build();
        let tx2 = TxBuilder::aa(sender).nonce(2).build();
        let expiring_tx = TxBuilder::aa(expiring_sender).nonce_key(U256::MAX).build();

        for tx in [tx0, tx2, expiring_tx] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let expected_pending: HashSet<_> =
            pool.pending_transactions().map(|tx| *tx.hash()).collect();
        let expected_queued: HashSet<_> = pool.queued_transactions().map(|tx| *tx.hash()).collect();

        let mut transactions = AllPoolTransactions::default();
        pool.append_all_transactions(&mut transactions);

        let pending_hashes: HashSet<_> = transactions.pending.iter().map(|tx| *tx.hash()).collect();
        let queued_hashes: HashSet<_> = transactions.queued.iter().map(|tx| *tx.hash()).collect();

        assert_eq!(pending_hashes, expected_pending);
        assert_eq!(queued_hashes, expected_queued);
    }

    #[test]
    fn test_append_all_transactions_by_sender() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let other_sender = Address::random();

        let pending_tx = TxBuilder::aa(sender).build();
        let queued_tx = TxBuilder::aa(sender).nonce(2).build();
        let expiring_tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let other_tx = TxBuilder::aa(other_sender).build();

        let pending_hash = *pending_tx.hash();
        let queued_hash = *queued_tx.hash();
        let expiring_hash = *expiring_tx.hash();

        for tx in [pending_tx, queued_tx, expiring_tx, other_tx] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut transactions = AllPoolTransactions::default();
        pool.append_all_transactions_by_sender(sender, &mut transactions);

        let pending_hashes: HashSet<_> = transactions.pending.iter().map(|tx| *tx.hash()).collect();
        let queued_hashes: HashSet<_> = transactions.queued.iter().map(|tx| *tx.hash()).collect();

        assert_eq!(pending_hashes, HashSet::from([pending_hash, expiring_hash]));
        assert_eq!(queued_hashes, HashSet::from([queued_hash]));
    }

    #[test]
    fn test_pool_get_transactions_by_sender_iter() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let sender1_txs: Vec<_> = pool.get_transactions_by_sender_iter(sender1).collect();
        assert_eq!(sender1_txs.len(), 1);
        assert_eq!(sender1_txs[0].sender(), sender1);

        let sender2_txs: Vec<_> = pool.get_transactions_by_sender_iter(sender2).collect();
        assert_eq!(sender2_txs.len(), 1);
        assert_eq!(sender2_txs[0].sender(), sender2);
    }

    #[test]
    fn test_pool_get_transactions_by_origin_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let local_txs: Vec<_> = pool
            .get_transactions_by_origin_iter(TransactionOrigin::Local)
            .collect();
        assert_eq!(local_txs.len(), 1);

        let external_txs: Vec<_> = pool
            .get_transactions_by_origin_iter(TransactionOrigin::External)
            .collect();
        assert_eq!(external_txs.len(), 1);
    }

    #[test]
    fn test_pool_get_pending_transactions_by_origin_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build(); // Queued due to gap

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let pending_local: Vec<_> = pool
            .get_pending_transactions_by_origin_iter(TransactionOrigin::Local)
            .collect();
        assert_eq!(pending_local.len(), 1); // Only tx0 is pending
    }

    #[test]
    fn test_pool_all_transaction_hashes_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes: Vec<_> = pool.all_transaction_hashes_iter().collect();
        assert_eq!(hashes.len(), 2);
        assert!(hashes.contains(&tx0_hash));
        assert!(hashes.contains(&tx1_hash));
    }

    #[test]
    fn test_pool_pooled_transactions_hashes_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes: Vec<_> = pool.pooled_transactions_hashes_iter().collect();
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn test_pool_pooled_transactions_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let txs: Vec<_> = pool.pooled_transactions_iter().collect();
        assert_eq!(txs.len(), 2);
    }

    // ============================================
    // BestAA2dTransactions tests
    // ============================================

    #[test]
    fn test_best_transactions_iterator() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        // Should iterate through pending transactions
        let first = best.next();
        assert!(first.is_some());

        let second = best.next();
        assert!(second.is_some());

        let third = best.next();
        assert!(third.is_none());
    }

    #[test]
    fn test_best_transactions_size_hint_counts_snapshot() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let expiring_sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let expiring_tx = TxBuilder::aa(expiring_sender).nonce_key(U256::MAX).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(expiring_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        assert_eq!(best.size_hint(), (0, Some(3)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(2)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(1)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(0)));
    }

    #[test]
    fn test_best_transactions_size_hint_ignores_unread_new_transactions() {
        let mut pool = AA2dPool::default();
        let snapshot_sender = Address::random();
        let incoming_sender = Address::random();

        let snapshot_tx = TxBuilder::aa(snapshot_sender).nonce_key(U256::ZERO).build();
        let incoming_tx = TxBuilder::aa(incoming_sender).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(snapshot_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let best = pool.best_transactions();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(incoming_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(best.size_hint(), (0, Some(1)));
    }

    #[test]
    fn test_best_transactions_mark_invalid() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        let first = best.next().unwrap();

        // Mark it invalid
        let error = reth_transaction_pool::error::InvalidPoolTransactionError::Consensus(
            InvalidTransactionError::TxTypeNotSupported,
        );
        best.mark_invalid(&first, error);

        // The sequence should be in the invalid set, so next tx from same sender should be skipped
        // But since we already consumed tx0, we'd get tx1 next - but the sequence is now invalid
    }

    #[test]
    fn test_best_transactions_expiring_nonce_independent() {
        // Expiring nonce transactions (nonce_key == U256::MAX) are always independent
        // and should not trigger unlock logic for dependent transactions
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add expiring nonce transaction
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        // Should return the transaction
        let first = best.next();
        assert!(first.is_some());

        // No more transactions
        assert!(best.next().is_none());
    }

    // ============================================
    // Remove transactions tests
    // ============================================

    #[test]
    fn test_remove_transactions_by_sender() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let removed = pool.remove_transactions_by_sender(sender1);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].sender(), sender1);

        // sender1's tx should be gone, sender2's should remain
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 1);

        pool.assert_invariants();
    }

    #[test]
    fn test_remove_transactions_and_descendants() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let tx0_hash = *tx0.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Remove tx0 and its descendants (tx1, tx2)
        let removed = pool.remove_transactions_and_descendants([&tx0_hash].into_iter());
        assert_eq!(removed.len(), 3);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 0);

        pool.assert_invariants();
    }

    // ============================================
    // AASequenceId and AA2dTransactionId tests
    // ============================================

    #[test]
    fn test_aa_sequence_id_equality() {
        let addr = Address::random();
        let nonce_key = U256::from(42);

        let id1 = AASequenceId::new(addr, nonce_key);
        let id2 = AASequenceId::new(addr, nonce_key);
        let id3 = AASequenceId::new(Address::random(), nonce_key);

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    #[test]
    fn test_aa2d_transaction_id_unlocks() {
        let addr = Address::random();
        let seq_id = AASequenceId::new(addr, U256::ZERO);
        let tx_id = AA2dTransactionId::new(seq_id, 5);

        let next_id = tx_id.unlocks();
        assert_eq!(next_id.seq_id, seq_id);
        assert_eq!(next_id.nonce, 6);
    }

    #[test]
    fn test_aa2d_transaction_id_ordering() {
        let addr = Address::random();
        let seq_id = AASequenceId::new(addr, U256::ZERO);

        let id1 = AA2dTransactionId::new(seq_id, 1);
        let id2 = AA2dTransactionId::new(seq_id, 2);

        assert!(id1 < id2);
    }

    // ============================================
    // Edge case tests
    // ============================================

    #[test]
    fn test_nonce_overflow_at_u64_max() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;

        let tx = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX)
            .build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx), u64::MAX, TempoHardfork::T1);
        assert!(result.is_ok());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1);
        assert_eq!(queued, 0);

        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx_id = AA2dTransactionId::new(seq_id, u64::MAX);
        let unlocked = tx_id.unlocks();
        assert_eq!(
            unlocked.nonce,
            u64::MAX,
            "saturating_add should not overflow"
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_nonce_near_max_with_gap() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;

        let tx_max = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX)
            .build();
        let tx_max_minus_1 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX - 1)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_max, TransactionOrigin::Local)),
            u64::MAX - 1,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx at u64::MAX should be queued (gap exists)");
        assert_eq!(queued, 1);

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_max_minus_1, TransactionOrigin::Local)),
            u64::MAX - 1,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2, "both should now be pending");
        assert_eq!(queued, 0);

        pool.assert_invariants();
    }

    #[test]
    fn test_empty_pool_operations() {
        let pool = AA2dPool::default();

        assert_eq!(pool.pending_and_queued_txn_count(), (0, 0));
        assert!(pool.get(&B256::random()).is_none());
        assert!(!pool.contains(&B256::random()));
        assert_eq!(pool.senders_iter().count(), 0);
        assert_eq!(pool.pending_transactions().count(), 0);
        assert_eq!(pool.queued_transactions().count(), 0);
        assert_eq!(pool.all_transaction_hashes_iter().count(), 0);
        assert_eq!(pool.pooled_transactions_hashes_iter().count(), 0);
        assert_eq!(pool.pooled_transactions_iter().count(), 0);

        let mut best = pool.best_transactions();
        assert!(best.next().is_none());
    }

    #[test]
    fn test_empty_pool_remove_operations() {
        let mut pool = AA2dPool::default();
        let random_hash = B256::random();
        let random_sender = Address::random();

        let removed = pool.remove_transactions([&random_hash].into_iter());
        assert!(removed.is_empty());

        let removed = pool.remove_transactions_by_sender(random_sender);
        assert!(removed.is_empty());

        let removed = pool.remove_transactions_and_descendants([&random_hash].into_iter());
        assert!(removed.is_empty());

        pool.assert_invariants();
    }

    #[test]
    fn test_empty_pool_on_nonce_changes() {
        let mut pool = AA2dPool::default();

        let mut changes = HashMap::default();
        changes.insert(AASequenceId::new(Address::random(), U256::ZERO), 5u64);

        let (promoted, mined) = pool.on_nonce_changes(changes);
        assert!(promoted.is_empty());
        assert!(mined.is_empty());

        pool.assert_invariants();
    }

    // ============================================
    // Error path tests
    // ============================================

    #[test]
    fn test_add_already_imported_transaction() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx_hash = *tx.hash();
        let valid_tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));

        pool.add_transaction(valid_tx.clone(), 0, TempoHardfork::T1)
            .unwrap();

        let result = pool.add_transaction(valid_tx, 0, TempoHardfork::T1);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::AlreadyImported),
            "Expected AlreadyImported, got {:?}",
            err.kind
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_add_outdated_nonce_transaction() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(5).build();
        let tx_hash = *tx.hash();
        let valid_tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));

        let result = pool.add_transaction(valid_tx, 10, TempoHardfork::T1);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx_hash);
        assert!(
            matches!(
                err.kind,
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent { tx: 5, state: 10 }
                ))
            ),
            "Expected NonceNotConsistent, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 0);
    }

    #[test]
    fn test_replacement_underpriced() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_001)
            .max_fee(2_000_000_001)
            .build();
        let tx2_hash = *tx2.hash();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx2_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::ReplacementUnderpriced),
            "Expected ReplacementUnderpriced, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 1);

        pool.assert_invariants();
    }

    // ============================================
    // Boundary tests (max_txs limit and discard)
    // ============================================

    #[test]
    fn test_discard_at_max_txs_limit() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok());
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 3, "Pool should be capped at max_txs=3");
        assert_eq!(pending, 3, "All remaining transactions should be pending");

        pool.assert_invariants();
    }

    #[test]
    fn test_pending_size_limit_enforced() {
        let tx0 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::ONE)
                .build(),
            TransactionOrigin::Local,
        );
        let tx1 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::from(2))
                .build(),
            TransactionOrigin::Local,
        );
        let max_size = tx0.transaction.size().max(tx1.transaction.size());
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        let result = pool
            .add_transaction(Arc::new(tx1), 0, TempoHardfork::T1)
            .unwrap();

        let AddedTransaction::Pending(added) = result else {
            panic!("expected pending transaction")
        };
        assert_eq!(added.discarded.len(), 1);
        assert_eq!(added.discarded[0].hash(), &tx1_hash);
        assert!(pool.contains(&tx0_hash));
        assert!(!pool.contains(&tx1_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        let (pending_size, queued_size) = pool.pending_and_queued_txn_size();
        assert!(pending_size <= max_size);
        assert_eq!(queued_size, 0);
        pool.assert_invariants();
    }

    #[test]
    fn test_queued_size_limit_enforced() {
        let tx0 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::ONE)
                .nonce(1000)
                .build(),
            TransactionOrigin::Local,
        );
        let tx1 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::from(2))
                .nonce(1000)
                .build(),
            TransactionOrigin::Local,
        );
        let max_size = tx0.transaction.size().max(tx1.transaction.size());
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(tx1), 0, TempoHardfork::T1)
            .unwrap();
        let discarded = pool.discard();
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].hash(), &tx1_hash);

        assert!(pool.contains(&tx0_hash));
        assert!(!pool.contains(&tx1_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (0, 1));
        let (pending_size, queued_size) = pool.pending_and_queued_txn_size();
        assert_eq!(pending_size, 0);
        assert!(queued_size <= max_size);
        pool.assert_invariants();
    }

    #[test]
    fn test_size_tracking_across_promotion_demotion_and_removal() {
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let child = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build(),
            TransactionOrigin::Local,
        );
        let child_size = child.transaction.size();
        let child_hash = *child.hash();
        let root = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).build(),
            TransactionOrigin::Local,
        );
        let root_size = root.transaction.size();
        let root_hash = *root.hash();
        let mut pool = AA2dPool::default();

        pool.add_transaction(Arc::new(child), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(pool.pending_and_queued_txn_size(), (0, child_size));

        pool.add_transaction(Arc::new(root), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(
            pool.pending_and_queued_txn_size(),
            (root_size + child_size, 0)
        );

        let removed = pool.remove_transactions(std::iter::once(&root_hash));
        assert_eq!(removed.len(), 1);
        assert_eq!(pool.pending_and_queued_txn_size(), (0, child_size));

        let removed = pool.remove_transactions(std::iter::once(&child_hash));
        assert_eq!(removed.len(), 1);
        assert_eq!(pool.pending_and_queued_txn_size(), (0, 0));
        pool.assert_invariants();
    }

    #[test]
    fn test_replacement_updates_tracked_size() {
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let original = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).build(),
            TransactionOrigin::Local,
        );
        let original_hash = *original.hash();
        let replacement = wrap_valid_tx(
            TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .max_priority_fee(2_000_000_000)
                .max_fee(40_000_000_000)
                .calls(vec![Call::new(Address::random(), vec![0; 1024])])
                .build(),
            TransactionOrigin::Local,
        );
        let replacement_size = replacement.transaction.size();
        let replacement_hash = *replacement.hash();
        let mut pool = AA2dPool::default();

        pool.add_transaction(Arc::new(original), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(replacement), 0, TempoHardfork::T1)
            .unwrap();

        assert!(!pool.contains(&original_hash));
        assert!(pool.contains(&replacement_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        assert_eq!(pool.pending_and_queued_txn_size(), (replacement_size, 0));
        pool.assert_invariants();
    }

    #[test]
    fn test_discard_removes_lowest_priority_same_priority_uses_submission_order() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // All transactions have the same priority, so the tiebreaker is submission order.
        // The most recently submitted (tx2) should be evicted first.
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let tx2_hash = *tx2.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok());

        let added = result.unwrap();
        if let AddedTransaction::Pending(pending) = added {
            assert!(
                !pending.discarded.is_empty(),
                "Should have discarded transactions"
            );
            assert_eq!(
                pending.discarded[0].hash(),
                &tx2_hash,
                "tx2 (last submitted, lowest priority tiebreaker) should be discarded"
            );
        } else {
            panic!("Expected Pending result");
        }

        assert!(pool.contains(&tx0_hash));
        assert!(pool.contains(&tx1_hash));
        assert!(!pool.contains(&tx2_hash));

        pool.assert_invariants();
    }

    /// Tests that queued transactions (with nonce gaps) also respect the max_txs limit.
    #[test]
    fn test_discard_enforced_for_queued_transactions() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 transactions each with a LARGE nonce gap so they are all queued
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok(), "Transaction {i} should be added");
        }
        assert_eq!(pool.discard().len(), 3);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending + queued,
            2,
            "Pool should be capped at max_txs=2, but has {pending} pending + {queued} queued",
        );

        pool.assert_invariants();
    }

    /// Verifies queued transactions respect their own limit independently
    #[test]
    fn test_queued_limit_enforced_separately() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 queued transactions (far-future nonces)
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }
        assert_eq!(pool.discard().len(), 2);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(queued, 3, "Queued should be capped at 3");
        assert_eq!(pending, 0, "No pending transactions");
        pool.assert_invariants();
    }

    /// Verifies pending transactions respect their own limit independently
    #[test]
    fn test_pending_limit_enforced_separately() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 pending transactions (nonce=0, different senders)
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "Pending should be capped at 3");
        assert_eq!(queued, 0, "No queued transactions");
        pool.assert_invariants();
    }

    /// Pending eviction removes the lowest-priority lane from its end and stops once the pending
    /// limit is restored, without removing unrelated transactions.
    #[test]
    fn test_pending_eviction_evicts_lane_from_its_end() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let max_fee = 30_000_000_000u128;

        // Fill the pending pool with higher-priority transactions from unrelated senders.
        let mut victim_hashes = Vec::new();
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(100 + i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(100 + i))
                .max_fee(max_fee)
                .max_priority_fee(5_000_000_000)
                .build();
            victim_hashes.push(*tx.hash());
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Stage a low-priority nonce chain with its root missing, so all descendants are queued.
        let attacker = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        for nonce in 1..=4 {
            let tx = TxBuilder::aa(attacker)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_fee(max_fee)
                .max_priority_fee(1)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Filling the gap promotes all five attacker transactions. Pending eviction removes the
        // lowest-priority lane from its end, so no attacker transaction is left demoted.
        let root = TxBuilder::aa(attacker)
            .nonce_key(nonce_key)
            .max_fee(max_fee)
            .max_priority_fee(1)
            .build();
        let added = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(root, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        let discarded = &added.as_pending().unwrap().discarded;

        let discarded_nonces = discarded.iter().map(|tx| tx.nonce()).collect::<Vec<_>>();
        assert_eq!(discarded_nonces, [4, 3, 2, 1, 0]);
        for hash in victim_hashes {
            assert!(
                pool.contains(&hash),
                "unrelated pending tx was over-evicted"
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 5);
        assert_eq!(queued, 0);
        pool.assert_invariants();
    }

    /// The pending run end found by search matches walking the lane for every layout of a short
    /// lane, alone and followed by a far queued nonce.
    ///
    /// With `reorg`, each transaction is added with its own nonce as the state nonce, highest
    /// first, as after a reorg, so pending transactions sit on both sides of nonce gaps.
    #[test_case::test_matrix([None, Some(1 << 40), Some(u64::MAX)], [false, true])]
    fn test_pending_run_end_matches_lane_walk(far: Option<u64>, reorg: bool) {
        let sender = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        let seq_id = AASequenceId::new(sender, nonce_key);
        for layout in 1u32..1 << 10 {
            let mut pool = AA2dPool::default();
            let mut nonces = (0..10)
                .filter(|nonce| layout & (1 << nonce) != 0)
                .map(|nonce| (nonce, if reorg { nonce } else { 0 }))
                .collect::<Vec<_>>();
            if reorg {
                nonces.reverse();
            }
            for (nonce, state_nonce) in far.map(|far| (far, 0)).into_iter().chain(nonces) {
                let tx = TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .build();
                pool.add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    state_nonce,
                    TempoHardfork::T1,
                )
                .unwrap();
            }
            pool.assert_invariants();

            let lane_txs = pool.test_lane_txs(&seq_id);
            for (idx, (id, is_pending)) in lane_txs.iter().enumerate() {
                let walked = is_pending
                    .then(|| {
                        lane_txs[idx..]
                            .iter()
                            .take_while(|(_, p)| *p)
                            .last()
                            .map(|(id, _)| *id)
                    })
                    .flatten();
                assert_eq!(
                    pool.pending_run_end(id),
                    walked,
                    "layout {layout:#012b}, {id:?}"
                );
            }
        }
    }

    /// A pending transaction added with an `on_chain_nonce` ahead of the pool's last state update, as
    /// when validation races a block, can leave a queued transaction inside its lane's pending
    /// range: lane [5 pending, 7 queued, 10 queued] at state nonce 5, then nonce 8 added with state
    /// nonce 8. Pending eviction removes the end of the pending run that starts at the cheapest
    /// transaction, which stops at the next queued one, so the queued transaction stays and only
    /// that run shrinks. The lane is consistent again after the next nonce change.
    #[test_case::test_case(5 => 5)]
    #[test_case::test_case(8 => 8)]
    fn test_stale_on_chain_nonce_pending_eviction(cheapest: u64) -> u64 {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..Default::default()
        });
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, U256::ONE);
        let mut add = |nonce: u64, on_chain_nonce: u64| {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .max_fee(30_000_000_000)
                .max_priority_fee(if nonce == cheapest { 1 } else { 5_000_000_000 })
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                on_chain_nonce,
                TempoHardfork::T1,
            )
            .unwrap()
        };
        for nonce in [5, 7, 10] {
            add(nonce, 5);
        }
        let AddedTransaction::Pending(added) = add(8, 8) else {
            panic!("nonce 8 at state nonce 8 is pending");
        };
        assert_eq!(added.discarded.len(), 1);
        let evicted = added.discarded[0].nonce();

        let id = |nonce| AA2dTransactionId::new(seq_id, nonce);
        let expected_lane = match evicted {
            5 => vec![(id(7), false), (id(8), true), (id(10), false)],
            8 => vec![(id(5), true), (id(7), false), (id(10), false)],
            other => panic!("evicted unexpected nonce {other}"),
        };
        assert_eq!(pool.test_lane_txs(&seq_id), expected_lane);
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 2));

        let (_, mined) = pool.on_nonce_changes(HashMap::from_iter([(seq_id, 8)]));
        assert_eq!(mined.len(), if evicted == 5 { 1 } else { 2 });
        pool.assert_invariants();
        evicted
    }

    /// Evicting a lane whose head is the cheapest pending transaction removes the lane's last
    /// pending transaction, so the rest of the lane stays pending and nothing is demoted.
    #[test]
    fn test_pending_eviction_keeps_lane_contiguous() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 4,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let max_fee = 30_000_000_000u128;

        // A lane whose cheap head is followed by more expensive transactions.
        let sender = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        let mut lane = Vec::new();
        for (nonce, priority_fee) in [(0, 1), (1, 5_000_000_000), (2, 5_000_000_000)] {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_fee(max_fee)
                .max_priority_fee(priority_fee)
                .build();
            lane.push(*tx.hash());
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Two more transactions exceed the pending limit by one.
        for i in 0..2usize {
            let tx = TxBuilder::aa(Address::from_word(B256::from(U256::from(100 + i))))
                .nonce_key(U256::from(100 + i))
                .max_fee(max_fee)
                .max_priority_fee(5_000_000_000)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // The cheap head selects the lane, and its last pending transaction is evicted.
        assert!(pool.contains(&lane[0]));
        assert!(pool.contains(&lane[1]));
        assert!(!pool.contains(&lane[2]));
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 4);
        assert_eq!(queued, 0);

        // Re-adding the evicted transaction exceeds the limit again, and the lane loses its new end
        // rather than its head.
        let tail = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(2)
            .max_fee(max_fee)
            .max_priority_fee(6_000_000_000)
            .build();
        let tail_hash = *tail.hash();
        let added = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tail, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        let discarded = &added.as_pending().unwrap().discarded;
        assert_eq!(discarded.len(), 1);
        assert_eq!(*discarded[0].hash(), tail_hash);
        assert!(pool.contains(&lane[0]));
        assert!(pool.contains(&lane[1]));
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// Verifies queued spam cannot evict pending transactions
    #[test]
    fn test_queued_eviction_does_not_affect_pending() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // First add 3 pending transactions
        let mut pending_hashes = Vec::new();
        for i in 0..3usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let hash = *tx.hash();
            pending_hashes.push(hash);
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }

        // Now flood with 10 queued transactions
        for i in 100..110usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }
        assert_eq!(pool.discard().len(), 8);

        // All pending should still be there
        for hash in &pending_hashes {
            assert!(
                pool.contains(hash),
                "Pending tx should not be evicted by queued spam"
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "All 3 pending should remain");
        assert_eq!(queued, 2, "Queued capped at 2");
        pool.assert_invariants();
    }

    /// Tests that eviction is based on priority, not address ordering.
    /// This prevents DoS attacks where adversaries use vanity addresses with leading zeroes.
    #[test]
    fn test_discard_evicts_low_priority_over_vanity_address() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Vanity address with leading zeroes (would sort first lexicographically)
        let vanity_sender = Address::from_word(B256::from_slice(&[0u8; 32])); // 0x0000...0000
        // Normal address (would sort later lexicographically)
        let normal_sender = Address::from_word(B256::from_slice(&[0xff; 32])); // 0xffff...ffff

        // max_fee must be > TEMPO_T1_BASE_FEE (20 gwei) for priority calculation to work
        // effective_tip = min(max_fee - base_fee, max_priority_fee)
        let high_max_fee = 30_000_000_000u128; // 30 gwei, above 20 gwei base fee

        // Add vanity address tx with HIGH priority (should be kept despite sorting first lexicographically)
        // effective_tip = min(30 gwei - 20 gwei, 5 gwei) = 5 gwei
        let high_priority_tx = TxBuilder::aa(vanity_sender)
            .nonce_key(U256::ZERO)
            .max_fee(high_max_fee)
            .max_priority_fee(5_000_000_000) // 5 gwei priority
            .build();
        let high_priority_hash = *high_priority_tx.hash();

        // Add normal address tx with LOW priority (should be evicted)
        // effective_tip = min(30 gwei - 20 gwei, 1 wei) = 1 wei
        let low_priority_tx = TxBuilder::aa(normal_sender)
            .nonce_key(U256::ZERO)
            .max_fee(high_max_fee)
            .max_priority_fee(1) // Very low priority
            .build();
        let low_priority_hash = *low_priority_tx.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(high_priority_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(low_priority_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add a third tx that triggers eviction
        // effective_tip = min(30 gwei - 20 gwei, 3 gwei) = 3 gwei (medium)
        let trigger_tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(high_max_fee)
            .max_priority_fee(3_000_000_000) // 3 gwei - medium priority
            .build();
        let trigger_hash = *trigger_tx.hash();

        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(trigger_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok());

        let added = result.unwrap();
        if let AddedTransaction::Pending(pending) = added {
            assert!(
                !pending.discarded.is_empty(),
                "Should have discarded transactions"
            );
            // The low priority tx (normal address) should be evicted, NOT the high priority vanity address
            assert_eq!(
                pending.discarded[0].hash(),
                &low_priority_hash,
                "Low priority tx should be evicted, not the high-priority vanity address tx"
            );
        } else {
            panic!("Expected Pending result");
        }

        // Verify: high priority vanity address tx should be kept, low priority normal address tx should be evicted
        assert!(
            pool.contains(&high_priority_hash),
            "High priority vanity address tx should be kept"
        );
        assert!(
            !pool.contains(&low_priority_hash),
            "Low priority tx should be evicted"
        );
        assert!(pool.contains(&trigger_hash), "Trigger tx should be kept");

        pool.assert_invariants();
    }

    /// Tests that a sender cannot exceed the per-sender transaction limit.
    #[test]
    fn test_per_sender_limit_rejects_excess_transactions() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 3,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add transactions up to the limit
        for nonce in 0..3u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ZERO)
                .nonce(nonce)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok(), "Transaction {nonce} should be accepted");
        }

        // The 4th transaction from the same sender should be rejected
        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(3).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "4th transaction should be rejected");
        let err = result.unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(_)),
            "Error should be SpammerExceededCapacity, got {:?}",
            err.kind
        );

        // A different sender should still be able to add transactions
        let other_sender = Address::random();
        let tx = TxBuilder::aa(other_sender).nonce_key(U256::ZERO).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok(), "Different sender should be accepted");

        pool.assert_invariants();
    }

    /// Tests that replacing a transaction doesn't count against the per-sender limit.
    #[test]
    fn test_per_sender_limit_allows_replacement() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 2 transactions to reach the limit
        for nonce in 0..2u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ZERO)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Replace the first transaction with a higher fee (should succeed)
        let replacement_tx = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .nonce(0)
            .max_fee(100_000_000_000) // Higher fee to pass replacement check
            .max_priority_fee(50_000_000_000)
            .build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(replacement_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(
            result.is_ok(),
            "Replacement should be allowed even at limit"
        );

        pool.assert_invariants();
    }

    /// Tests that removing a transaction frees up a slot for the sender.
    #[test]
    fn test_per_sender_limit_freed_after_removal() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 2 transactions to reach the limit
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // 3rd should fail
        let tx3 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "3rd should be rejected at limit");

        // Remove the first transaction
        pool.remove_transactions(std::iter::once(&tx1_hash));

        // Now adding the 3rd should succeed
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok(), "3rd should succeed after removal");

        pool.assert_invariants();
    }

    #[test]
    fn lane_limit_allows_on_chain_nonce_without_eviction() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 3,
            ..Default::default()
        });
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let seq_id = AASequenceId::new(sender, nonce_key);
        let make_tx = |nonce, fee| {
            Arc::new(wrap_valid_tx(
                TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .max_priority_fee(fee)
                    .max_fee(fee * 2)
                    .build(),
                TransactionOrigin::External,
            ))
        };
        let mut hashes = Vec::new();
        for nonce in 1..=3 {
            let tx = make_tx(nonce, 1_000_000_000);
            hashes.push(*tx.hash());
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }

        // Both new future nonces and future-nonce replacements are rejected at capacity.
        for nonce in [1, 4] {
            assert!(
                pool.add_transaction(make_tx(nonce, 2_000_000_000), 0, TempoHardfork::T1)
                    .is_err()
            );
        }
        let added = pool
            .add_transaction(make_tx(0, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        let pending = added.as_pending().unwrap();
        assert_eq!(pending.promoted.len(), 3);
        assert!(pending.discarded.is_empty());
        assert!(hashes.iter().all(|hash| pool.contains(hash)));
        assert_eq!(pool.test_lane_len(&seq_id).unwrap(), 4);
        pool.assert_invariants();

        // The on-chain nonce remains replaceable, subject to the usual price bump.
        assert!(
            pool.add_transaction(make_tx(0, 900_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        let replacement = pool
            .add_transaction(make_tx(0, 2_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(pool.test_lane_len(&seq_id).unwrap(), 4);
        pool.remove_transactions(std::iter::once(&hashes[2]));
        assert!(
            pool.add_transaction(make_tx(4, 1_000_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        pool.remove_transactions(std::iter::once(replacement.hash()));
        pool.add_transaction(make_tx(4, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        pool.assert_invariants();

        pool.on_nonce_changes(HashMap::from_iter([(seq_id, 5)]));
        assert!(!pool.test_lane_len(&seq_id).is_some());
        pool.assert_invariants();
    }

    #[test]
    fn lane_limit_is_scoped_to_sender_and_nonce_key() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 1,
            ..Default::default()
        });
        let sender = Address::random();
        for (sender, key) in [(sender, 1), (sender, 2), (Address::random(), 1)] {
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(key)).build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }
        assert_eq!(pool.test_active_lanes(), 3);
        pool.assert_invariants();
    }

    #[test]
    fn zero_lane_limit_does_not_limit_expiring_nonces() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 0,
            ..Default::default()
        });
        let sender = Address::random();
        for key in [U256::ONE, U256::MAX] {
            let tx = TxBuilder::aa(sender)
                .nonce_key(key)
                .nonce(u64::from(key != U256::MAX))
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
                0,
                TempoHardfork::T1,
            );
            assert_eq!(result.is_ok(), key == U256::MAX);
        }
        assert!((pool.test_active_lanes() == 0));
        pool.assert_invariants();
    }

    /// Tests that expiring nonce transactions also respect per-sender limits.
    #[test]
    fn test_per_sender_limit_includes_expiring_nonce_txs() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add one regular 2D nonce tx
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add one expiring nonce tx (nonce_key = U256::MAX)
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // The 3rd transaction (either type) should be rejected
        let tx3 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(
            result.is_err(),
            "3rd tx should be rejected due to per-sender limit"
        );

        pool.assert_invariants();
    }

    fn authority_limit_pool(max_txs_per_authority: usize) -> AA2dPool {
        AA2dPool::new(AA2dPoolConfig {
            max_txs_per_authority,
            ..Default::default()
        })
    }

    fn add_expiring(
        pool: &mut AA2dPool,
        tx: TempoPooledTransaction,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        )
    }

    #[test]
    fn per_authority_limit_evicts_highest_nonce_for_on_chain_nonce() {
        let mut pool = authority_limit_pool(3);
        let sender = Address::random();
        let access_key = PrivateKeySigner::random();
        let fee_payer = PrivateKeySigner::random();
        let build = |nonce_key, nonce| {
            TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build_keychain(sender, &access_key)
        };
        // The sender and its access key are at the limit with one lane, whose highest nonce the
        // fee payer does not sponsor. Another sender's transaction takes the fee payer's last slot.
        let lane = [
            sponsor(build(U256::ONE, 1), &fee_payer),
            sponsor(build(U256::ONE, 2), &fee_payer),
            build(U256::ONE, 3),
        ];
        let hashes = lane.each_ref().map(|tx| *tx.hash());
        for tx in lane {
            add_expiring(&mut pool, tx).unwrap();
        }
        let other = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .build();
        add_expiring(&mut pool, sponsor(other, &fee_payer)).unwrap();

        // A future nonce and the on-chain nonce of an empty lane are rejected at the limit, and
        // so is the on-chain nonce when the lane's highest nonce leaves an authority at the limit.
        for tx in [
            build(U256::ONE, 4),
            build(U256::from(2), 0),
            sponsor(build(U256::ONE, 0), &fee_payer),
        ] {
            let err = add_expiring(&mut pool, tx).unwrap_err();
            assert!(
                matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(address) if address == sender),
                "unexpected error: {:?}",
                err.kind
            );
        }
        // Nor does a nonce validated past the lane's transactions, which the pool has yet to
        // remove as mined, evict one of them.
        let tx = wrap_valid_tx(build(U256::ONE, 4), TransactionOrigin::External);
        let err = pool
            .add_transaction(Arc::new(tx), 4, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(
            err.kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 3));

        let added = add_expiring(&mut pool, build(U256::ONE, 0)).unwrap();
        let added = added.as_pending().unwrap();
        let hashes_of = |txs: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]| {
            txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>()
        };
        assert_eq!(hashes_of(&added.promoted), hashes[..2]);
        assert_eq!(hashes_of(&added.discarded), hashes[2..]);
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        for authority in [sender, access_key.address(), fee_payer.address()] {
            assert_eq!(pool.txs_by_authority.get(&authority), 3);
        }

        // Once nonce 0 is mined the lane is executable from nonce 1, so a replay of nonce 0 that
        // was validated before that block fills no gap.
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(AASequenceId::new(sender, U256::ONE), 1);
        pool.on_nonce_changes(on_chain_ids);
        let tx = wrap_valid_tx(build(U256::ONE, 3), TransactionOrigin::External);
        pool.add_transaction(Arc::new(tx), 1, TempoHardfork::T1)
            .unwrap();
        let tx = wrap_valid_tx(build(U256::ONE, 0), TransactionOrigin::External);
        let err = pool
            .add_transaction(Arc::new(tx), 0, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(
            err.kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// A fee payer sponsoring distinct senders is limited like a sender, and its slots are
    /// freed when a sponsored transaction leaves the pool.
    #[test]
    fn per_authority_limit_counts_fee_payer_across_senders() {
        let mut pool = authority_limit_pool(2);
        let fee_payer = PrivateKeySigner::random();
        let sponsored = || {
            sponsor(
                TxBuilder::aa(Address::random())
                    .nonce_key(U256::MAX)
                    .build(),
                &fee_payer,
            )
        };

        let first = sponsored();
        let first_hash = *first.hash();
        add_expiring(&mut pool, first).unwrap();
        add_expiring(&mut pool, sponsored()).unwrap();

        let err = add_expiring(&mut pool, sponsored()).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == fee_payer.address()),
            "unexpected error: {:?}",
            err.kind
        );

        // Unsponsored transactions from other senders are unaffected.
        add_expiring(
            &mut pool,
            TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .build(),
        )
        .unwrap();

        assert_eq!(pool.remove_transactions([&first_hash].into_iter()).len(), 1);
        add_expiring(&mut pool, sponsored()).unwrap();
        assert_eq!(pool.txs_by_authority.get(&fee_payer.address()), 2);
        pool.assert_invariants();
    }

    /// An access key signing for distinct accounts is limited across those accounts.
    #[test]
    fn per_authority_limit_counts_access_key_across_accounts() {
        let mut pool = authority_limit_pool(2);
        let access_key = PrivateKeySigner::random();
        let signed_by_access_key = || {
            let account = Address::random();
            TxBuilder::aa(account)
                .nonce_key(U256::MAX)
                .build_keychain(account, &access_key)
        };

        add_expiring(&mut pool, signed_by_access_key()).unwrap();
        add_expiring(&mut pool, signed_by_access_key()).unwrap();

        let err = add_expiring(&mut pool, signed_by_access_key()).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == access_key.address()),
            "unexpected error: {:?}",
            err.kind
        );
        pool.assert_invariants();
    }

    /// A replacement naming a fee payer at capacity is rejected and leaves the replaced
    /// transaction's counts in place; one that keeps its authorities takes no extra slot.
    #[test]
    fn per_authority_limit_checks_replacement_authorities() {
        let mut pool = authority_limit_pool(2);
        let fee_payer = PrivateKeySigner::random();
        for _ in 0..2 {
            let tx = TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .build();
            add_expiring(&mut pool, sponsor(tx, &fee_payer)).unwrap();
        }

        let sender = Address::random();
        let build = |fee: u128| {
            TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .max_priority_fee(fee)
                .max_fee(fee)
        };
        add_expiring(&mut pool, build(1_000_000_000).build()).unwrap();

        let err =
            add_expiring(&mut pool, sponsor(build(2_000_000_000).build(), &fee_payer)).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == fee_payer.address()),
            "unexpected error: {:?}",
            err.kind
        );
        assert_eq!(pool.txs_by_authority.get(&sender), 1);
        assert_eq!(pool.txs_by_authority.get(&fee_payer.address()), 2);

        add_expiring(&mut pool, build(2_000_000_000).build()).unwrap();
        assert_eq!(pool.txs_by_authority.get(&sender), 1);
        pool.assert_invariants();
    }

    // ============================================
    // Improved BestTransactions tests
    // ============================================

    #[test]
    fn test_best_transactions_mark_invalid_skips_sequence() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1_0 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx1_1 = TxBuilder::aa(sender1)
            .nonce_key(U256::ZERO)
            .nonce(1)
            .build();
        let tx2_0 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        let tx1_0_hash = *tx1_0.hash();
        let tx2_0_hash = *tx2_0.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1_0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1_1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2_0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        let first = best.next().unwrap();
        let first_hash = *first.hash();

        let error =
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported);
        best.mark_invalid(&first, error);

        let mut remaining_hashes = HashSet::new();
        for tx in best {
            remaining_hashes.insert(*tx.hash());
        }

        if first_hash == tx1_0_hash {
            assert!(
                !remaining_hashes.contains(&tx1_0_hash),
                "tx1_0 was consumed"
            );
            assert!(
                remaining_hashes.contains(&tx2_0_hash),
                "tx2_0 should still be yielded"
            );
        } else {
            assert!(
                remaining_hashes.contains(&tx1_0_hash) || remaining_hashes.contains(&tx2_0_hash),
                "At least one other independent tx should be yielded"
            );
        }
    }

    #[test]
    fn test_best_transactions_order_by_priority() {
        let mut pool = AA2dPool::default();

        let sender1 = Address::random();
        let sender2 = Address::random();

        let low_priority = TxBuilder::aa(sender1)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000)
            .max_fee(2_000_000)
            .build();
        let high_priority = TxBuilder::aa(sender2)
            .nonce_key(U256::ONE)
            .max_priority_fee(10_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let high_priority_hash = *high_priority.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(low_priority, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(high_priority, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();
        let first = best.next().unwrap();

        assert_eq!(
            first.hash(),
            &high_priority_hash,
            "Higher priority transaction should come first"
        );
    }

    fn priority_flip_pool(block_base_fee: u64) -> (AA2dPool, B256, B256) {
        priority_flip_pool_with_config(block_base_fee, AA2dPoolConfig::default())
    }

    fn priority_flip_pool_with_config(
        block_base_fee: u64,
        config: AA2dPoolConfig,
    ) -> (AA2dPool, B256, B256) {
        let mut pool = AA2dPool::new(config);
        pool.set_base_fee(TEMPO_T1_BASE_FEE);

        let high_at_insert_low_at_block = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_priority_fee(10_000_000_000)
            .max_fee(u128::from(block_base_fee) + 1)
            .build();
        let high_at_insert_low_at_block_hash = *high_at_insert_low_at_block.hash();

        let low_at_insert_high_at_block = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_priority_fee(5_000_000_000)
            .max_fee(u128::from(block_base_fee) + 5_000_000_000)
            .build();
        let low_at_insert_high_at_block_hash = *low_at_insert_high_at_block.hash();

        for tx in [high_at_insert_low_at_block, low_at_insert_high_at_block] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        (
            pool,
            low_at_insert_high_at_block_hash,
            high_at_insert_low_at_block_hash,
        )
    }

    #[test]
    fn test_best_transactions_with_base_fee_reprioritizes_regular_transactions() {
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let (pool, expected_first, expected_second) = priority_flip_pool(block_base_fee);

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![expected_first, expected_second]);
    }

    #[test]
    fn test_discard_reprices_eviction_priorities() {
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let (mut pool, expected_kept, expected_evicted) = priority_flip_pool_with_config(
            block_base_fee,
            AA2dPoolConfig {
                pending_limit: SubPoolLimit {
                    max_txs: 2,
                    max_size: usize::MAX,
                },
                queued_limit: SubPoolLimit {
                    max_txs: 10,
                    max_size: usize::MAX,
                },
                ..Default::default()
            },
        );
        pool.set_base_fee(block_base_fee);
        let trigger = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(3))
            .max_priority_fee(10_000_000_000)
            .max_fee(u128::from(block_base_fee) + 10_000_000_000)
            .build();

        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(trigger, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending transaction")
        };
        assert_eq!(pending.discarded[0].hash(), &expected_evicted);
        assert!(!pool.contains(&expected_evicted));
        assert!(pool.contains(&expected_kept));
    }

    #[test]
    fn test_best_transactions_with_base_fee_filters_underpriced_regular_sequence() {
        let mut pool = AA2dPool::default();
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let sequence_sender = Address::random();

        let underpriced_parent = TxBuilder::aa(sequence_sender)
            .nonce_key(U256::ONE)
            .max_fee(u128::from(block_base_fee - 1))
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_child = TxBuilder::aa(sequence_sender)
            .nonce_key(U256::ONE)
            .nonce(1)
            .max_fee(u128::from(block_base_fee) + 10_000_000_000)
            .max_priority_fee(10_000_000_000)
            .build();
        let valid_independent = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_fee(u128::from(block_base_fee) + 1_000_000_000)
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_independent_hash = *valid_independent.hash();

        for tx in [underpriced_parent, valid_child, valid_independent] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![valid_independent_hash]);
    }

    #[test]
    fn test_best_transactions_with_base_fee_filters_underpriced_expiring_nonce() {
        let mut pool = AA2dPool::default();
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;

        let underpriced = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(u128::from(block_base_fee - 1))
            .max_priority_fee(1_000_000_000)
            .build();
        let valid = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(u128::from(block_base_fee) + 1_000_000_000)
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_hash = *valid.hash();

        for tx in [underpriced, valid] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![valid_hash]);
    }

    #[test]
    fn test_best_transactions_merges_regular_and_expiring_by_priority() {
        let mut pool = AA2dPool::default();
        let max_fee = 30_000_000_000u128;

        let regular_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let regular_low_hash = *regular_low.hash();

        let expiring_high = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(5_000_000_000)
            .build();
        let expiring_high_hash = *expiring_high.hash();

        let regular_mid = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_fee(max_fee)
            .max_priority_fee(3_000_000_000)
            .build();
        let regular_mid_hash = *regular_mid.hash();

        let expiring_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(2_000_000_000)
            .build();
        let expiring_low_hash = *expiring_low.hash();

        for tx in [regular_low, expiring_high, regular_mid, expiring_low] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }
        pool.assert_invariants();

        let hashes = pool
            .best_transactions()
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(
            hashes,
            vec![
                expiring_high_hash,
                regular_mid_hash,
                expiring_low_hash,
                regular_low_hash,
            ]
        );
    }

    #[test]
    fn test_best_transactions_merges_regular_and_expiring_by_submission_id() {
        let max_fee = 30_000_000_000u128;

        let mut expiring_older_pool = AA2dPool::default();
        let expiring_older = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let expiring_older_hash = *expiring_older.hash();
        let regular_newer = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();

        for tx in [expiring_older, regular_newer] {
            expiring_older_pool
                .add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
        }

        assert_eq!(
            expiring_older_pool
                .best_transactions()
                .next()
                .unwrap()
                .hash(),
            &expiring_older_hash
        );

        let mut regular_older_pool = AA2dPool::default();
        let regular_older = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let regular_older_hash = *regular_older.hash();
        let expiring_newer = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();

        for tx in [regular_older, expiring_newer] {
            regular_older_pool
                .add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
        }

        assert_eq!(
            regular_older_pool
                .best_transactions()
                .next()
                .unwrap()
                .hash(),
            &regular_older_hash
        );
    }

    // ============================================
    // on_state_updates tests
    // ============================================

    #[test]
    fn on_state_updates_clears_scratch_buffers_without_nonce_state() {
        let mut pool = AA2dPool::default();
        pool.state_update_lane_changes.push((0, 1));
        pool.state_update_included_expiring_slots.push(0);

        let state = AddressMap::default();
        let (promoted, mined, discarded) = pool.on_state_updates(&state);

        assert!(promoted.is_empty());
        assert!(mined.is_empty());
        assert!(discarded.is_empty());
        assert!(pool.state_update_lane_changes.is_empty());
        assert!(pool.state_update_included_expiring_slots.is_empty());
    }

    #[test]
    fn test_on_state_updates_with_nonce_precompile_slot() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let nonce_slot = tx0
            .nonce_key_slot()
            .expect("2D nonce tx should have nonce key slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3);
        assert_eq!(queued, 0);

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state);

        assert!(promoted.is_empty(), "tx2 was already pending");
        assert_eq!(mined.len(), 2, "tx0 and tx1 should be mined");
        assert!(discarded.is_empty());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Only tx2 should remain pending");
        assert_eq!(queued, 0);

        pool.assert_invariants();
        assert!(pool.state_update_lane_changes.is_empty());
        assert!(pool.state_update_included_expiring_slots.is_empty());
    }

    #[test]
    fn on_state_updates_moves_protocol_nonce_lanes_by_account_nonce() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let other = Address::random();
        let wrap = |tx| Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        // The lane holds AA and non-AA transactions and has a gap at nonce 2.
        let tx0 = wrap(TxBuilder::aa(sender).build());
        let tx1 = wrap(TxBuilder::aa(sender).nonce(1).build_eip1559());
        let tx3 = wrap(TxBuilder::aa(sender).nonce(3).build());
        let other_2d = wrap(TxBuilder::aa(other).nonce_key(U256::ONE).build());
        for tx in [&tx0, &tx1, &tx3, &other_2d] {
            pool.add_transaction(tx.clone(), 0, TempoHardfork::T1)
                .unwrap();
        }
        assert_eq!(pool.pending_and_queued_txn_count(), (3, 1));

        let mut state = AddressMap::default();
        for address in [sender, other] {
            let info = AccountInfo {
                nonce: 3,
                ..Default::default()
            };
            state.insert(
                address,
                BundleAccount::new(None, Some(info), Default::default(), AccountStatus::Changed),
            );
        }

        let (promoted, removed, discarded) = pool.on_state_updates(&state);

        let hashes = |txs: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]| {
            txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>()
        };
        assert_eq!(hashes(&removed), [*tx0.hash(), *tx1.hash()]);
        assert_eq!(hashes(&promoted), [*tx3.hash()]);
        assert!(discarded.is_empty());
        // The account nonce does not move the other sender's 2D lane.
        assert!(pool.contains(other_2d.hash()));
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));

        pool.assert_invariants();
    }

    #[test]
    fn non_aa_and_aa_transactions_share_the_protocol_nonce_lane() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let wrap = |tx| Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        let aa1 = wrap(TxBuilder::aa(sender).nonce(1).build());
        let eip1559 = wrap(TxBuilder::aa(sender).build_eip1559());

        let added = pool
            .add_transaction(aa1.clone(), 0, TempoHardfork::T1)
            .unwrap();
        assert!(matches!(added, AddedTransaction::Parked { .. }));
        // The non-AA transaction fills the gap in front of the AA one.
        let added = pool
            .add_transaction(eip1559.clone(), 0, TempoHardfork::T1)
            .unwrap();
        let AddedTransaction::Pending(added) = added else {
            panic!("the transaction at the on-chain nonce is pending")
        };
        assert_eq!(added.promoted.len(), 1);
        assert_eq!(added.promoted[0].hash(), aa1.hash());
        let best: Vec<_> = pool.best_transactions().map(|tx| *tx.hash()).collect();
        assert_eq!(best, [*eip1559.hash(), *aa1.hash()]);

        // An AA transaction at the same nonce replaces the non-AA one only with a price bump.
        let underpriced = wrap(TxBuilder::aa(sender).build());
        let err = pool
            .add_transaction(underpriced, 0, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(err.kind, PoolErrorKind::ReplacementUnderpriced));
        let replacement = wrap(
            TxBuilder::aa(sender)
                .max_priority_fee(2_000_000_000)
                .max_fee(40_000_000_000)
                .build(),
        );
        let added = pool
            .add_transaction(replacement.clone(), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(added.replaced().map(|tx| tx.hash()), Some(eip1559.hash()));
        assert!(!pool.contains(eip1559.hash()));
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));

        // Invalidating one of them skips the rest of the lane.
        let mut best = pool.best_transactions();
        let first = best.next().unwrap();
        assert_eq!(first.hash(), replacement.hash());
        best.mark_invalid(
            &first,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );
        assert!(best.next().is_none());

        pool.assert_invariants();
    }

    #[test]
    fn test_on_state_updates_creates_gap_demotion() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let nonce_slot = tx0
            .nonce_key_slot()
            .expect("2D nonce tx should have nonce key slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 1);

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state);

        assert_eq!(mined.len(), 2, "tx0 and tx1 should be mined");
        assert!(promoted.is_empty());
        assert!(discarded.is_empty());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx3 should still be queued (gap at nonce 2)");
        assert_eq!(queued, 1);

        pool.assert_invariants();
    }

    #[test]
    fn on_state_updates_returns_promotions_before_discard() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..Default::default()
        });
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let max_fee = 30_000_000_000u128;
        let tx2 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(2)
            .max_fee(max_fee)
            .max_priority_fee(1)
            .build();
        let tx2_hash = *tx2.hash();
        let nonce_slot = tx2.nonce_key_slot().unwrap();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(3)
            .max_fee(max_fee)
            .max_priority_fee(5_000_000_000)
            .build();
        let tx3_hash = *tx3.hash();

        for tx in [tx2, tx3] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state);

        assert_eq!(promoted.len(), 2);
        assert!(promoted.iter().any(|tx| tx.hash() == &tx2_hash));
        assert!(promoted.iter().any(|tx| tx.hash() == &tx3_hash));
        assert!(mined.is_empty());
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].hash(), &tx3_hash);
        assert!(pool.contains(&tx2_hash));
        assert!(!pool.contains(&tx3_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        pool.assert_invariants();
    }

    #[test]
    fn test_on_nonce_changes_promotes_queued_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;
        let seq_id = AASequenceId::new(sender, nonce_key);

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_eq!(queued, 2);

        let mut changes = HashMap::default();
        changes.insert(seq_id, 2u64);

        let (promoted, mined) = pool.on_nonce_changes(changes);

        assert!(
            mined.is_empty(),
            "No transactions to mine (on-chain nonce jumped)"
        );
        assert_eq!(promoted.len(), 2, "tx2 and tx3 should be promoted");
        assert!(promoted.iter().any(|t| t.hash() == tx2.hash()));

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 0);

        pool.assert_invariants();
    }

    // ============================================
    // Interleaved inserts across sequence IDs
    // ============================================

    #[test]
    fn test_interleaved_inserts_multiple_nonce_keys() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let key_a = U256::ZERO;
        let key_b = U256::ONE;

        let tx_a0 = TxBuilder::aa(sender).nonce_key(key_a).build();
        let tx_b0 = TxBuilder::aa(sender).nonce_key(key_b).build();
        let tx_a1 = TxBuilder::aa(sender).nonce_key(key_a).nonce(1).build();
        let tx_b2 = TxBuilder::aa(sender).nonce_key(key_b).nonce(2).build();
        let tx_b1 = TxBuilder::aa(sender).nonce_key(key_b).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 5, "All transactions should be pending");
        assert_eq!(queued, 0);

        assert_eq!(
            pool.test_indep_len(),
            2,
            "Two nonce keys = two independent txs"
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_same_sender_different_nonce_keys_independent() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let key_a = U256::from(100);
        let key_b = U256::from(200);

        let tx_a5 = TxBuilder::aa(sender).nonce_key(key_a).nonce(5).build();
        let tx_b0 = TxBuilder::aa(sender).nonce_key(key_b).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a5, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 0);

        assert_eq!(pool.test_indep_len(), 2);

        pool.assert_invariants();
    }

    /// Test reorg handling when on-chain nonce decreases.
    ///
    /// When a reorg occurs, the canonical nonce can decrease. If no transaction
    /// exists at the new on-chain nonce, `independent_transactions` must be cleared.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reorg_nonce_decrease_clears_stale_independent_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [3, 4, 5], starting with on_chain_nonce=3
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx5_hash = *tx5.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: all 3 txs pending, tx3 is independent
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "All transactions should be pending");
        assert_eq!(queued, 0);
        assert_eq!(pool.test_indep_len(), 1);
        assert_eq!(
            pool.test_get_indep(&seq_id).unwrap().nonce(),
            3,
            "tx3 should be independent initially"
        );
        pool.assert_invariants();

        // Step 2: Simulate mining of tx3 and tx4, on_chain_nonce becomes 5
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 5u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        assert_eq!(mined.len(), 2, "tx3 and tx4 should be mined");
        assert!(promoted.is_empty(), "No promotions expected");

        // Now tx5 should be the only tx in pool and be independent
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Only tx5 should remain pending");
        assert_eq!(queued, 0);
        assert_eq!(pool.test_indep_len(), 1);
        assert_eq!(
            pool.test_get_indep(&seq_id).unwrap().hash(),
            &tx5_hash,
            "tx5 should be independent after mining"
        );
        pool.assert_invariants();

        // Step 3: Simulate reorg - nonce decreases back to 3
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // No transactions should be mined (tx5.nonce=5 >= on_chain_nonce=3)
        assert!(mined.is_empty(), "No transactions should be mined");
        // No promotions expected
        assert!(promoted.is_empty(), "No promotions expected");

        // tx5 should still be in the pool but is now QUEUED (gap at nonces 3, 4)
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx5 should not be pending (nonce gap)");
        assert_eq!(queued, 1, "tx5 should be queued");

        // No tx at on_chain_nonce=3, so independent_transactions should be cleared
        assert!(
            !pool.test_has_indep(&seq_id),
            "independent_transactions should not contain stale entry after reorg"
        );

        pool.assert_invariants();
    }

    /// Simulates the full reorg flow as handled by reth's maintain_transaction_pool:
    ///
    /// 1. Add txs [3, 4, 5] → all pending
    /// 2. Mine tx3 and tx4 via on_nonce_changes(nonce=5) → tx5 remains pending
    /// 3. Reorg reverts the block: reth re-injects orphaned tx3 and tx4 via add_transaction
    ///    with the correct on_chain_nonce=3 (read from the new tip's state).
    ///
    /// This verifies that add_transaction's rescan from on_chain_nonce correctly
    /// reclassifies all transactions as pending without needing an explicit nonce reset.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reorg_reinjection_via_add_transaction_restores_pending_state(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [3, 4, 5], on_chain_nonce=3
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx3_hash = *tx3.hash();
        let tx4_hash = *tx4.hash();
        let tx5_hash = *tx5.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4.clone(), TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3);
        assert_eq!(queued, 0);
        pool.assert_invariants();

        // Step 2: Mine tx3 and tx4 (on_chain_nonce becomes 5)
        let mut nonce_changes = HashMap::default();
        nonce_changes.insert(seq_id, 5u64);
        let (_promoted, mined) = pool.on_nonce_changes(nonce_changes);
        assert_eq!(mined.len(), 2);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "only tx5 should remain pending");
        assert_eq!(queued, 0);
        pool.assert_invariants();

        // Step 3: Simulate reorg — reth re-injects orphaned tx3 and tx4 via add_transaction
        // with the correct on_chain_nonce=3 (reverted state).
        // This is exactly what reth's maintain_transaction_pool does after a reorg.
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::External)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::External)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // All 3 txs should be pending again — add_transaction rescans from on_chain_nonce
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "all txs should be pending after re-injection");
        assert_eq!(queued, 0);

        // tx3 should be independent (at on_chain_nonce)
        assert_eq!(pool.test_get_indep(&seq_id).unwrap().nonce(), 3,);

        // All txs should be in the pool
        assert!(pool.contains(&tx3_hash));
        assert!(pool.contains(&tx4_hash));
        assert!(pool.contains(&tx5_hash));

        pool.assert_invariants();
    }

    /// Test that gap demotion marks ALL subsequent transactions as non-pending.
    ///
    /// When a transaction is removed creating a gap, all transactions after the gap
    /// should be marked as queued (is_pending=false), not just the first one.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn gap_demotion_marks_all_subsequent_transactions_as_queued(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [5, 6, 7, 8], on_chain_nonce=5
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx6 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(6).build();
        let tx7 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(7).build();
        let tx8 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(8).build();
        let tx6_hash = *tx6.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx6, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx7, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx8, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: all 4 txs pending
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 4, "All transactions should be pending initially");
        assert_eq!(queued, 0);
        assert_eq!(pool.test_indep_len(), 1);
        pool.assert_invariants();

        // Step 2: Remove tx6 to create a gap at nonce 6
        // Pool now has: [5, _, 7, 8] where _ is the gap
        let removed = pool.remove_transactions(std::iter::once(&tx6_hash));
        assert_eq!(removed.len(), 1, "Should remove exactly tx6");

        // Step 3: Trigger nonce change processing to re-evaluate pending status
        // The on-chain nonce is still 5
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 5u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        assert!(mined.is_empty(), "No transactions should be mined");
        assert!(promoted.is_empty(), "No promotions expected");

        // Step 4: Verify that tx7 AND tx8 are both queued (not pending)
        // BUG: Current code only marks tx7 as non-pending, tx8 incorrectly stays pending
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending, 1,
            "Only tx5 should be pending (tx7 and tx8 are after the gap)"
        );
        assert_eq!(
            queued, 2,
            "tx7 and tx8 should both be queued due to gap at nonce 6"
        );

        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_tx_increments_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Create an expiring nonce transaction (nonce_key = U256::MAX)
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Add the expiring nonce transaction
        let result = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Transaction should be added successfully");
        assert!(
            matches!(result.unwrap(), AddedTransaction::Pending(_)),
            "Expiring nonce transaction should be pending"
        );

        // Verify counts - expiring nonce txs should increment pending_count
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Should have 1 pending transaction");
        assert_eq!(queued, 0, "Should have 0 queued transactions");

        // This will fail if pending_count wasn't incremented
        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_tx_dedup_uses_expiring_nonce_hash() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let call_to = Address::random();
        let fee_token = Address::random();
        let calls = vec![Call::new(call_to, Bytes::new())];

        let build_tx = |fee_payer_signature: Signature| {
            let tx = TempoTransaction {
                chain_id: 1,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 1_000_000,
                calls: calls.clone(),
                nonce_key: U256::MAX,
                nonce: 0,
                fee_token: Some(fee_token),
                fee_payer_signature: Some(fee_payer_signature),
                valid_after: None,
                valid_before: Some(core::num::NonZeroU64::new(123).unwrap()),
                access_list: AccessList::default(),
                tempo_authorization_list: Vec::new(),
                key_authorization: None,
            };

            let aa_signed = tx.into_signed(Signature::test_signature().into());
            let envelope: TempoTxEnvelope = aa_signed.into();
            let recovered = Recovered::new_unchecked(envelope, sender);
            TempoPooledTransaction::new(recovered)
        };

        let tx1 = build_tx(Signature::new(U256::ONE, U256::from(2), false));
        let tx2 = build_tx(Signature::new(U256::from(3), U256::from(4), false));

        assert_ne!(tx1.hash(), tx2.hash(), "tx hashes must differ");
        let expiring_hash_1 = tx1
            .expiring_nonce_hash()
            .expect("expiring nonce tx must be AA");
        let expiring_hash_2 = tx2
            .expiring_nonce_hash()
            .expect("expiring nonce tx must be AA");
        assert_eq!(
            expiring_hash_1, expiring_hash_2,
            "expiring nonce hashes must match"
        );

        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2_hash = *tx2.hash();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "Expected AlreadyImported error");
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx2_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::AlreadyImported),
            "Expected AlreadyImported, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Expected 1 pending transaction");
        assert_eq!(queued, 0, "Expected 0 queued transactions");
        assert!(pool.by_hash.contains_key(&tx1_hash));
        assert_eq!(pool.test_expiring_len(), 1);
        assert_expiring_eviction_index_len(&mut pool, 1);
        pool.assert_invariants();
    }

    /// Verifies that removing an expiring nonce tx by hash correctly cleans up
    /// both `expiring_nonce_txs` and `by_hash`.
    #[test]
    fn remove_included_expiring_nonce_tx_uses_correct_key() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let fee_token = Address::random();

        let tx = TempoTransaction {
            chain_id: 1,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::MAX,
            nonce: 0,
            fee_token: Some(fee_token),
            fee_payer_signature: Some(Signature::new(U256::ONE, U256::from(2), false)),
            valid_before: Some(core::num::NonZeroU64::new(123).unwrap()),
            access_list: AccessList::default(),
            tempo_authorization_list: Vec::new(),
            key_authorization: None,
            valid_after: None,
        };

        let aa_signed = tx.into_signed(Signature::test_signature().into());
        let envelope: TempoTxEnvelope = aa_signed.into();
        let recovered = Recovered::new_unchecked(envelope, sender);
        let pooled = TempoPooledTransaction::new(recovered);

        let tx_hash = *pooled.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(pooled, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(pool.test_expiring_len(), 1);
        assert_expiring_eviction_index_len(&mut pool, 1);
        assert!(pool.by_hash.contains_key(&tx_hash));
        pool.assert_invariants();

        // Simulate block mining: remove by tx_hash
        let removed = pool.remove_transactions(std::iter::once(&tx_hash));
        assert_eq!(removed.len(), 1, "should remove the tx by its tx_hash");
        assert_eq!(*removed[0].hash(), tx_hash);

        // Both maps must be empty
        assert!(
            (pool.test_expiring_len() == 0),
            "expiring_nonce_txs not cleaned up"
        );
        assert!(
            pool.test_expiring_eviction_hashes().is_empty(),
            "expiring eviction heap not cleaned up"
        );
        assert!(
            !pool.by_hash.contains_key(&tx_hash),
            "by_hash not cleaned up"
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_eq!(queued, 0);
        pool.assert_invariants();
    }

    #[test]
    fn on_state_updates_removes_included_expiring_nonce_from_eviction_index() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_before(123)
            .max_fee(30_000_000_000)
            .build();
        let tx_hash = *tx.hash();
        let expiring_hash = tx
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let slot = tx
            .expiring_nonce_slot()
            .expect("expiring nonce tx must have storage slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_expiring_eviction_index_len(&mut pool, 1);
        assert_expiring_eviction_index_contains(&mut pool, expiring_hash);

        let mut storage = HashMap::default();
        storage.insert(
            slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(123u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state);

        assert!(promoted.is_empty());
        assert_eq!(mined.len(), 1);
        assert!(discarded.is_empty());
        assert_eq!(mined[0].hash(), &tx_hash);
        assert!(!pool.contains(&tx_hash));
        assert!((pool.test_expiring_len() == 0));
        assert!(pool.slot_to_nonce_entry.is_empty());
        assert_expiring_eviction_index_len(&mut pool, 0);
        pool.assert_invariants();
        assert!(pool.state_update_lane_changes.is_empty());
        assert!(pool.state_update_included_expiring_slots.is_empty());
    }

    /// Pool with pending limit of 2 for eviction tests.
    fn eviction_test_pool() -> AA2dPool {
        AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..Default::default()
        })
    }

    fn assert_expiring_eviction_index_len(pool: &mut AA2dPool, len: usize) {
        assert_eq!(pool.test_expiring_len(), len);
        assert_eq!(pool.test_expiring_eviction_hashes().len(), len);
        pool.assert_invariants();
    }

    fn assert_expiring_eviction_index_contains(pool: &mut AA2dPool, expiring_hash: B256) {
        assert!(
            pool.test_expiring_eviction_hashes()
                .contains(&expiring_hash),
            "expiring eviction heap should contain {expiring_hash:?}"
        );
    }

    fn assert_expiring_eviction_index_missing(pool: &mut AA2dPool, expiring_hash: B256) {
        assert!(
            !pool
                .test_expiring_eviction_hashes()
                .contains(&expiring_hash),
            "expiring eviction heap should not contain {expiring_hash:?}"
        );
    }

    #[test]
    fn eviction_same_priority_evicts_newer() {
        // Direction 1: newer expiring tx evicted over older 2D txs
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();
        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_exp.hash());
        assert!(pool.contains(tx1.hash()));
        assert!(pool.contains(tx2.hash()));
        assert!(!pool.contains(tx_exp.hash()));
        pool.assert_invariants();

        // Test opposite direction where newer 2D tx evicted over older expiring tx
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx3.hash());
        assert!(pool.contains(tx_exp.hash()));
        assert!(pool.contains(tx2.hash()));
        assert!(!pool.contains(tx3.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn eviction_lower_priority_expiring_evicted() {
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        // Expiring nonce tx added first but with lower priority
        let tx_exp = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(100)
            .max_fee(200)
            .build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        // Lower-priority expiring tx evicted even though it was added first
        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_exp.hash());
        assert!(!pool.contains(tx_exp.hash()));
        assert!(pool.contains(tx3.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn eviction_lower_priority_2d_evicted() {
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        // 2D tx with low priority added first
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(0)
            .max_priority_fee(100)
            .max_fee(200)
            .build();
        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        // Lower-priority 2D tx evicted even though expiring nonce tx is newer
        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_low.hash());
        assert!(!pool.contains(tx_low.hash()));
        assert!(pool.contains(tx_exp.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_eviction_order_evicts_lowest_priority() {
        let mut pool = eviction_test_pool();

        let tx_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_high = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(3_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_mid = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();

        let low_expiring_hash = tx_low
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let mid_expiring_hash = tx_mid
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let high_expiring_hash = tx_high
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_high.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_mid.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded.len(), 1);
        assert_eq!(pending.discarded[0].hash(), tx_low.hash());
        assert!(!pool.contains(tx_low.hash()));
        assert!(pool.contains(tx_mid.hash()));
        assert!(pool.contains(tx_high.hash()));
        assert_expiring_eviction_index_len(&mut pool, 2);
        assert_expiring_eviction_index_missing(&mut pool, low_expiring_hash);
        assert_expiring_eviction_index_contains(&mut pool, mid_expiring_hash);
        assert_expiring_eviction_index_contains(&mut pool, high_expiring_hash);
    }

    #[test]
    fn expiring_nonce_eviction_order_evicts_newer_same_priority() {
        let mut pool = eviction_test_pool();

        let tx_old_1 = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();
        let tx_old_2 = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();
        let tx_new = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();

        let new_expiring_hash = tx_new
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_old_1.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_old_2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_new.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded.len(), 1);
        assert_eq!(pending.discarded[0].hash(), tx_new.hash());
        assert!(pool.contains(tx_old_1.hash()));
        assert!(pool.contains(tx_old_2.hash()));
        assert!(!pool.contains(tx_new.hash()));
        assert_expiring_eviction_index_len(&mut pool, 2);
        assert_expiring_eviction_index_missing(&mut pool, new_expiring_hash);
    }

    #[test]
    fn expiring_nonce_tx_uses_separate_eviction_index() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let expiring_hash = tx
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(
            pool.test_regular_eviction_lens(),
            (0, 0),
            "expiring nonce txs should not be inserted into regular eviction orders"
        );
        assert_expiring_eviction_index_len(&mut pool, 1);
        assert_expiring_eviction_index_contains(&mut pool, expiring_hash);
    }

    #[test]
    fn expiring_nonce_tx_subject_to_eviction() {
        // Create pool with very small pending limit
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 3 expiring nonce transactions - should evict to maintain limit of 2
        for i in 0..3 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::MAX)
                .max_priority_fee(1_000_000_000 + i as u128 * 100_000_000)
                .max_fee(2_000_000_000 + i as u128 * 100_000_000)
                .build();
            let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);
            let _ = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);
        }

        // Should only have 2 transactions (evicted one to maintain limit)
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert!(
            pending <= 2,
            "Should have at most 2 pending transactions due to limit, got {pending}"
        );
        assert_eq!(queued, 0, "Should have 0 queued transactions");

        pool.assert_invariants();
    }

    #[test]
    fn remove_expiring_nonce_tx_decrements_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add two expiring nonce transactions
        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let tx1_hash = *valid_tx1.hash();
        let tx1_expiring_hash = valid_tx1
            .transaction
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        // Verify we have 2 pending
        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2, "Should have 2 pending transactions");
        assert_expiring_eviction_index_len(&mut pool, 2);

        // Remove one via hash
        let removed = pool.remove_transactions(std::iter::once(&tx1_hash));
        assert_eq!(removed.len(), 1, "Should remove exactly 1 transaction");

        // Verify pending count decremented
        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending, 1,
            "Should have 1 pending transaction after removal"
        );
        assert_expiring_eviction_index_len(&mut pool, 1);
        assert_expiring_eviction_index_missing(&mut pool, tx1_expiring_hash);

        // This will fail if pending_count wasn't decremented
        pool.assert_invariants();
    }

    #[test]
    fn remove_expiring_nonce_tx_by_hash_updates_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);
        let tx_hash = *valid_tx.hash();
        let expiring_hash = valid_tx
            .transaction
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1)
            .unwrap();

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1);
        assert_expiring_eviction_index_len(&mut pool, 1);
        assert_expiring_eviction_index_contains(&mut pool, expiring_hash);

        // Remove via remove_transactions (uses remove_transaction_by_hash_no_demote)
        let removed = pool.remove_transactions(std::iter::once(&tx_hash));
        assert_eq!(removed.len(), 1);

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_expiring_eviction_index_len(&mut pool, 0);
        assert_expiring_eviction_index_missing(&mut pool, expiring_hash);
    }

    #[test]
    fn remove_expiring_nonce_tx_by_sender_updates_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_expiring_eviction_index_len(&mut pool, 2);

        // Remove via remove_transactions_by_sender
        let removed = pool.remove_transactions_by_sender(sender);
        assert_eq!(removed.len(), 2);

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_expiring_eviction_index_len(&mut pool, 0);
    }

    #[test]
    fn test_rejected_2d_tx_does_not_leak_slot_entries() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 1,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        pool.sync_nonce_slot_index();
        assert_eq!(pool.slot_to_nonce_entry.len(), 1);

        for i in 2..12u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(0)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(
                result.is_err(),
                "tx with nonce_key {i} should be rejected by sender limit"
            );
        }

        pool.sync_nonce_slot_index();
        assert_eq!(
            pool.slot_to_nonce_entry.len(),
            1,
            "rejected txs with new nonce keys should not grow slot_to_nonce_entry"
        );
        pool.assert_invariants();
    }

    #[test_case::test_case(false ; "live updates")]
    #[test_case::test_case(true  ; "no updates")]
    fn best_transactions_live_new_tx(no_updates: bool) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add one tx before creating the iterator
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx0_hash = *tx0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();
        if no_updates {
            best.no_updates();
        }

        // Add a new tx from a different sender while iterator is active
        let sender2 = Address::random();
        let tx1 = TxBuilder::aa(sender2).nonce_key(U256::ZERO).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut yielded = HashSet::new();
        for tx in best {
            yielded.insert(*tx.hash());
        }

        assert!(
            yielded.contains(&tx0_hash),
            "should always yield pre-existing tx"
        );
        assert_eq!(
            yielded.contains(&tx1_hash),
            !no_updates,
            "new tx should only be yielded when live updates are enabled"
        );
    }

    #[test_case::test_case(2_000_000_000, true ; "replacement within yielded priority is processed")]
    #[test_case::test_case(6_000_000_000, false ; "replacement above yielded priority is stashed")]
    fn best_transactions_live_replacement_has_single_ordering_entry(
        replacement_priority: u128,
        replacement_is_yielded: bool,
    ) {
        let mut pool = AA2dPool::default();
        let sender_a = Address::random();
        let sender_b = Address::random();
        let sender_c = Address::random();

        let tx_a = TxBuilder::aa(sender_a)
            .nonce_key(U256::ZERO)
            .max_priority_fee(5_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_a_hash = *tx_a.hash();
        let tx_b = TxBuilder::aa(sender_b)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_c = TxBuilder::aa(sender_c)
            .nonce_key(U256::ZERO)
            .max_priority_fee(500_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_c_hash = *tx_c.hash();

        for tx in [tx_a, tx_b, tx_c] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut best = pool.best_transactions();
        assert_eq!(*best.next().unwrap().hash(), tx_a_hash);

        let replacement = TxBuilder::aa(sender_b)
            .nonce_key(U256::ZERO)
            .max_priority_fee(replacement_priority)
            .max_fee(60_000_000_000)
            .build();
        let replacement_hash = *replacement.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(replacement, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        best.add_new_transactions();

        let id_b = AA2dTransactionId::new(AASequenceId::new(sender_b, U256::ZERO), 0);
        let indep_ids = best.test_live_independent_ids();
        let unique_ids: HashSet<_> = indep_ids.iter().copied().collect();
        assert_eq!(
            indep_ids.len(),
            unique_ids.len(),
            "each transaction ID must have at most one ordering entry"
        );
        assert_eq!(
            indep_ids.iter().filter(|id| **id == id_b).count(),
            usize::from(replacement_is_yielded),
            "the replacement ID must have at most one ordering entry"
        );

        let remaining: Vec<_> = best.map(|tx| *tx.hash()).collect();
        let expected = if replacement_is_yielded {
            vec![replacement_hash, tx_c_hash]
        } else {
            vec![tx_c_hash]
        };
        assert_eq!(remaining, expected);
    }

    #[test]
    fn best_transactions_live_promoted() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Insert tx with nonce=1 (queued due to gap)
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Create iterator — snapshot is empty (tx1 is queued)
        let mut best = pool.best_transactions();
        assert!(best.next().is_none(), "no pending txs yet");

        // Fill the gap with nonce=0, promoting tx1
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        let tx0_hash = *tx0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut yielded = HashSet::new();
        for tx in best {
            yielded.insert(*tx.hash());
        }

        assert_eq!(yielded.len(), 2, "should yield both tx0 and promoted tx1");
        assert!(yielded.contains(&tx0_hash));
        assert!(yielded.contains(&tx1_hash));
    }

    #[test]
    fn best_transactions_live_gapped_unblock_higher_fee_not_promoted() {
        // Scenario: tx at nonce=1 is queued (gap). A new tx arrives at nonce=0 that fills the
        // gap but has higher priority than the last yielded tx. The gap-filler should be stashed
        // (not added to `independent`) so neither nonce=0 nor nonce=1 gets yielded.
        let mut pool = AA2dPool::default();

        let sender_low = Address::random();
        let sender_gapped = Address::random();

        // Add a low-priority tx from sender_low so the iterator has something to yield first.
        // max_fee must exceed the T1 base fee (20 gwei) so that effective_tip > 0.
        let tx_low = TxBuilder::aa(sender_low)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add a gapped tx (nonce=1) for sender_gapped — this will be queued.
        let tx_n1 = TxBuilder::aa(sender_gapped)
            .nonce_key(U256::ZERO)
            .nonce(1)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_n1_hash = *tx_n1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_n1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Create iterator and yield the low-priority tx to set `last_priority`.
        let mut best = pool.best_transactions();
        let first = best.next();
        assert!(first.is_some(), "should yield the low-priority tx");

        // Now fill the gap with nonce=0 that has HIGHER priority than the already-yielded tx.
        let tx_n0 = TxBuilder::aa(sender_gapped)
            .nonce_key(U256::ZERO)
            .nonce(0)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_n0_hash = *tx_n0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_n0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Neither nonce=0 nor nonce=1 should be yielded because nonce=0's priority is higher
        // than what was already yielded, so it gets stashed rather than added to `independent`.
        let remaining: Vec<_> = best.map(|tx| *tx.hash()).collect();
        assert!(
            !remaining.contains(&tx_n0_hash),
            "gap-filler with higher fee must not be yielded"
        );
        assert!(
            !remaining.contains(&tx_n1_hash),
            "gapped tx must not be promoted when gap-filler is stashed"
        );
    }

    #[test]
    fn best_transactions_live_expiring_nonce() {
        let mut pool = AA2dPool::default();

        let mut best = pool.best_transactions();

        // Add expiring nonce tx while iterator is active
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        let tx_hash = *tx.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let first = best.next();
        assert!(first.is_some(), "should yield the expiring nonce tx");
        assert_eq!(*first.unwrap().hash(), tx_hash);
        assert!(best.next().is_none());
    }
}
