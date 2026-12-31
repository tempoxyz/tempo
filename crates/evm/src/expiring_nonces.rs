//! Out-of-state expiring nonce set and its commitment.
//!
//! Replay hashes are grouped into buckets by the transaction's `valid_before` second. Each bucket
//! is a Merkle Patricia Trie keyed by replay hash, and the set root is a Merkle Patricia Trie keyed
//! by `valid_before` (as eight big-endian bytes) whose values are the RLP-encoded bucket roots.
//!
//! A replay hash commits to its transaction's `valid_before`, so a replay always lands in the
//! bucket of the original, and a whole bucket expires at once when the block timestamp reaches its
//! second instead of evicting entries one by one.
//!
//! Before T16 the set runs in shadow mode next to the `NonceManager` ring: the ring stays
//! authoritative, and every block's expiring nonce transactions are checked against and inserted
//! into the set, so the two can be compared. From T16 (TIP-1173) the set is authoritative: the
//! block executor rejects replays against it, the ring is no longer written, and the set root is
//! committed in the block header's `expiring_nonce_root`.
//!
//! The set starts empty at the first T16 block, so its root is verifiable from headers alone.
//! Entries recorded before T16 stay in the frozen `expiringNonceSeen` map, which the handler still
//! reads during the first `MAX_EXPIRY_SECS` after activation (see [`in_activation_window`]).
//!
//! [`PartialExpiringNonceSet`] verifies a block's set transition statelessly from a pool of trie nodes, for the
//! zone prover.

mod cached_trie;
use cached_trie::{ReplayTrie, outer_branch, outer_leaf};
mod witness;
pub use witness::{BlockParams, PartialExpiringNonceSet, WitnessError, WitnessTrie};

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use alloy_consensus::transaction::TxHashRef;
use alloy_primitives::{Address, B256, Keccak256, U256};
use imbl::OrdMap;
use parking_lot::Mutex;
use rayon::prelude::{IntoParallelRefIterator, IntoParallelRefMutIterator, ParallelIterator};
use reth_evm::{BlockExecutionError, BlockValidationError};
use reth_trie_common::{EMPTY_ROOT_HASH, HashBuilder, Nibbles, RlpNode};
use reth_trie_sparse::errors::SparseTrieError;
use schnellru::{ByLength, LruMap};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_primitives::TempoTxEnvelope;
use tracing::{debug, error, trace};

const REPLAY_BUCKET_BATCH: usize = 24;
const REPLAY_BUCKET_WORKERS: usize = 2;
const HOT_RECOVERY_CHUNK: usize = 8;
const HOT_RECOVERY_LIMIT: usize = 128;
const SMALL_REPLAY_LIMIT: usize = 32;
const INLINE_BLOCK_LIMIT: usize = 64;
const MAX_INLINE_BUCKETS: usize = 4;

/// Number of unpinned assembled payloads (RPC pending blocks) whose sets are kept. Nothing builds
/// on them, so evicting one costs at most a recomputation.
const UNPINNED_CAPACITY: u32 = 16;

/// RLP value stored for every replay hash: trie leaves cannot be empty.
const PRESENT: [u8; 1] = [0x01];

/// Replay-protection entry of one expiring nonce transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpiringNonce {
    /// Replay hash, as the handler computes it for the active fork.
    pub hash: B256,
    /// The transaction's `valid_before`, which selects its bucket.
    pub valid_before: u64,
}

impl ExpiringNonce {
    /// Returns the entry of `tx` signed by `sender` under `spec`, or `None` when `tx` doesn't
    /// use expiring nonce replay protection.
    ///
    /// Matches the handler: expiring nonces start at T1, and T1B switches the replay hash from the
    /// transaction hash to the sender-scoped transaction identifier.
    pub fn from_tx(tx: &TempoTxEnvelope, sender: Address, spec: TempoHardfork) -> Option<Self> {
        if !spec.is_t1() {
            return None;
        }
        let aa = tx.as_aa().filter(|aa| aa.tx().is_expiring_nonce_tx())?;
        // The handler rejects expiring nonce transactions without `valid_before`.
        let valid_before = aa.tx().valid_before?.get();
        let hash = if spec.is_t1b() {
            tx.unique_tx_identifier(sender)
        } else {
            *tx.tx_hash()
        };
        Some(Self { hash, valid_before })
    }

    /// Returns the entries of `block`'s transactions under `spec`, in block order.
    pub fn from_block(
        block: &reth_primitives_traits::RecoveredBlock<tempo_primitives::Block>,
        spec: TempoHardfork,
    ) -> Vec<Self> {
        block
            .transactions_with_sender()
            .filter_map(|(sender, tx)| Self::from_tx(tx, *sender, spec))
            .collect()
    }
}

/// Errors from updating an [`ExpiringNonceSet`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bucket trie asked for a proof. Buckets are built from empty and always fully revealed,
    /// so this is an invariant violation.
    #[error("expiring nonce bucket {valid_before} is not fully revealed")]
    BlindedBucket {
        /// The bucket's `valid_before` second.
        valid_before: u64,
    },
    /// The bucket trie rejected an update.
    #[error("expiring nonce bucket trie update failed")]
    Trie(#[from] SparseTrieError),
}

/// The set of unexpired replay hashes at one block, with its root.
///
/// Snapshots share the ordered bucket map and bucket tries; updates copy only touched paths.
#[derive(Debug, Clone)]
pub struct ExpiringNonceSet {
    buckets: OrdMap<u64, Arc<Bucket>>,
    live_entries: usize,
    outer_groups: OrdMap<u64, OuterGroup>,
    outer_parents: OrdMap<u64, OuterGroup>,
    dirty_groups: BTreeSet<u64>,
    root: B256,
    /// Whether the set was derived under T16 rules. A pre-T16 (shadow) set is not the parent set
    /// of the first T16 block, which starts empty.
    authoritative: bool,
    /// Whether buckets keep their replay hashes for [`Self::witness`]. Only nodes that serve
    /// expiring nonce witnesses (zone nodes) need them; the bucket tries cannot list their leaves.
    witness_keys: bool,
}

impl Default for ExpiringNonceSet {
    fn default() -> Self {
        Self {
            buckets: OrdMap::new(),
            live_entries: 0,
            outer_groups: OrdMap::new(),
            outer_parents: OrdMap::new(),
            dirty_groups: BTreeSet::new(),
            root: EMPTY_ROOT_HASH,
            authoritative: false,
            witness_keys: false,
        }
    }
}

impl ExpiringNonceSet {
    /// Returns the set's root.
    pub const fn root(&self) -> B256 {
        self.root
    }

    /// Returns whether the set was derived under T16 rules.
    pub const fn is_authoritative(&self) -> bool {
        self.authoritative
    }

    /// Marks the set as derived under T16 rules, or not.
    pub fn set_authoritative(&mut self, authoritative: bool) {
        self.authoritative = authoritative;
    }

    /// Returns this set as the parent set of a block, under T16 rules when `authoritative`.
    ///
    /// The first T16 block starts from an empty set, so a pre-T16 (shadow) set is replaced by an
    /// empty one when `authoritative`.
    pub fn for_block(self, authoritative: bool) -> Self {
        if authoritative && !self.authoritative {
            return Self {
                authoritative,
                witness_keys: self.witness_keys,
                ..Self::default()
            };
        }
        Self {
            authoritative,
            ..self
        }
    }

    /// Returns whether the set keeps the replay hashes [`Self::witness`] needs.
    pub const fn has_witness_keys(&self) -> bool {
        self.witness_keys
    }

    /// Keeps the replay hashes of entries inserted from now on, for [`Self::witness`].
    pub fn retain_witness_keys(mut self) -> Self {
        self.witness_keys = true;
        self
    }

    /// Returns whether `tx`, signed by `sender` under `spec`, is an expiring nonce transaction
    /// already in the set.
    pub fn contains_tx(&self, tx: &TempoTxEnvelope, sender: Address, spec: TempoHardfork) -> bool {
        ExpiringNonce::from_tx(tx, sender, spec).is_some_and(|entry| self.contains(&entry))
    }

    /// Returns whether `entry` is in the set.
    pub fn contains(&self, entry: &ExpiringNonce) -> bool {
        self.buckets
            .get(&entry.valid_before)
            .is_some_and(|bucket| bucket.trie.contains(&entry.hash))
    }

    /// Drops every bucket with `valid_before <= timestamp` and recomputes the root.
    pub fn expire(&mut self, timestamp: u64) {
        self.drop_expired(timestamp);
        self.refresh_root();
    }

    fn drop_expired(&mut self, timestamp: u64) {
        if self
            .buckets
            .get_min()
            .is_none_or(|(expiry, _)| *expiry > timestamp)
        {
            return;
        }
        if self
            .buckets
            .get_max()
            .is_some_and(|(expiry, _)| *expiry <= timestamp)
        {
            self.buckets = OrdMap::new();
            self.live_entries = 0;
            self.outer_groups = OrdMap::new();
            self.outer_parents = OrdMap::new();
            self.dirty_groups.clear();
            self.root = EMPTY_ROOT_HASH;
            return;
        }
        // Removing the expired prefix preserves sharing of the live part of the map.
        while let Some(expiry) = self.buckets.get_min().map(|(expiry, _)| *expiry)
            && expiry <= timestamp
        {
            if let Some(bucket) = self.buckets.remove(&expiry) {
                self.live_entries -= bucket.len;
            }
            self.dirty_groups.insert(expiry >> 4);
        }
    }

    fn refresh_root(&mut self) {
        if self.dirty_groups.is_empty() {
            return;
        }

        let groups = std::mem::take(&mut self.dirty_groups);
        self.refresh_ordered_groups(groups);
    }

    fn refresh_ordered_groups(&mut self, groups: impl IntoIterator<Item = u64>) {
        let mut dirty_parents = smallvec::SmallVec::<[u64; 4]>::new();
        for group in groups {
            let first = group << 4;
            if dirty_parents.last() != Some(&(group >> 4)) {
                dirty_parents.push(group >> 4);
            }
            let buckets = self.buckets.range(first..=(first | 15));
            if let Some(node) = Self::outer_group(first, buckets) {
                self.outer_groups.insert(group, node);
            } else {
                self.outer_groups.remove(&group);
            }
        }
        self.refresh_outer_parents(dirty_parents);
    }

    fn outer_group<'a>(
        first: u64,
        buckets: impl Iterator<Item = (&'a u64, &'a Arc<Bucket>)>,
    ) -> Option<OuterGroup> {
        let mut buckets = buckets.peekable();
        let first_bucket = buckets.next()?;
        if buckets.peek().is_none() {
            return Some(OuterGroup::Leaf(*first_bucket.0, first_bucket.1.root));
        }
        let root = outer_branch(
            std::iter::once(first_bucket)
                .chain(buckets)
                .map(|(&k, b)| ((k & 15) as usize, &b.outer_leaf)),
        );
        Some(OuterGroup::Branch(first, 15, root))
    }

    fn refresh_outer_parents(&mut self, dirty_parents: impl IntoIterator<Item = u64>) {
        for parent in dirty_parents {
            let first = parent << 4;
            let mut children = self.outer_groups.range(first..=(first | 15)).peekable();
            let node = match children.next() {
                None => {
                    self.outer_parents.remove(&parent);
                    continue;
                }
                Some((_, &node)) if children.peek().is_none() => node,
                Some(head) => {
                    let root = OuterGroup::parent_branch(
                        std::iter::once(head)
                            .chain(children)
                            .map(|(&group, &node)| ((group & 15) as usize, node)),
                    );
                    OuterGroup::Branch(parent << 8, 14, root)
                }
            };
            self.outer_parents.insert(parent, node);
        }
        let mut builder = HashBuilder::default();
        for node in self.outer_parents.values() {
            node.add(&mut builder, 0);
        }
        self.root = builder.root();
    }

    /// Returns the number of live entries in the set.
    pub const fn len(&self) -> usize {
        self.live_entries
    }

    /// Returns whether the set holds no entries.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Returns the number of non-empty buckets.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Advances the set to a block at `timestamp` containing `entries`.
    ///
    /// Drops every bucket with `valid_before <= timestamp`, inserts `entries`, and recomputes the
    /// root. Returns the entries that were already in the set: replays the set would have rejected.
    pub fn apply(
        &mut self,
        timestamp: u64,
        entries: &[ExpiringNonce],
    ) -> Result<Vec<ExpiringNonce>, Error> {
        self.apply_inner(timestamp, entries, true)
    }

    // A single entry can update its bucket without allocating replay or grouping tables.
    fn apply_one(&mut self, timestamp: u64, entry: ExpiringNonce, check_replay: bool) -> bool {
        self.drop_expired(timestamp);
        if check_replay && self.contains(&entry) {
            return false;
        }
        let bucket = Arc::make_mut(self.buckets.entry(entry.valid_before).or_default());
        bucket.len += 1;
        self.live_entries += 1;
        if self.witness_keys {
            bucket.keys.push(Arc::from([entry.hash]));
        }
        let mut hash = [entry.hash];
        bucket.trie.insert(&mut hash, false);
        bucket.root = bucket.trie.root();
        bucket.outer_leaf = outer_leaf(bucket.root, None);
        let group = entry.valid_before >> 4;
        if self.dirty_groups.is_empty() {
            self.refresh_ordered_groups([group]);
        } else {
            self.dirty_groups.insert(group);
            self.refresh_root();
        }
        true
    }

    /// Like [`Self::apply`] for entries already checked against this set, as the block executor
    /// does before each transaction: skips the per-entry lookups in the existing buckets.
    fn apply_checked(&mut self, timestamp: u64, entries: &[ExpiringNonce]) -> Result<(), Error> {
        if let &[entry] = entries {
            self.apply_one(timestamp, entry, false);
            return Ok(());
        }
        self.apply_inner(timestamp, entries, false).map(|_| ())
    }

    fn apply_inner(
        &mut self,
        timestamp: u64,
        entries: &[ExpiringNonce],
        check_replays: bool,
    ) -> Result<Vec<ExpiringNonce>, Error> {
        self.drop_expired(timestamp);

        let mut replays = Vec::new();
        let mut seen = HashSet::new();
        let mut updates = BTreeMap::<u64, Vec<B256>>::new();
        let mut added = 0;
        for entry in entries {
            let pending = updates.entry(entry.valid_before).or_default();
            if check_replays && (self.contains(entry) || !seen.insert(*entry)) {
                replays.push(*entry);
                continue;
            }
            pending.push(entry.hash);
            added += 1;
        }

        updates.retain(|_, leaves| !leaves.is_empty());
        self.dirty_groups
            .extend(updates.keys().map(|expiry| expiry >> 4));
        let witness_keys = self.witness_keys;
        let internal_parallelism = updates.len() <= 4;
        let update_bucket = |bucket: &mut Arc<Bucket>, leaves: &mut Vec<B256>| {
            let bucket = Arc::make_mut(bucket);
            bucket.len += leaves.len();
            if witness_keys {
                bucket.keys.push(Arc::from(leaves.as_slice()));
            }
            let parallel = internal_parallelism && leaves.len() >= 8;
            bucket.trie.insert(leaves, parallel);
            bucket.root = bucket.trie.root();
            bucket.outer_leaf = outer_leaf(bucket.root, None);
        };

        if updates.len() <= 1 {
            for (valid_before, mut leaves) in updates {
                update_bucket(self.buckets.entry(valid_before).or_default(), &mut leaves);
            }
        } else {
            // Take the handles so reconstructing an owned set does not force trie snapshots.
            let mut jobs = updates
                .into_iter()
                .map(|(valid_before, leaves)| {
                    (
                        valid_before,
                        self.buckets.remove(&valid_before).unwrap_or_default(),
                        leaves,
                    )
                })
                .collect::<Vec<_>>();
            jobs.par_iter_mut()
                .for_each(|(_, bucket, leaves)| update_bucket(bucket, leaves));
            for (valid_before, bucket, _) in jobs {
                self.buckets.insert(valid_before, bucket);
            }
        }

        self.live_entries += added;
        self.refresh_root();
        Ok(replays)
    }
}

/// Expiring nonce set snapshots by block hash, shared by block execution, payload building and
/// assembly, the transaction pool, and the node task that follows the canonical chain.
///
/// Retention follows finality, not recency. Consensus only builds on the finalized block or on
/// unfinalized blocks, so every set a future block can start from is either:
///
/// - the set of an unfinalized block this node executed or built: pinned
///   until finality passes its height, on every branch; or
/// - the set of a canonical (finalized or persisted) block: kept, or rebuilt from the provider
///   through the [`ExpiringNonceSets::set_rebuilder`] hook when it is missing (after a restart).
///
/// Sets of payloads that nothing builds on (RPC pending blocks) live in a small LRU instead.
#[derive(Clone)]
pub struct ExpiringNonceSets {
    inner: Arc<Mutex<Snapshots>>,
    rebuilder: Arc<std::sync::OnceLock<Rebuilder>>,
    spec_slot: Arc<Mutex<Option<(B256, Arc<SpeculativeReplay>)>>>,
}

/// Rebuilds the set at a canonical block hash, returning its block number with it.
type Rebuilder = Box<dyn Fn(B256) -> Option<(u64, ExpiringNonceSet)> + Send + Sync>;

impl core::fmt::Debug for ExpiringNonceSets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("ExpiringNonceSets")
            .field("pinned", &inner.pinned.len())
            .field("staged", &inner.staged.len())
            .field("finalized", &inner.finalized)
            .finish_non_exhaustive()
    }
}

impl Default for ExpiringNonceSets {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Snapshots {
                pinned: BTreeMap::new(),
                unpinned: LruMap::new(ByLength::new(UNPINNED_CAPACITY)),
                staged: HashMap::default(),
                finalized: None,
                witness_keys: false,
            })),
            rebuilder: Default::default(),
            spec_slot: Default::default(),
        }
    }
}

/// The recovered entries and optional trie work for one sealed block. The executor only
/// consumes results matching its committed entries and always verifies the header root.
pub(crate) struct SpeculativeReplay {
    base: ExpiringNonceSet,
    timestamp: u64,
    spec: TempoHardfork,
    entries: smallvec::SmallVec<[OnceLock<ExpiringNonce>; 1]>,
    remaining: AtomicUsize,
    short: Option<ShortReplay>,
    checked_absence: Option<Vec<AtomicBool>>,
    result: OnceLock<(smallvec::SmallVec<[ExpiringNonce; 4]>, ExpiringNonceSet)>,
}

// Construct independent bucket updates while signature recovery is still in flight.
// Wide replays submit ready buckets in groups, not one task per bucket.
struct ShortReplay {
    lookup: Vec<usize>,
    buckets: Vec<RecoveringBucket>,
    remaining: AtomicUsize,
    inline: bool,
    ready_batch: Option<Box<Mutex<ReadyBuckets>>>,
    bounded: bool,
    hot: Option<(usize, Box<Mutex<HotCheckpoint>>)>,
}

#[derive(Default)]
struct HotCheckpoint {
    applied: usize,
    running: bool,
    rejected: bool,
    // Recovery can publish nonces out of order. Keep the actual arrival order so
    // the execution thread can reuse a completed version even if recovery stalls.
    recovered: smallvec::SmallVec<[usize; 32]>,
    bucket: Option<Arc<Bucket>>,
}

#[derive(Default)]
struct ReadyBuckets {
    slots: smallvec::SmallVec<[usize; REPLAY_BUCKET_BATCH]>,
    submitted: usize,
    workers: usize,
}

struct RecoveringBucket {
    valid_before: u64,
    indices: smallvec::SmallVec<[usize; 4]>,
    remaining: AtomicUsize,
    sole_group_write: bool,
    result: OnceLock<RecoveredBucket>,
}

struct RecoveredBucket {
    bucket: Arc<Bucket>,
    group: Option<OuterGroup>,
}

impl ShortReplay {
    fn new(
        block_txs: usize,
        expiries: &[Option<u64>],
        expiry_window: Option<std::ops::RangeInclusive<u64>>,
    ) -> Option<Self> {
        let expected = expiries.len();
        let bounded = expiry_window.is_some();
        if !bounded
            && (block_txs > INLINE_BLOCK_LIMIT || !(2..=SMALL_REPLAY_LIMIT).contains(&expected))
        {
            return None;
        }
        let mut groups = BTreeMap::<_, smallvec::SmallVec<[usize; 4]>>::new();
        for (i, expiry) in expiries.iter().copied().enumerate() {
            let expiry = expiry?;
            if let Some(window) = &expiry_window
                && !window.contains(&expiry)
            {
                return None;
            }
            groups.entry(expiry).or_default().push(i);
        }
        let mut lookup = vec![0; expected];
        let mut buckets = Vec::with_capacity(groups.len());
        let mut prior = None;
        let mut groups = groups.into_iter().enumerate().peekable();
        while let Some((slot, (valid_before, indices))) = groups.next() {
            let group = valid_before >> 4;
            let collides_next = groups
                .peek()
                .is_some_and(|(_, (expiry, _))| expiry >> 4 == group);
            let sole_group_write = !bounded && prior != Some(group) && !collides_next;
            prior = Some(group);
            for i in &indices {
                lookup[*i] = slot;
            }
            buckets.push(RecoveringBucket {
                valid_before,
                remaining: AtomicUsize::new(indices.len()),
                indices,
                sole_group_write,
                result: OnceLock::new(),
            });
        }
        let hot = (24..=HOT_RECOVERY_LIMIT)
            .contains(&expected)
            .then(|| {
                buckets.iter().position(|work| {
                    work.indices.len() >= (2 * HOT_RECOVERY_CHUNK).max(expected.div_ceil(2))
                })
            })
            .flatten()
            .map(|slot| (slot, Box::new(Mutex::default())));
        Some(Self {
            lookup,
            remaining: AtomicUsize::new(buckets.len()),
            buckets,
            inline: !bounded,
            ready_batch: bounded.then(|| Box::new(Mutex::default())),
            bounded,
            hot,
        })
    }

    fn recovered(&self, job: &Arc<SpeculativeReplay>, index: usize) {
        let slot = self.lookup[index];
        let work = &self.buckets[slot];
        if let Some((hot_slot, progress)) = &self.hot
            && slot == *hot_slot
        {
            self.record_hot(job, index, slot, progress);
            return;
        }
        if work.remaining.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let slots = if let Some(batch) = &self.ready_batch {
            let mut batch = batch.lock();
            batch.slots.push(slot);
            batch.submitted += 1;
            let spawn_batch = REPLAY_BUCKET_BATCH;
            let hot_workers = usize::from(self.hot.is_some());
            // The separately streamed bucket does not submit a regular batch job.
            if batch.slots.len() < spawn_batch && batch.submitted + hot_workers < self.buckets.len()
            {
                return;
            }
            if self.bounded {
                if batch.workers >= REPLAY_BUCKET_WORKERS - hot_workers {
                    return;
                }
                batch.workers += 1;
                smallvec::SmallVec::new()
            } else {
                std::mem::take(&mut batch.slots)
            }
        } else {
            smallvec::smallvec![slot]
        };
        let job = Arc::clone(job);
        let compute = move || {
            let mut slots = slots;
            let Some(short) = &job.short else { return };
            let mut complete = false;
            loop {
                // An input can contribute at most one queued job per admissible expiry second.
                // Stop draining atomically with the empty check so a concurrent submit can wake us.
                if let Some(batch) = short.ready_batch.as_ref().filter(|_| short.bounded) {
                    let mut batch = batch.lock();
                    if batch.slots.is_empty() {
                        batch.workers -= 1;
                        break;
                    }
                    let take = batch.slots.len().min(REPLAY_BUCKET_BATCH);
                    slots.extend(batch.slots.drain(..take));
                }
                for slot in slots.drain(..) {
                    let work = &short.buckets[slot];
                    if let Some(bucket) = work.derive(&job)
                        && work.result.set(bucket).is_ok()
                    {
                        complete |= short.remaining.fetch_sub(1, Ordering::AcqRel) == 1;
                    }
                }
                if !short.bounded {
                    break;
                }
            }
            if !complete {
                return;
            }
            short.publish_complete(&job);
        };
        if self.inline {
            compute();
        } else {
            rayon::spawn_fifo(compute);
        }
    }

    fn publish_complete(&self, job: &SpeculativeReplay) {
        let Some((set, _)) = self.assemble(job, 0, false) else {
            return;
        };
        let Some(entries) = job
            .entries
            .iter()
            .map(|entry| entry.get().copied())
            .collect::<Option<smallvec::SmallVec<_>>>()
        else {
            return;
        };
        let _ = job.result.set((entries, set));
    }

    fn record_hot(
        &self,
        job: &Arc<SpeculativeReplay>,
        index: usize,
        slot: usize,
        hot: &Mutex<HotCheckpoint>,
    ) {
        let work = &self.buckets[slot];
        let total = work.indices.len();
        let mut state = hot.lock();
        state.recovered.push(index);
        let received = state.recovered.len();
        if received != total && received - state.applied < HOT_RECOVERY_CHUNK {
            return;
        }
        if state.running || state.rejected {
            return;
        }
        state.running = true;
        drop(state);

        let job = Arc::clone(job);
        let compute = move || {
            let Some(short) = &job.short else { return };
            let Some((_, hot)) = &short.hot else { return };
            let work = &short.buckets[slot];
            let total = work.indices.len();
            loop {
                let (upto, previous, indices) = {
                    let mut state = hot.lock();
                    let accepted = state.recovered.len();
                    if state.applied == total
                        || (accepted != total && accepted - state.applied < HOT_RECOVERY_CHUNK)
                    {
                        state.running = false;
                        return;
                    }
                    let upto = accepted.min(state.applied + HOT_RECOVERY_CHUNK);
                    let indices = smallvec::SmallVec::<[usize; HOT_RECOVERY_CHUNK]>::from_slice(
                        &state.recovered[state.applied..upto],
                    );
                    (upto, state.bucket.clone(), indices)
                };
                // Recovery has not passed consensus replay checks yet. A published
                // bucket lets the EVM skip the parent lookup, so reject parent and
                // intra-bucket duplicates before publishing speculative work.
                let Some(next) = work.extend_hot(&job, previous, &indices, true) else {
                    let mut state = hot.lock();
                    state.running = false;
                    state.rejected = true;
                    return;
                };
                {
                    let mut state = hot.lock();
                    state.applied = upto;
                    state.bucket = Some(Arc::clone(&next));
                }
                if upto == total {
                    let mut next = next;
                    let bucket = Arc::make_mut(&mut next);
                    bucket.root = bucket.trie.root();
                    bucket.outer_leaf = outer_leaf(bucket.root, None);
                    if work
                        .result
                        .set(RecoveredBucket {
                            bucket: next,
                            group: None,
                        })
                        .is_ok()
                    {
                        if short.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                            short.publish_complete(&job);
                        }
                    }
                }
            }
        };
        rayon::spawn_fifo(compute);
    }

    fn assemble(
        &self,
        job: &SpeculativeReplay,
        max_help: usize,
        partial: bool,
    ) -> Option<(ExpiringNonceSet, usize)> {
        let missing = self
            .buckets
            .iter()
            .filter(|work| work.result.get().is_none())
            .count();
        let mut prepared = if missing > max_help {
            if !partial || missing == self.buckets.len() {
                return None;
            }
            let missing_work = self
                .buckets
                .iter()
                .enumerate()
                .filter(|(_, work)| work.result.get().is_none())
                .collect::<Vec<_>>();
            // Resolve only unfinished buckets on the caller's Rayon pool. Recheck readiness
            // before deriving so we can consume results that arrived while the group was queued.
            let derive = |&(index, work): &(usize, &RecoveringBucket)| {
                Some((
                    index,
                    match work.result.get() {
                        Some(ready) => (false, Arc::clone(&ready.bucket), ready.group),
                        None => {
                            let computed = work.derive(job)?;
                            (true, computed.bucket, computed.group)
                        }
                    },
                ))
            };
            let prepared = if missing_work.len() >= 8 {
                missing_work
                    .par_iter()
                    .map(derive)
                    .collect::<Option<Vec<_>>>()?
            } else {
                missing_work
                    .iter()
                    .map(derive)
                    .collect::<Option<Vec<_>>>()?
            };
            // Rayon preserves the indexed input order for Vec internally, but Option's
            // specialized collection need not expose that property to the merge.
            let mut prepared = prepared;
            prepared.sort_unstable_by_key(|(index, _)| *index);
            prepared.into_iter().peekable()
        } else {
            Vec::new().into_iter().peekable()
        };
        let mut set = job.base.clone();
        set.drop_expired(job.timestamp);
        let mut prepared_parents = smallvec::SmallVec::<[u64; 4]>::new();
        let mut helped = 0;
        for (index, work) in self.buckets.iter().enumerate() {
            let (derived, bucket, outer_group) = if let Some((slot, _)) = prepared.peek()
                && *slot == index
            {
                prepared.next()?.1
            } else if let Some(ready) = work.result.get() {
                (false, Arc::clone(&ready.bucket), ready.group)
            } else {
                let owned = work.derive(job)?;
                (true, owned.bucket, owned.group)
            };
            helped += usize::from(derived);
            let len = bucket.len;
            let previous = set.buckets.insert(work.valid_before, bucket);
            set.live_entries += len - previous.map_or(0, |bucket| bucket.len);
            let group = work.valid_before >> 4;
            if let Some(node) = outer_group {
                set.outer_groups.insert(group, node);
                set.dirty_groups.remove(&group);
                let parent = group >> 4;
                if prepared_parents.last() != Some(&parent) {
                    prepared_parents.push(parent);
                }
            } else {
                set.dirty_groups.insert(group);
            }
        }
        if set.dirty_groups.is_empty() {
            set.refresh_outer_parents(prepared_parents);
        } else {
            // A parent may contain both newly prepared and ordinary dirty groups.
            set.refresh_root();
            if !prepared_parents.is_empty() {
                set.refresh_outer_parents(prepared_parents);
            }
        }
        Some((set, helped))
    }
}

impl RecoveringBucket {
    fn extend_hot(
        &self,
        job: &SpeculativeReplay,
        previous: Option<Arc<Bucket>>,
        indices: &[usize],
        check_replays: bool,
    ) -> Option<Arc<Bucket>> {
        let mut bucket = previous.unwrap_or_else(|| {
            job.base
                .buckets
                .get(&self.valid_before)
                .cloned()
                .unwrap_or_default()
        });
        let mut hashes = smallvec::SmallVec::<[B256; HOT_RECOVERY_CHUNK]>::new();
        for index in indices {
            let entry = job.entries[*index].get()?;
            if entry.valid_before != self.valid_before
                || (check_replays
                    && (bucket.trie.contains(&entry.hash) || hashes.contains(&entry.hash)))
            {
                return None;
            }
            hashes.push(entry.hash);
        }
        let updated = Arc::make_mut(&mut bucket);
        updated.len += hashes.len();
        if job.base.witness_keys && !hashes.is_empty() {
            updated.keys.push(Arc::from(hashes.as_slice()));
        }
        let parallel = hashes.len() >= HOT_RECOVERY_LIMIT;
        updated.trie.insert(&mut hashes, parallel);
        Some(bucket)
    }

    fn derive(&self, job: &SpeculativeReplay) -> Option<RecoveredBucket> {
        if let Some(short) = job.short.as_ref()
            && let Some((slot, progress)) = &short.hot
            && std::ptr::eq(self, &short.buckets[*slot])
        {
            // Finish only reaches this path after matching the entire committed sequence.
            let mut remaining = smallvec::SmallVec::<[usize; HOT_RECOVERY_LIMIT]>::new();
            let (previous, indices) = if let Some(state) = progress.try_lock() {
                let mut applied = [false; HOT_RECOVERY_LIMIT];
                for &i in &state.recovered[..state.applied] {
                    applied[i] = true;
                }
                remaining.extend(self.indices.iter().copied().filter(|&i| !applied[i]));
                (state.bucket.clone(), remaining.as_slice())
            } else {
                (None, self.indices.as_slice())
            };
            let mut bucket = self.extend_hot(job, previous, indices, false)?;
            let updated = Arc::make_mut(&mut bucket);
            updated.root = updated.trie.root();
            updated.outer_leaf = outer_leaf(updated.root, None);
            return Some(RecoveredBucket {
                bucket,
                group: None,
            });
        }
        if self.valid_before <= job.timestamp {
            return None;
        }
        let mut bucket = job
            .base
            .buckets
            .get(&self.valid_before)
            .cloned()
            .unwrap_or_default();
        let mut hashes = smallvec::SmallVec::<[B256; 4]>::new();
        let bounded = job.short.as_ref().is_some_and(|short| short.bounded);
        for i in &self.indices {
            let entry = job.entries[*i].get()?;
            let known_absent = bounded
                && job
                    .checked_absence
                    .as_ref()
                    .is_some_and(|flags| flags[*i].load(Ordering::Acquire));
            if entry.valid_before != self.valid_before
                || (!known_absent && bucket.trie.contains(&entry.hash))
                || (!bounded && hashes.contains(&entry.hash))
            {
                return None;
            }
            hashes.push(entry.hash);
        }
        if bounded {
            hashes.sort_unstable();
            if hashes.windows(2).any(|pair| pair[0] == pair[1]) {
                return None;
            }
        }
        let updated = Arc::make_mut(&mut bucket);
        updated.len += hashes.len();
        if job.base.witness_keys {
            updated.keys.push(Arc::from(hashes.as_slice()));
        }
        updated.trie.insert(&mut hashes, self.indices.len() >= 8);
        updated.root = updated.trie.root();
        updated.outer_leaf = outer_leaf(updated.root, None);
        let group = self
            .sole_group_write
            .then(|| {
                let first = self.valid_before & !15;
                let mut siblings = job
                    .base
                    .buckets
                    .range(first..=(first | 15))
                    .filter(|(expiry, _)| **expiry > job.timestamp)
                    .collect::<smallvec::SmallVec<[_; 16]>>();
                match siblings.binary_search_by_key(&self.valid_before, |(expiry, _)| **expiry) {
                    Ok(i) => siblings[i] = (&self.valid_before, &bucket),
                    Err(i) => siblings.insert(i, (&self.valid_before, &bucket)),
                }
                ExpiringNonceSet::outer_group(first, siblings.into_iter())
            })
            .flatten();
        Some(RecoveredBucket { bucket, group })
    }
}

impl core::fmt::Debug for SpeculativeReplay {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpeculativeReplay")
            .field("count", &self.entries.len())
            .finish()
    }
}
impl SpeculativeReplay {
    pub(crate) fn recovered(self: &Arc<Self>, index: usize, tx: &TempoTxEnvelope, sender: Address) {
        let Some(entry) = ExpiringNonce::from_tx(tx, sender, self.spec) else {
            return;
        };
        if !self
            .timestamp
            .checked_add(self.spec.expiring_nonce_max_expiry_secs())
            .is_some_and(|last| self.timestamp < entry.valid_before && entry.valid_before <= last)
            || self.entries[index].set(entry).is_err()
        {
            return;
        }
        if let Some(checked) = &self.checked_absence {
            checked[index].store(!self.base.contains(&entry), Ordering::Release);
        }
        if let Some(short) = &self.short {
            short.recovered(self, index);
            return;
        }
        if self.remaining.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }

        let job = Arc::clone(self);
        let compute = move || {
            let Some(entries) = job
                .entries
                .iter()
                .map(|entry| entry.get().copied())
                .collect::<Option<smallvec::SmallVec<[ExpiringNonce; 4]>>>()
            else {
                return;
            };
            let mut set = job.base.clone();
            let valid = if let &[entry] = entries.as_slice() {
                set.apply_one(job.timestamp, entry, true)
            } else {
                set.apply(job.timestamp, &entries)
                    .is_ok_and(|replays| replays.is_empty())
            };
            if valid {
                let _ = job.result.set((entries, set));
            }
        };
        if self.entries.len() == 1 {
            compute();
        } else {
            rayon::spawn_fifo(compute);
        }
    }
}

impl ExpiringNonceSets {
    pub(crate) fn prepare_speculative(
        &self,
        hash: B256,
        parent: B256,
        timestamp: u64,
        spec: TempoHardfork,
        block_txs: usize,
        expiries: &[Option<u64>],
    ) -> Option<Arc<SpeculativeReplay>> {
        let count = expiries.len();
        if !spec.is_t16() || count == 0 {
            return None;
        }
        let first = timestamp.checked_add(1)?;
        let last = timestamp.checked_add(spec.expiring_nonce_max_expiry_secs())?;
        if !expiries
            .iter()
            .all(|v| v.is_some_and(|v| (first..=last).contains(&v)))
        {
            return None;
        }
        let base = self.get(parent)?.for_block(true);
        let short = ShortReplay::new(
            block_txs,
            expiries,
            (count > SMALL_REPLAY_LIMIT).then_some(first..=last),
        );
        let job = Arc::new(SpeculativeReplay {
            base,
            timestamp,
            spec,
            entries: (0..count).map(|_| OnceLock::new()).collect(),
            remaining: count.into(),
            result: OnceLock::new(),
            checked_absence: (count >= INLINE_BLOCK_LIMIT)
                .then(|| (0..count).map(|_| AtomicBool::new(false)).collect()),
            short,
        });
        *self.spec_slot.lock() = Some((hash, Arc::clone(&job)));
        Some(job)
    }

    fn take_speculative(&self, hash: B256) -> Option<Arc<SpeculativeReplay>> {
        self.spec_slot
            .lock()
            .take_if(|(block_hash, _)| *block_hash == hash)
            .map(|(_, job)| job)
    }

    /// Makes sets created from now on keep the replay hashes witnesses need (zone nodes).
    pub fn retain_witness_keys(&self) {
        self.inner.lock().witness_keys = true;
    }

    /// Returns an empty set, keeping witness keys if this store does.
    pub fn empty(&self) -> ExpiringNonceSet {
        let set = ExpiringNonceSet::default();
        if self.inner.lock().witness_keys {
            set.retain_witness_keys()
        } else {
            set
        }
    }

    /// Installs the hook that rebuilds the set of a canonical block from the provider when it is
    /// not held. The node installs it once at startup; later calls are ignored.
    pub fn set_rebuilder(
        &self,
        rebuild: impl Fn(B256) -> Option<(u64, ExpiringNonceSet)> + Send + Sync + 'static,
    ) {
        let _ = self.rebuilder.set(Box::new(rebuild));
    }

    /// Returns whether the set at `block_hash` is held.
    pub fn contains(&self, block_hash: B256) -> bool {
        let inner = self.inner.lock();
        inner.pinned.contains_key(&block_hash) || inner.unpinned.peek(&block_hash).is_some()
    }

    /// Stores `set` as the set of block `number` with `block_hash`, kept until finality passes
    /// `number`.
    pub fn insert(&self, block_hash: B256, number: u64, set: ExpiringNonceSet) {
        let mut inner = self.inner.lock();
        if inner.is_final_or_stale(block_hash, number) {
            return;
        }
        inner.pinned.insert(block_hash, (number, set));
    }

    /// Keeps the assembled payload `block_hash`'s set until finality passes its height. The payload
    /// builder calls this for payloads it hands to consensus, which the engine inserts without
    /// executing them again.
    pub fn pin(&self, block_hash: B256) {
        let mut inner = self.inner.lock();
        if let Some((number, set)) = inner.unpinned.remove(&block_hash)
            && !inner.is_final_or_stale(block_hash, number)
        {
            inner.pinned.insert(block_hash, (number, set));
        }
    }

    /// Drops every set finality made unreachable: below `number`, and at `number` other than
    /// `block_hash`'s. Consensus never builds on those. The previously finalized block's set is
    /// kept too: when finality follows the head (zone sequencers), the newest block's execution
    /// witness still needs its parent's set, which this avoids rebuilding.
    pub fn prune_finalized(&self, number: u64, block_hash: B256) {
        let mut inner = self.inner.lock();
        if inner.finalized.is_some_and(|(n, _)| n > number) {
            return;
        }
        let previous = inner
            .finalized
            .replace((number, block_hash))
            .map(|(_, hash)| hash);
        let keep =
            |hash: &B256, n: u64| n > number || *hash == block_hash || Some(*hash) == previous;
        inner.pinned.retain(|hash, (n, _)| keep(hash, *n));
        let stale: Vec<B256> = inner
            .unpinned
            .iter()
            .filter(|(hash, (n, _))| !keep(hash, *n))
            .map(|(hash, _)| *hash)
            .collect();
        for hash in stale {
            inner.unpinned.remove(&hash);
        }
        inner.staged.retain(|_, (n, _)| *n > number);
        metrics::gauge!("tempo_expiring_nonce_sets_pinned").set(inner.pinned.len() as f64);
    }

    /// Derives the set of a block at `timestamp` containing `entries` from the set at
    /// `parent_hash`, under T16 rules when `authoritative` (see [`ExpiringNonceSet::for_block`]),
    /// without storing it.
    ///
    /// Logs every entry the parent set already held: before T16 the authoritative ring accepted
    /// it, so the shadow set diverges. Returns `None` when the parent's set is unknown or the
    /// update fails.
    pub fn derive(
        &self,
        parent_hash: B256,
        timestamp: u64,
        entries: &[ExpiringNonce],
        authoritative: bool,
    ) -> Option<ExpiringNonceSet> {
        let Some(mut set) = self.parent(parent_hash, authoritative) else {
            debug!(target: "evm::expiring_nonces", %parent_hash, "Parent expiring nonce set unknown");
            return None;
        };
        let replays = match set.apply(timestamp, entries) {
            Ok(replays) => replays,
            Err(err) => {
                error!(target: "evm::expiring_nonces", %parent_hash, %err, "Failed to update expiring nonce set");
                return None;
            }
        };
        if !replays.is_empty() {
            metrics::counter!("tempo_expiring_nonce_set_divergences_total")
                .increment(replays.len() as u64);
        }
        for replay in replays {
            error!(
                target: "evm::expiring_nonces",
                %parent_hash,
                hash = %replay.hash,
                valid_before = replay.valid_before,
                "Expiring nonce set diverges from the ring: the ring accepted a hash the set holds"
            );
        }
        debug!(target: "evm::expiring_nonces", %parent_hash, root = %set.root(), entries = entries.len(), "Derived expiring nonce set");
        Some(set)
    }

    /// Returns the set at `block_hash` if it is held. Does not rebuild.
    pub fn get(&self, block_hash: B256) -> Option<ExpiringNonceSet> {
        self.inner.lock().get(block_hash)
    }

    /// Returns the set at `block_hash`, rebuilding it from the provider when it is not held. Only a
    /// canonical block's set can be rebuilt; every unfinalized block's set is held.
    pub fn get_or_rebuild(&self, block_hash: B256) -> Option<ExpiringNonceSet> {
        if let Some(set) = self.get(block_hash) {
            return Some(set);
        }
        let rebuild = self.rebuilder.get()?;
        let (number, set) = rebuild(block_hash)?;
        debug!(target: "evm::expiring_nonces", %block_hash, number, "Rebuilt missing expiring nonce set");
        self.insert(block_hash, number, set.clone());
        Some(set)
    }

    /// Returns the set a child of `block_hash` starts from (see
    /// [`ExpiringNonceSet::for_block`]), rebuilding `block_hash`'s set when it is not held.
    pub fn parent(&self, block_hash: B256, authoritative: bool) -> Option<ExpiringNonceSet> {
        self.get_or_rebuild(block_hash)
            .map(|set| set.for_block(authoritative))
    }

    /// Returns the set at `block_hash` if it is held and was derived under T16 rules: the set T16
    /// replay checks against. A pre-T16 (shadow) set is ignored, since the first T16 block starts
    /// empty. Does not rebuild: callers use it to skip work early.
    pub fn authoritative(&self, block_hash: B256) -> Option<ExpiringNonceSet> {
        self.get(block_hash)
            .filter(ExpiringNonceSet::is_authoritative)
    }

    /// Returns the root of the set staged under `key`, if any.
    pub fn staged_root(&self, key: B256) -> Option<B256> {
        self.inner
            .lock()
            .staged
            .get(&key)
            .map(|(_, set)| set.root())
    }

    /// Stages the set of a payload for block `number` that is not assembled yet under `key` (see
    /// [`staged_key`]).
    pub fn stage(&self, key: B256, number: u64, set: ExpiringNonceSet) {
        let mut inner = self.inner.lock();
        if inner.finalized.is_some_and(|(n, _)| number <= n) {
            return;
        }
        inner.staged.insert(key, (number, set));
    }

    /// Stores the set staged under `key` as the set of the assembled payload `block_hash`, until
    /// [`Self::pin`] keeps it or newer payloads push it out. Returns `false` when nothing is
    /// staged under `key`.
    pub fn promote(&self, key: B256, block_hash: impl FnOnce() -> B256) -> bool {
        let mut inner = self.inner.lock();
        let Some(entry) = inner.staged.remove(&key) else {
            return false;
        };
        inner.unpinned.insert(block_hash(), entry);
        true
    }
}

/// Returns the key a payload's set is staged under: the set depends only on the parent's set,
/// the block timestamp and the payload's expiring nonce transactions, in order.
pub fn staged_key(parent_hash: B256, timestamp: u64, tx_hashes: &[B256]) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update(parent_hash);
    hasher.update(timestamp.to_be_bytes());
    for tx_hash in tx_hashes {
        hasher.update(tx_hash);
    }
    hasher.finalize()
}

struct Snapshots {
    /// Sets of blocks this node executed and payloads it handed to consensus, by hash, with their
    /// block numbers. Dropped only when finality passes their height.
    // Avoid hash-table growth pauses when a new block publishes its replay snapshot.
    pinned: BTreeMap<B256, (u64, ExpiringNonceSet)>,
    /// Sets of assembled payloads nothing builds on yet (RPC pending blocks), most recent first.
    unpinned: LruMap<B256, (u64, ExpiringNonceSet), ByLength>,
    /// Sets of payloads executed but not assembled yet, by [`staged_key`], with block numbers.
    staged: HashMap<B256, (u64, ExpiringNonceSet)>,
    /// The last finalized block seen, by number and hash.
    finalized: Option<(u64, B256)>,
    /// Whether new sets keep witness keys.
    witness_keys: bool,
}

impl Snapshots {
    fn get(&mut self, block_hash: B256) -> Option<ExpiringNonceSet> {
        if let Some((_, set)) = self.pinned.get(&block_hash) {
            return Some(set.clone());
        }
        self.unpinned.get(&block_hash).map(|(_, set)| set.clone())
    }

    /// Returns whether block `number` with `block_hash` is at or below finality and not the
    /// finalized block itself: no future block can build on it.
    fn is_final_or_stale(&self, block_hash: B256, number: u64) -> bool {
        self.finalized
            .is_some_and(|(n, hash)| number < n || (number == n && block_hash != hash))
    }
}

/// A cached commitment for all bucket roots sharing the first 15 nibbles of their key.
#[derive(Debug, Clone, Copy)]
enum OuterGroup {
    Leaf(u64, B256),
    Branch(u64, usize, B256),
}

impl OuterGroup {
    // Each group occupies one nibble at depth 14. Its child is either the already-computed
    // branch at depth 15 or a leaf with one nibble left; neither requires a HashBuilder stack.
    fn parent_branch(children: impl Iterator<Item = (usize, Self)>) -> B256 {
        outer_branch(children.map(|(slot, group)| {
            let child = match group {
                Self::Leaf(expiry, root) => outer_leaf(root, Some((expiry & 15) as u8)),
                Self::Branch(_, depth, root) => {
                    debug_assert_eq!(depth, 15);
                    RlpNode::word_rlp(&root)
                }
            };
            (slot, child)
        }))
    }

    fn add(self, builder: &mut HashBuilder, start: usize) {
        match self {
            Self::Leaf(expiry, root) => {
                builder.add_leaf(bucket_key(expiry).slice(start..), &alloy_rlp::encode(root));
            }
            Self::Branch(expiry, depth, root) => {
                builder.add_branch(bucket_key(expiry).slice(start..depth), root, false);
            }
        }
    }
}

/// One `valid_before` second's replay hashes.
///
/// Sets share buckets through `Arc`; a block that inserts into a shared bucket copies it with
/// [`Clone`], which takes a persistent snapshot of the trie: the copy shares every node the
/// insert does not touch, so it costs about the changed paths, not the whole bucket.
#[derive(Debug, Clone)]
struct Bucket {
    trie: ReplayTrie,
    outer_leaf: RlpNode,
    root: B256,
    len: usize,
    keys: Vec<Arc<[B256]>>,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            trie: ReplayTrie::default(),
            outer_leaf: RlpNode::default(),
            root: EMPTY_ROOT_HASH,
            len: 0,
            keys: Vec::new(),
        }
    }
}

/// Returns the 16-nibble set-trie path for an 8-byte big-endian timestamp.
fn bucket_key(valid_before: u64) -> Nibbles {
    Nibbles::unpack(valid_before.to_be_bytes())
}

/// Returns whether a T16 block at `timestamp` still reads the frozen pre-T16 `expiringNonceSeen`
/// map: entries recorded before T16 activation at `activation` can be live until
/// `activation + max_expiry_secs`.
pub fn in_activation_window(activation: u64, timestamp: u64, max_expiry_secs: u64) -> bool {
    timestamp < activation.saturating_add(max_expiry_secs)
}

/// Returns whether a block at `timestamp` with `spec` is a T16 block in the activation window of
/// `chain_spec`'s T16 schedule.
pub fn t16_activation_window(
    chain_spec: &impl tempo_chainspec::spec::TempoHardforks,
    timestamp: u64,
    spec: TempoHardfork,
) -> bool {
    spec.is_t16()
        && t16_activation_timestamp(chain_spec).is_some_and(|activation| {
            in_activation_window(activation, timestamp, spec.expiring_nonce_max_expiry_secs())
        })
}

/// Returns the T16 activation timestamp for a timestamp-based schedule.
pub(crate) fn t16_activation_timestamp(
    chain_spec: &impl tempo_chainspec::spec::TempoHardforks,
) -> Option<u64> {
    match chain_spec.tempo_fork_activation(TempoHardfork::T16) {
        reth_chainspec::ForkCondition::Timestamp(activation) => Some(activation),
        // An activation without a timestamp has no frozen nonce window.
        _ => None,
    }
}

/// Returns the Nonce precompile slot of `expiringNonceSeen[hash]`, which holds the entry's
/// `valid_before` when the pre-T16 ring recorded it.
pub fn frozen_seen_slot(hash: B256) -> U256 {
    tempo_precompiles::nonce::NonceManager::new().expiring_nonce_seen[hash].slot()
}

/// T16+ (TIP-1173): a transaction rejected because its expiring nonce entry is already in the set.
///
/// Wraps the [`evm2::registry::HandlerError`] so
/// [`crate::TempoInvalidTransaction::from_invalid_tx_error`] recovers
/// [`crate::TempoInvalidTransaction::ExpiringNonceReplay`] like any handler rejection.
#[derive(Debug)]
pub struct ExpiringNonceReplayError(evm2::registry::HandlerError);

impl ExpiringNonceReplayError {
    /// Returns the block error rejecting transaction `tx_hash` as a replay.
    pub fn block_error(tx_hash: B256) -> BlockExecutionError {
        BlockValidationError::InvalidTx {
            hash: tx_hash,
            error: Box::new(Self(evm2::registry::HandlerError::from(
                crate::TempoInvalidTransaction::ExpiringNonceReplay,
            ))),
        }
        .into()
    }
}

impl core::fmt::Display for ExpiringNonceReplayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for ExpiringNonceReplayError {}

impl reth_evm::InvalidTxError for ExpiringNonceReplayError {
    fn as_any(&self) -> &(dyn core::any::Any + 'static) {
        &self.0
    }
}

/// One block's expiring nonce bookkeeping, shared by the L1 and zone block executors.
///
/// Before T16 it records entries and derives the shadow set at the end of the block. From T16 it
/// rejects replays against the parent's set and the block's own entries before each transaction
/// executes, then derives the set, checks a sealed block's header root and stores the set (or
/// stages a payload's set until it is assembled).
#[derive(Debug)]
pub struct BlockExpiringNonces {
    /// `None` when the caller verifies the set itself, as the zone prover does.
    sets: Option<ExpiringNonceSets>,
    /// Whether the block falls in the activation window and must also read the frozen ring.
    frozen_window: bool,
    parent_hash: B256,
    block_hash: Option<B256>,
    header_root: Option<B256>,
    number: u64,
    timestamp: u64,
    spec: TempoHardfork,
    authoritative: bool,
    /// Replay state that moves with the committed prefix during payload construction.
    pub(crate) committed: CommittedNonces,
    speculative: Option<Arc<SpeculativeReplay>>,
}

/// The ordered entries, their staging key inputs and the set used to check the next transaction.
#[derive(Debug, Default)]
pub(crate) struct CommittedNonces {
    entries: smallvec::SmallVec<[ExpiringNonce; 4]>,
    tx_hashes: Vec<B256>,
    /// T16+: the parent's set with this block's expired buckets dropped, loaded on first use.
    base: Option<ExpiringNonceSet>,
    /// T16+: entries committed earlier in this block.
    pending: HashSet<ExpiringNonce>,
}

impl Default for BlockExpiringNonces {
    /// An inert pre-T16 block with no sets.
    fn default() -> Self {
        Self {
            sets: None,
            frozen_window: false,
            parent_hash: B256::ZERO,
            block_hash: None,
            header_root: None,
            number: 0,
            timestamp: 0,
            spec: TempoHardfork::default(),
            authoritative: false,
            committed: CommittedNonces::default(),
            speculative: None,
        }
    }
}

impl BlockExpiringNonces {
    /// Starts block `number` at `timestamp` under `spec`, described by `ctx` (its parent, and its
    /// hash and header root when executing a sealed block). `frozen_window` is whether the block
    /// is in the activation window (see [`in_activation_window`]). Without `sets` only the frozen
    /// ring is checked.
    pub fn new(
        sets: Option<ExpiringNonceSets>,
        ctx: &crate::TempoBlockExecutionCtx<'_>,
        number: u64,
        timestamp: u64,
        spec: TempoHardfork,
        frozen_window: bool,
    ) -> Self {
        let authoritative = spec.is_t16();
        Self {
            sets,
            frozen_window: authoritative && frozen_window,
            parent_hash: ctx.inner.parent_hash,
            block_hash: ctx.block_hash,
            header_root: ctx.expiring_nonce_root,
            number,
            timestamp,
            spec,
            authoritative,
            committed: CommittedNonces::default(),
            speculative: None,
        }
    }

    /// Returns the expiring nonce entry of `tx` signed by `sender` under this block's fork.
    pub fn entry(&self, tx: &TempoTxEnvelope, sender: Address) -> Option<ExpiringNonce> {
        ExpiringNonce::from_tx(tx, sender, self.spec)
    }

    /// Returns the parent's set as this block sees it, with expired buckets dropped.
    ///
    /// A parent set derived before T16 is replaced by an empty set: the first T16 block starts
    /// from empty. An unknown parent set fails the block.
    fn base(&mut self) -> Result<&mut ExpiringNonceSet, BlockExecutionError> {
        if self.committed.base.is_none() {
            let sets = self
                .sets
                .as_ref()
                .ok_or_else(|| BlockExecutionError::msg("expiring nonce sets are disabled"))?;
            let mut set = sets.parent(self.parent_hash, true).ok_or_else(|| {
                BlockExecutionError::msg(format!(
                    "expiring nonce set of parent {} is unknown",
                    self.parent_hash
                ))
            })?;
            // The replay check only queries membership; finish computes the new commitment.
            set.drop_expired(self.timestamp);
            self.committed.base = Some(set);
        }
        Ok(self.committed.base.as_mut().expect("loaded above"))
    }

    /// T16+: rejects `entry` of transaction `tx_hash` if the set already holds it, or, in the
    /// activation window, if the frozen ring holds it unexpired. `read_frozen` reads a Nonce
    /// precompile storage slot. Does nothing before T16.
    pub fn check(
        &mut self,
        tx_hash: B256,
        entry: &ExpiringNonce,
        read_frozen: impl FnOnce(U256) -> Result<U256, BlockExecutionError>,
    ) -> Result<(), BlockExecutionError> {
        if !self.authoritative {
            return Ok(());
        }
        if self.frozen_window
            && read_frozen(frozen_seen_slot(entry.hash))? > U256::from(self.timestamp)
        {
            trace!(target: "evm::expiring_nonces", ?tx_hash, hash = %entry.hash, "Rejecting: replay of a pre-T16 expiring nonce");
            return Err(ExpiringNonceReplayError::block_error(tx_hash));
        }
        let Some(sets) = &self.sets else {
            return Ok(());
        };
        let i = self.committed.entries.len();
        // BAL workers share the sealed block context but never commit. Only the ordered
        // executor should claim the trie work started during sender recovery.
        if i == 0
            && self.speculative.is_none()
            && let Some(hash) = self.block_hash
        {
            self.speculative = sets.take_speculative(hash);
        }
        let known_absent = self.speculative.as_ref().is_some_and(|job| {
            if let Some(checked) = &job.checked_absence
                && checked
                    .get(i)
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                && job.entries.get(i).and_then(OnceLock::get) == Some(entry)
            {
                return true;
            }
            if let Some(short) = &job.short {
                return job.entries.get(i).and_then(OnceLock::get) == Some(entry)
                    && short.buckets[short.lookup[i]].result.get().is_some();
            }
            job.result.get().and_then(|(entries, _)| entries.get(i)) == Some(entry)
        });
        let already_committed = if i <= 4 {
            self.committed.entries.contains(entry)
        } else {
            self.committed.pending.contains(entry)
        };
        let replay = already_committed || (!known_absent && self.base()?.contains(entry));
        if replay {
            trace!(target: "evm::expiring_nonces", ?tx_hash, hash = %entry.hash, "Rejecting: expiring nonce replay");
            return Err(ExpiringNonceReplayError::block_error(tx_hash));
        }
        Ok(())
    }

    /// Records the entry of committed transaction `tx_hash`.
    pub fn record(&mut self, tx_hash: B256, entry: ExpiringNonce) {
        let committed = &mut self.committed;
        if self.authoritative && committed.entries.len() >= 4 {
            if committed.entries.len() == 4 {
                committed.pending.extend(committed.entries.iter().copied());
            }
            committed.pending.insert(entry);
        }
        committed.entries.push(entry);
        if self.block_hash.is_none() {
            committed.tx_hashes.push(tx_hash);
        }
    }

    /// Returns the entries recorded so far, in commit order.
    pub fn entries(&self) -> &[ExpiringNonce] {
        &self.committed.entries
    }

    /// Derives and stores the block's set. From T16 returns its root, after checking it against a
    /// sealed block's header.
    pub fn finish(mut self) -> Result<Option<B256>, BlockExecutionError> {
        let Some(sets) = self.sets.clone() else {
            return Ok(None);
        };
        if !self.authoritative {
            if let Some(set) = sets.derive(
                self.parent_hash,
                self.timestamp,
                &self.committed.entries,
                false,
            ) {
                self.store(set);
            }
            return Ok(None);
        }

        let ready = self
            .speculative
            .as_ref()
            .and_then(|job| job.result.get())
            .filter(|(entries, _)| entries.as_slice() == self.committed.entries.as_slice());
        let set = if let Some((_, set)) = ready {
            set.clone()
        } else if let Some((set, _)) = self.speculative.as_ref().and_then(|job| {
            let short = job.short.as_ref()?;
            if job.entries.len() != self.committed.entries.len()
                || job
                    .entries
                    .iter()
                    .zip(&self.committed.entries)
                    .any(|(expected, confirmed)| expected.get() != Some(confirmed))
            {
                return None;
            }
            short.assemble(job, MAX_INLINE_BUCKETS, true)
        }) {
            set
        } else {
            let mut set = std::mem::take(self.base()?);
            set.apply_checked(self.timestamp, &self.committed.entries)
                .map_err(BlockExecutionError::other)?;
            set
        };
        let root = set.root();
        if self.block_hash.is_some() && self.header_root != Some(root) {
            return Err(BlockValidationError::msg(format!(
                "expiring nonce root mismatch: header {:?}, computed {root}",
                self.header_root
            ))
            .into());
        }
        metrics::gauge!("tempo_expiring_nonce_set_entries").set(set.len() as f64);
        metrics::gauge!("tempo_expiring_nonce_set_buckets").set(set.bucket_count() as f64);
        self.store(set);
        Ok(Some(root))
    }

    fn store(&self, set: ExpiringNonceSet) {
        let Some(sets) = self.sets.as_ref() else {
            return;
        };
        match self.block_hash {
            Some(block_hash) => sets.insert(block_hash, self.number, set),
            None => sets.stage(
                staged_key(self.parent_hash, self.timestamp, &self.committed.tx_hashes),
                self.number,
                set,
            ),
        }
    }
}

/// Returns the root of the trie mapping each `valid_before` to its bucket root, given in
/// ascending `valid_before` order.
fn root_of(buckets: impl IntoIterator<Item = (u64, B256)>) -> B256 {
    let mut builder = HashBuilder::default();
    for (valid_before, bucket_root) in buckets {
        builder.add_leaf(bucket_key(valid_before), &alloy_rlp::encode(bucket_root));
    }
    builder.root()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Worst case for copy-on-write: every block touches every bucket.
    /// Run: cargo test -p tempo-evm --release --lib worst_case_bucket_cow -- --ignored --nocapture
    #[test]
    #[ignore]
    fn worst_case_bucket_cow() {
        fn rss_mb() -> u64 {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find(|l| l.starts_with("VmRSS"))
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap()
                .parse::<u64>()
                .unwrap()
                / 1024
        }
        let buckets: u64 = std::env::var("BUCKETS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        let per_bucket: u64 = std::env::var("PER_BUCKET")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000);
        let snapshots: usize = std::env::var("SNAPSHOTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(48);
        let base = rss_mb();
        let mut set = ExpiringNonceSet::default();
        let mut seed = 0u64;
        for b in 0..buckets {
            let entries: Vec<_> = (0..per_bucket)
                .map(|_| {
                    seed += 1;
                    entry(seed, 1_000 + b)
                })
                .collect();
            set.apply(1, &entries).unwrap();
        }
        let one = rss_mb() - base;
        println!("one set: {} entries, {one} MB", buckets * per_bucket);
        let mut kept = vec![set.clone()];
        let t = std::time::Instant::now();
        for _ in 0..snapshots {
            let mut next = kept.last().unwrap().clone();
            let entries: Vec<_> = (0..buckets)
                .map(|b| {
                    seed += 1;
                    entry(seed, 1_000 + b)
                })
                .collect();
            next.apply(1, &entries).unwrap();
            kept.push(next);
        }
        println!(
            "{} snapshots, each touching all {buckets} buckets: {} MB total ({} MB/snapshot), {:?}/block",
            snapshots,
            rss_mb() - base,
            (rss_mb() - base - one) / snapshots as u64,
            t.elapsed() / snapshots as u32
        );
    }

    #[test]
    fn unpinned_payloads_never_evict_pinned_sets() {
        let sets = ExpiringNonceSets::default();
        let parent = B256::repeat_byte(1);
        sets.insert(parent, 1, ExpiringNonceSet::default());
        // Far more assembled payloads (such as RPC pending blocks) than the unpinned cache holds.
        let payload = |i: u64| keccak256((i + 1_000_000).to_be_bytes());
        for i in 0..u64::from(UNPINNED_CAPACITY) * 4 {
            let key = keccak256(i.to_be_bytes());
            sets.stage(key, 2, ExpiringNonceSet::default());
            assert!(sets.promote(key, || payload(i)));
        }
        assert!(sets.get(parent).is_some());
        assert!(
            sets.get(payload(0)).is_none(),
            "oldest unpinned payload is evicted"
        );
        // A pinned payload survives any number of later payloads.
        let last = payload(u64::from(UNPINNED_CAPACITY) * 4 - 1);
        sets.pin(last);
        for i in 1_000..1_000 + u64::from(UNPINNED_CAPACITY) * 4 {
            let key = keccak256(i.to_be_bytes());
            sets.stage(key, 2, ExpiringNonceSet::default());
            sets.promote(key, || payload(i));
        }
        assert!(sets.get(last).is_some());
    }

    #[test]
    fn unfinalized_sets_are_kept_until_finality_passes_them() {
        let sets = ExpiringNonceSets::default();
        let hash = |n: u8, branch: u8| {
            B256::from([
                n, branch, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0,
            ])
        };
        // Two branches, 100 blocks deep: far more than any capacity bound would keep.
        for n in 1..=100u8 {
            for branch in 0..2 {
                sets.insert(hash(n, branch), n.into(), ExpiringNonceSet::default());
            }
        }
        sets.prune_finalized(49, hash(49, 0));
        sets.prune_finalized(50, hash(50, 0));
        assert!(
            sets.contains(hash(49, 0)),
            "the previously finalized block's set is kept"
        );
        for n in 1..49u8 {
            assert!(!sets.contains(hash(n, 0)) && !sets.contains(hash(n, 1)));
        }
        assert!(!sets.contains(hash(49, 1)));
        assert!(
            sets.contains(hash(50, 0)),
            "the finalized block's set is kept"
        );
        assert!(
            !sets.contains(hash(50, 1)),
            "a sibling of the finalized block is unreachable"
        );
        for n in 51..=100u8 {
            assert!(
                sets.contains(hash(n, 0)) && sets.contains(hash(n, 1)),
                "block {n}"
            );
        }
        // Sets at or below finality are not stored again, and finality never moves back.
        sets.insert(hash(10, 0), 10, ExpiringNonceSet::default());
        assert!(!sets.contains(hash(10, 0)));
        sets.prune_finalized(20, hash(20, 0));
        assert!(sets.contains(hash(60, 1)));
    }

    #[test]
    fn missing_canonical_sets_are_rebuilt() {
        let sets = ExpiringNonceSets::default();
        let canonical = B256::repeat_byte(3);
        let mut rebuilt = ExpiringNonceSet::default().for_block(true);
        rebuilt.apply(10, &[entry(1, 20)]).unwrap();
        let expected = rebuilt.root();
        sets.set_rebuilder(move |hash| (hash == canonical).then(|| (5, rebuilt.clone())));
        assert!(sets.get(canonical).is_none());
        assert_eq!(sets.parent(canonical, true).unwrap().root(), expected);
        assert!(sets.contains(canonical), "a rebuilt set is kept");
        assert!(sets.parent(B256::repeat_byte(4), true).is_none());
    }

    use alloy_primitives::keccak256;

    fn entry(seed: u64, valid_before: u64) -> ExpiringNonce {
        ExpiringNonce {
            hash: keccak256(seed.to_be_bytes()),
            valid_before,
        }
    }

    #[test_case::test_case(1)]
    #[test_case::test_case(2)]
    fn ready_replay_verifies_header_against_committed_entries(committed_seed: u64) {
        let sets = ExpiringNonceSets::default();
        let block_hash = B256::repeat_byte(1);
        let spec = TempoHardfork::T16;
        let parent = sets.empty().for_block(true);
        sets.insert(B256::ZERO, 0, parent.clone());
        let job = sets
            .prepare_speculative(block_hash, B256::ZERO, 100, spec, 1, &[Some(110)])
            .unwrap();
        let prepared = entry(1, 110);
        let mut ready = parent;
        assert!(ready.apply_one(100, prepared, true));
        job.result
            .set((smallvec::smallvec![prepared], ready))
            .unwrap();

        let mut block = BlockExpiringNonces {
            sets: Some(sets.clone()),
            block_hash: Some(block_hash),
            header_root: Some(B256::ZERO),
            number: 1,
            timestamp: 100,
            spec,
            authoritative: true,
            ..Default::default()
        };
        let committed = entry(committed_seed, 110);
        block
            .check(B256::ZERO, &committed, |_| unreachable!())
            .unwrap();
        block.record(B256::ZERO, committed);
        let computed = reference_root(&[committed]);
        let error = block.finish().unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "expiring nonce root mismatch: header {:?}, computed {computed}",
                Some(B256::ZERO)
            )
        );
        assert!(!sets.contains(block_hash));
    }

    /// Root computed from scratch with `HashBuilder` for every level.
    #[test_case::test_case(33, false; "spread just above short inline threshold")]
    #[test_case::test_case(33, true; "one bucket just above short inline threshold")]
    #[test_case::test_case(64, false; "spread in the medium window")]
    #[test_case::test_case(127, false; "spread just below the old bounded threshold")]
    #[test_case::test_case(1_025, false; "spread above original threshold")]
    #[test_case::test_case(2_049, true; "single bucket above widened threshold")]
    fn bounded_replay_commits_reference_root(n: usize, hot: bool) -> Result<(), Error> {
        let entries: Vec<_> = (0..n)
            .map(|i| entry(i as u64, 101 + if hot { 0 } else { i as u64 % 296 }))
            .collect();
        let expiries: Vec<_> = entries
            .iter()
            .map(|entry| Some(entry.valid_before))
            .collect();
        let parent = [entry(10_000, 103), entry(10_001, 100)];
        let mut base = ExpiringNonceSet::default();
        assert!(base.apply(99, &parent)?.is_empty());
        let job = Arc::new(SpeculativeReplay {
            base,
            timestamp: 100,
            spec: TempoHardfork::default(),
            entries: entries.iter().copied().map(OnceLock::from).collect(),
            remaining: n.into(),
            short: ShortReplay::new(n, &expiries, Some(101..=400)),
            checked_absence: Some((0..n).map(|_| AtomicBool::new(true)).collect()),
            result: OnceLock::new(),
        });
        let short = job.short.as_ref().unwrap();
        assert!(short.bounded);

        // Submit in reverse recovery order. Expiry groups and final entry order are independent.
        for index in (0..n).rev() {
            short.recovered(&job, index);
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let (expected_entries, set) = loop {
            if let Some(result) = job.result.get() {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "bounded bucket queue did not complete"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(expected_entries.as_slice(), entries.as_slice());
        let mut reference = job.base.clone();
        assert!(reference.apply(100, &entries)?.is_empty());
        assert_eq!(set.root(), reference.root());
        assert_eq!(set.len(), n + 1);
        assert_eq!(job.base.len(), 2);
        Ok(())
    }

    #[test]
    fn bounded_partial_finish_preserves_ready_buckets_without_waiting() -> Result<(), Error> {
        let entries: Vec<_> = (0..128u64).map(|i| entry(i, 101 + i)).collect();
        let expiries: Vec<_> = entries
            .iter()
            .map(|entry| Some(entry.valid_before))
            .collect();
        let mut base = ExpiringNonceSet::default();
        assert!(
            base.apply(90, &[entry(10_000, 101), entry(10_001, 100)])?
                .is_empty()
        );
        let job = SpeculativeReplay {
            base,
            timestamp: 100,
            spec: TempoHardfork::default(),
            entries: entries.iter().copied().map(OnceLock::from).collect(),
            remaining: entries.len().into(),
            short: ShortReplay::new(entries.len(), &expiries, Some(101..=400)),
            checked_absence: None,
            result: OnceLock::new(),
        };
        let short = job.short.as_ref().unwrap();
        // Simulate the execution thread reaching finish before the workers drain.
        for work in &short.buckets[..100] {
            assert!(work.result.set(work.derive(&job).unwrap()).is_ok());
        }
        assert!(short.assemble(&job, 4, false).is_none());
        let (actual, helped) = short.assemble(&job, 4, true).unwrap();
        let mut reference = job.base.clone();
        assert!(reference.apply(100, &entries)?.is_empty());
        assert_eq!(helped, 28);
        assert_eq!(actual.root(), reference.root());
        assert_eq!(actual.len(), 129);
        Ok(())
    }

    #[test_case::test_case(false; "recovered out of order")]
    #[test_case::test_case(true; "parent replay never publishes")]
    fn hot_recovery_publishes_only_verified_hashes(parent_replay: bool) -> Result<(), Error> {
        let entries: Vec<_> = (0..33).map(|i| entry(i, 110)).collect();
        let expiries = vec![Some(110); entries.len()];
        let mut short = ShortReplay::new(entries.len(), &expiries, Some(101..=400)).unwrap();
        short.hot = Some((0, Box::new(Mutex::default())));
        let mut base = ExpiringNonceSet::default();
        let prior = if parent_replay {
            entries[32]
        } else {
            entry(1_000, 110)
        };
        assert!(base.apply(99, &[prior])?.is_empty());
        let job = Arc::new(SpeculativeReplay {
            base,
            timestamp: 100,
            spec: TempoHardfork::default(),
            entries: entries.iter().copied().map(OnceLock::from).collect(),
            remaining: entries.len().into(),
            short: Some(short),
            checked_absence: None,
            result: OnceLock::new(),
        });
        let short = job.short.as_ref().unwrap();
        let hot = &short.hot.as_ref().unwrap().1;
        for index in (17..33).rev() {
            short.recovered(&job, index);
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while !{
            let state = hot.lock();
            if parent_replay {
                state.rejected
            } else {
                state.applied == 16 && !state.running
            }
        } {
            assert!(
                Instant::now() < deadline,
                "hot recovery chunk did not finish"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(job.result.get().is_none());
        assert!(short.buckets[0].result.get().is_none());
        if !parent_replay {
            let (assisted, helped) = short.assemble(&job, 4, false).unwrap();
            let mut reference = job.base.clone();
            assert!(reference.apply(100, &entries)?.is_empty());
            assert_eq!(assisted.root(), reference.root());
            assert_eq!(assisted.len(), 34);
            assert_eq!(helped, 1);

            for index in (0..17).rev() {
                short.recovered(&job, index);
            }
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            let (confirmed, completed) = loop {
                if let Some(result) = job.result.get() {
                    break result;
                }
                assert!(Instant::now() < deadline, "hot recovery did not publish");
                std::thread::sleep(std::time::Duration::from_millis(1));
            };
            assert_eq!(confirmed.as_slice(), entries.as_slice());
            assert_eq!(completed.root(), reference.root());
            assert_eq!(completed.len(), 34);
        }
        assert_eq!(job.base.len(), 1);
        Ok(())
    }

    #[test_case::test_case(false; "regular bucket finishes first")]
    #[test_case::test_case(true; "streamed bucket finishes first")]
    fn dominant_recovery_waits_for_both_buckets(hot_first: bool) -> Result<(), Error> {
        let entries: Vec<_> = std::iter::once(entry(0, 109))
            .chain((1..33).map(|i| entry(i, 110)))
            .collect();
        let expiries: Vec<_> = entries.iter().map(|e| Some(e.valid_before)).collect();
        let short = ShortReplay::new(entries.len(), &expiries, Some(101..=400)).unwrap();
        assert_eq!(short.hot.as_ref().map(|(slot, _)| *slot), Some(1));
        let mut base = ExpiringNonceSet::default();
        assert!(
            base.apply(99, &[entry(1000, 109), entry(1001, 110)])?
                .is_empty()
        );
        let job = Arc::new(SpeculativeReplay {
            base,
            timestamp: 100,
            spec: TempoHardfork::default(),
            entries: entries.iter().copied().map(OnceLock::from).collect(),
            remaining: entries.len().into(),
            short: Some(short),
            checked_absence: None,
            result: OnceLock::new(),
        });
        let short = job.short.as_ref().unwrap();
        let mut reference = job.base.clone();
        assert!(reference.apply(100, &entries)?.is_empty());
        if hot_first {
            for index in (1..33).rev() {
                short.recovered(&job, index);
            }
        } else {
            short.recovered(&job, 0);
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let first = usize::from(hot_first);
        while short.buckets[first].result.get().is_none() {
            assert!(Instant::now() < deadline, "first bucket did not finish");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(short.buckets[1 - first].result.get().is_none());
        assert!(job.result.get().is_none());
        let (assisted, helped) = short.assemble(&job, 4, false).unwrap();
        assert_eq!(helped, 1);
        assert_eq!(assisted.root(), reference.root());
        if hot_first {
            short.recovered(&job, 0);
        } else {
            for index in (1..33).rev() {
                short.recovered(&job, index);
            }
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let (confirmed, completed) = loop {
            if let Some(result) = job.result.get() {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "second bucket did not publish the root"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(confirmed.as_slice(), entries.as_slice());
        assert_eq!(completed.root(), reference.root());
        assert_eq!(completed.len(), 35);
        assert_eq!(job.base.len(), 2);
        Ok(())
    }

    #[test]
    fn bounded_plan_does_not_queue_expiries_outside_the_activation_window() {
        let mut expiries = vec![Some(101); 1_025];
        expiries[512] = Some(100);
        assert!(ShortReplay::new(expiries.len(), &expiries, Some(101..=400)).is_none());
        expiries[512] = Some(401);
        assert!(ShortReplay::new(expiries.len(), &expiries, Some(101..=400)).is_none());
    }

    fn reference_root(entries: &[ExpiringNonce]) -> B256 {
        let mut buckets = BTreeMap::<u64, Vec<B256>>::new();
        for entry in entries {
            buckets
                .entry(entry.valid_before)
                .or_default()
                .push(entry.hash);
        }
        root_of(buckets.into_iter().map(|(valid_before, mut hashes)| {
            hashes.sort();
            let mut builder = HashBuilder::default();
            for hash in hashes {
                builder.add_leaf(Nibbles::unpack(hash), &PRESENT);
            }
            (valid_before, builder.root())
        }))
    }

    #[test]
    fn empty_set_has_empty_root() -> Result<(), Error> {
        let mut set = ExpiringNonceSet::default();
        assert_eq!(set.root(), EMPTY_ROOT_HASH);
        assert!(set.apply(100, &[])?.is_empty());
        assert_eq!(set.root(), EMPTY_ROOT_HASH);
        Ok(())
    }

    #[test_case::test_case(&[0, 31, 255]; "sparse singleton groups")]
    #[test_case::test_case(&[0, 15, 17, 31, 241]; "mixed branches and singleton groups")]
    #[test_case::test_case(&[0, 15, 16, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240]; "all sixteen slots")]
    fn direct_outer_parent_matches_flat_reference(offsets: &[u64]) -> Result<(), Error> {
        let start = u64::MAX & !255;
        let entries: Vec<_> = offsets.iter().map(|&i| entry(i, start + i)).collect();
        let mut set = ExpiringNonceSet::default();
        assert!(set.apply(0, &entries)?.is_empty());
        assert_eq!(set.root(), reference_root(&entries));

        let mut reference = HashBuilder::default();
        for (&expiry, bucket) in set.buckets.iter() {
            reference.add_leaf(
                bucket_key(expiry).slice(14..),
                &alloy_rlp::encode(bucket.root),
            );
        }
        let direct = OuterGroup::parent_branch(
            set.outer_groups
                .iter()
                .map(|(&group, &node)| ((group & 15) as usize, node)),
        );
        assert_eq!(direct, reference.root());
        Ok(())
    }

    #[test]
    fn root_matches_reference_and_ignores_order() -> Result<(), Error> {
        let entries: Vec<_> = (0..500).map(|i| entry(i, 101 + i % 7)).collect();

        let mut forward = ExpiringNonceSet::default();
        forward.apply(100, &entries[..250])?;
        forward.apply(100, &entries[250..])?;

        let mut reversed_entries = entries.clone();
        reversed_entries.reverse();
        let mut reversed = ExpiringNonceSet::default();
        reversed.apply(100, &reversed_entries)?;

        assert_eq!(forward.root(), reference_root(&entries));
        assert_eq!(forward.root(), reversed.root());
        Ok(())
    }

    #[test_case::test_case(110, false; "existing bucket")]
    #[test_case::test_case(122, true; "new bucket retaining witness keys")]
    fn checked_singleton_matches_reference(expiry: u64, witness: bool) -> Result<(), Error> {
        let expired = entry(0, 100);
        let existing = entry(1, 110);
        let new_entry = entry(2, expiry);
        let mut parent = ExpiringNonceSet::default();
        if witness {
            parent = parent.retain_witness_keys();
        }
        assert!(parent.apply(99, &[expired, existing])?.is_empty());

        let mut expected = parent.clone();
        expected.apply_inner(100, &[new_entry], false)?;
        let mut actual = parent.clone();
        assert!(actual.apply_one(100, new_entry, false));
        assert_eq!(actual.root(), reference_root(&[existing, new_entry]));
        assert_eq!(actual.root(), expected.root());
        assert_eq!(actual.len(), 2);
        assert_eq!(parent.root(), reference_root(&[expired, existing]));
        let actual_keys = &actual.buckets.get(&expiry).unwrap().keys;
        let expected_keys = &expected.buckets.get(&expiry).unwrap().keys;
        assert!(actual_keys.iter().eq(expected_keys.iter()));
        Ok(())
    }

    #[test]
    fn rejects_replays_until_bucket_expires() -> Result<(), Error> {
        let first = entry(1, 110);
        let mut set = ExpiringNonceSet::default();
        assert!(set.apply(100, &[first])?.is_empty());
        assert!(set.contains(&first));

        // Replayed in a later block and within the same block.
        let second = entry(2, 110);
        assert_eq!(
            set.apply(105, &[first, second, second])?,
            vec![first, second]
        );
        assert_eq!(set.root(), reference_root(&[first, second]));

        // The bucket expires once the timestamp reaches `valid_before`.
        assert!(set.apply(110, &[])?.is_empty());
        assert!(!set.contains(&first));
        assert_eq!(set.root(), EMPTY_ROOT_HASH);
        Ok(())
    }

    #[test]
    fn live_count_survives_snapshot_updates_and_expiry() -> Result<(), Error> {
        let first = entry(1, 110);
        let second = entry(2, 111);
        let third = entry(3, 110);
        let fourth = entry(4, 112);
        let mut parent = ExpiringNonceSet::default();
        assert!(parent.apply(100, &[first, second])?.is_empty());
        let mut child = parent.clone();
        assert!(child.apply_one(101, third, true));
        assert!(!child.apply_one(102, third, true));
        assert_eq!(
            child.apply(102, &[first, fourth, fourth])?,
            vec![first, fourth]
        );
        assert_eq!(parent.len(), 2);
        assert_eq!(child.len(), 4);
        child.expire(110);
        assert_eq!(child.len(), 2);
        assert_eq!(child.root(), reference_root(&[second, fourth]));
        child.expire(112);
        assert_eq!(child.len(), 0);
        assert_eq!(child.root(), EMPTY_ROOT_HASH);
        Ok(())
    }

    #[test]
    fn expiry_drops_only_elapsed_buckets() -> Result<(), Error> {
        let early = entry(1, 101);
        let late = entry(2, 102);
        let mut set = ExpiringNonceSet::default();
        set.apply(100, &[early, late])?;
        set.apply(101, &[])?;
        assert!(!set.contains(&early));
        assert!(set.contains(&late));
        assert_eq!(set.root(), reference_root(&[late]));
        Ok(())
    }

    #[test]
    fn updating_owned_buckets_keeps_their_allocations() -> Result<(), Error> {
        let initial = [entry(1, 110), entry(2, 111)];
        let next = [entry(3, 110), entry(4, 111)];
        let mut set = ExpiringNonceSet::default();
        assert!(set.apply(100, &initial)?.is_empty());
        let first = Arc::as_ptr(&set.buckets[&110]);
        let second = Arc::as_ptr(&set.buckets[&111]);

        assert!(set.apply(101, &next)?.is_empty());
        assert_eq!(Arc::as_ptr(&set.buckets[&110]), first);
        assert_eq!(Arc::as_ptr(&set.buckets[&111]), second);
        assert_eq!(
            set.root(),
            reference_root(&[initial[0], initial[1], next[0], next[1]])
        );
        Ok(())
    }

    #[test]
    fn clones_are_copy_on_write() -> Result<(), Error> {
        let mut parent = ExpiringNonceSet::default();
        parent.apply(100, &[entry(1, 110)])?;
        let parent_root = parent.root();

        let mut child = parent.clone();
        child.apply(101, &[entry(2, 110)])?;

        assert_eq!(parent.root(), parent_root);
        assert!(!parent.contains(&entry(2, 110)));
        assert_ne!(child.root(), parent_root);
        Ok(())
    }

    #[test]
    fn derives_from_known_parents_and_promotes_staged_sets() {
        let sets = ExpiringNonceSets::default();
        let genesis = B256::repeat_byte(1);
        sets.insert(genesis, 0, ExpiringNonceSet::default());
        assert!(sets.derive(B256::repeat_byte(9), 100, &[], false).is_none());

        let block = B256::repeat_byte(2);
        let set = sets
            .derive(genesis, 100, &[entry(1, 110)], false)
            .expect("parent is known");
        let key = staged_key(genesis, 100, &[B256::repeat_byte(7)]);
        sets.stage(key, 1, set.clone());
        assert!(!sets.promote(staged_key(genesis, 101, &[B256::repeat_byte(7)]), || block));
        assert!(!sets.contains(block));
        assert!(sets.promote(key, || block));
        assert!(!sets.promote(key, || block));

        let child = sets
            .derive(block, 101, &[], false)
            .expect("promoted set is known");
        assert_eq!(child.root(), set.root());
    }
}
