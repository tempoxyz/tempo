//! Coalescing L0 memtable and EngineTree fork overlays.

use crate::index::key_hash;
use core::ops::Bound;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tempodb_primitives::{Error, Result};

/// Fixed number of independent L0 shards for lock-free-like concurrent writes.
pub const L0_SHARDS: usize = 256;

/// Unique identifier for an unfinalized EngineTree fork overlay.
pub type ForkId = u64;

/// A single key with an optional value (`None` = tombstone).
pub type KvOpt = (Vec<u8>, Option<Vec<u8>>);

/// Internal lookup outcome distinguishing a present value, an explicit tombstone, and a miss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupState {
    /// Key exists with the given value bytes.
    Present(Vec<u8>),
    /// Key was explicitly deleted (shadows older L0 / on-disk slabs).
    Tombstone,
    /// Key not present in this tier; continue searching lower tiers.
    Miss,
}

/// Sorted entry materialized when draining L0 to an immutable L1 slab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L0Entry {
    pub table_id: u8,
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

/// Shared-structure ordered map: cloning is O(1), so range scans can snapshot a table and
/// stream it lazily instead of copying every entry in `[start, end)` up front.
pub(crate) type OrdTable = imbl::OrdMap<Arc<[u8]>, Option<Arc<[u8]>>>;

#[inline]
fn entry_ram_bytes(key_len: usize, val: &Option<Vec<u8>>) -> u64 {
    1 + key_len as u64 + val.as_ref().map_or(0, |v| v.len() as u64)
}

#[inline]
fn entry_ram_bytes_arc(key_len: usize, val: &Option<Arc<[u8]>>) -> u64 {
    1 + key_len as u64 + val.as_ref().map_or(0, |v| v.len() as u64)
}

/// Prefixes touched after opening an immutable base. Every insertion and
/// tombstone sets a bit before the write becomes visible. Collisions and
/// later writes can send old readers through the merge, never past a write.
#[derive(Debug)]
pub(crate) struct DirtyPrefixes {
    words: Box<[AtomicU64]>,
    // The last byte of the prefix groups keys by 16 to 24 bits after
    // the account. Skip tables that already have updates when we open.
    masks: [Option<u8>; 256],
}

impl DirtyPrefixes {
    /// Smaller tables use the ordinary merge instead of allocating a filter.
    pub(crate) const MIN_ROWS: u64 = 1 << 14;

    /// Track imported tables with no older L1 data. Return `None` if none
    /// has enough rows to benefit from skipping the newer layers.
    pub(crate) fn new(rows: [u64; 256]) -> Option<Self> {
        let largest = rows.iter().copied().max()?;
        if largest < Self::MIN_ROWS {
            return None;
        }
        // At most 8 MiB per store. As the filter fills, more reads fall
        // back to checking all the layers.
        let bits = largest.min(1 << 26).next_power_of_two();
        let words = (0..bits / 64).map(|_| AtomicU64::new(0)).collect();
        let masks = rows.map(|count| {
            (count >= Self::MIN_ROWS).then(|| {
                // Use 16 prefix bits for a million slots, then one more
                // bit each time the table doubles, up to 24 bits.
                let suffix_bits = count.ilog2().clamp(20, 28) - 20;
                u8::MAX >> suffix_bits
            })
        });
        Some(Self { words, masks })
    }

    fn bit(&self, table: u8, key: &[u8]) -> Option<(&AtomicU64, u64, [u8; 35])> {
        let mask = self.masks[usize::from(table)]?;
        let mut prefix = *key.first_chunk::<35>()?;
        prefix[34] |= mask;
        let hash = key_hash(table, &prefix);
        let index = (hash >> 6) as usize % self.words.len();
        Some((&self.words[index], 1 << (hash & 63), prefix))
    }

    /// Last 35-byte prefix in this clean interval. Return `None` if the key
    /// is too short or a newer layer might contain a row in the interval.
    pub(crate) fn clean_through(&self, table: u8, key: &[u8]) -> Option<[u8; 35]> {
        let (word, bit, prefix) = self.bit(table, key)?;
        (word.load(Ordering::Relaxed) & bit == 0).then_some(prefix)
    }
}

/// Coalescing write buffer with one persistent ordered map per table.
/// `None` marks a deletion. Snapshots retain the old map roots, so a reader
/// can stream a range without copying the table or blocking the writer.
#[derive(Debug, Default)]
pub struct L0Memtable {
    /// Shared across active and frozen memtables for the life of the store.
    pub(crate) dirty_prefixes: Option<Arc<DirtyPrefixes>>,
    tables: RwLock<BTreeMap<u8, OrdTable>>,
    dirty_bytes: AtomicU64,
    entry_count: AtomicUsize,
    total_writes: AtomicU64,
    coalesced_writes: AtomicU64,
}

impl L0Memtable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new memtable without forgetting changes already flushed to L1.
    pub(crate) fn tracking(dirty_prefixes: Option<Arc<DirtyPrefixes>>) -> Self {
        Self {
            dirty_prefixes,
            ..Self::default()
        }
    }

    /// Insert or overwrite `(table_id, key) -> value` (`None` = tombstone).
    ///
    /// Returns `true` if this write coalesced over an existing dirty entry in L0.
    pub fn put(&self, table_id: u8, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<bool> {
        if let Some(filter) = &self.dirty_prefixes
            && let Some((word, bit, _)) = filter.bit(table_id, &key)
        {
            // The table lock publishes this bit along with the new row.
            word.fetch_or(bit, Ordering::Relaxed);
        }
        let new_bytes = entry_ram_bytes(key.len(), &value);
        let key_len = key.len();
        let key: Arc<[u8]> = Arc::from(key);
        let value: Option<Arc<[u8]>> = value.map(Arc::from);
        let prev = {
            let mut tables = self
                .tables
                .write()
                .map_err(|_| Error::Corrupt("L0 write lock poisoned"))?;
            tables.entry(table_id).or_default().insert(key, value)
        };

        self.total_writes.fetch_add(1, Ordering::Relaxed);
        match prev {
            Some(old_val) => {
                let old_bytes = entry_ram_bytes_arc(key_len, &old_val);
                if new_bytes >= old_bytes {
                    self.dirty_bytes
                        .fetch_add(new_bytes - old_bytes, Ordering::Relaxed);
                } else {
                    self.dirty_bytes
                        .fetch_sub(old_bytes - new_bytes, Ordering::Relaxed);
                }
                self.coalesced_writes.fetch_add(1, Ordering::Relaxed);
                Ok(true)
            }
            None => {
                self.dirty_bytes.fetch_add(new_bytes, Ordering::Relaxed);
                self.entry_count.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
        }
    }

    /// Insert a tombstone for `(table_id, key)`.
    #[inline]
    pub fn delete(&self, table_id: u8, key: Vec<u8>) -> Result<bool> {
        self.put(table_id, key, None)
    }

    /// Point lookup without allocating a key `Vec<u8>`.
    pub fn get(&self, table_id: u8, key: &[u8]) -> Result<LookupState> {
        let tables = self
            .tables
            .read()
            .map_err(|_| Error::Corrupt("L0 read lock poisoned"))?;
        let state = match tables.get(&table_id).and_then(|t| t.get(key)) {
            Some(Some(val)) => LookupState::Present(val.to_vec()),
            Some(None) => LookupState::Tombstone,
            None => LookupState::Miss,
        };
        Ok(state)
    }

    /// O(1) snapshot of `table_id` restricted to `[start, end)`, streamed lazily.
    ///
    /// Returns `None` when the table has no entries in range.
    pub fn range_source(
        &self,
        table_id: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<L0RangeSource>> {
        let snapshot = {
            let tables = self
                .tables
                .read()
                .map_err(|_| Error::Corrupt("L0 read lock poisoned"))?;
            match tables.get(&table_id) {
                Some(t) if !t.is_empty() => t.clone(),
                _ => return Ok(None),
            }
        };
        Ok(L0RangeSource::new(snapshot, start, end))
    }

    pub(crate) fn snapshot(&self) -> Result<BTreeMap<u8, OrdTable>> {
        let tables = self
            .tables
            .read()
            .map_err(|_| Error::Corrupt("L0 read lock poisoned"))?;
        Ok(tables.clone())
    }

    /// Collect all entries in `table_id` within `[start, end)` sorted ascending by key.
    pub fn collect_range(
        &self,
        table_id: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Vec<KvOpt>> {
        let mut out = Vec::new();
        if let Some(mut src) = self.range_source(table_id, start, end)? {
            while let Some(kv) = src.next_entry() {
                out.push(kv);
            }
        }
        Ok(out)
    }

    /// Snapshot all dirty entries in globally sorted `(table_id, key)` order.
    pub fn snapshot_sorted(&self) -> Result<Vec<L0Entry>> {
        let mut entries = Vec::with_capacity(self.entry_count());
        let tables = self
            .tables
            .read()
            .map_err(|_| Error::Corrupt("L0 read lock poisoned"))?;
        for (&table_id, table) in tables.iter() {
            for (k, v) in table.iter() {
                entries.push(L0Entry {
                    table_id,
                    key: k.to_vec(),
                    value: v.as_ref().map(|v| v.to_vec()),
                });
            }
        }
        Ok(entries)
    }

    #[inline]
    pub fn dirty_bytes(&self) -> u64 {
        self.dirty_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn entry_count(&self) -> usize {
        self.entry_count.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entry_count() == 0
    }

    #[inline]
    pub fn total_writes(&self) -> u64 {
        self.total_writes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn coalesced_writes(&self) -> u64 {
        self.coalesced_writes.load(Ordering::Relaxed)
    }
}

/// Lazy ascending cursor over an immutable snapshot of one L0 table.
///
/// Entries are materialized in small, growing batches so a point-like seek touches only a
/// handful of keys while long walks amortize the O(log n) re-seek per batch.
#[derive(Debug)]
pub struct L0RangeSource {
    map: OrdTable,
    /// Lower bound for the next batch; `None` once the range is exhausted.
    next_start: Option<Vec<u8>>,
    next_inclusive: bool,
    end: Option<Vec<u8>>,
    buf: VecDeque<KvOpt>,
    batch: usize,
}

impl L0RangeSource {
    const FIRST_BATCH: usize = 2;
    const MAX_BATCH: usize = 1024;

    pub(crate) fn new(map: OrdTable, start: &[u8], end: Option<&[u8]>) -> Option<Self> {
        let mut src = Self {
            map,
            next_start: Some(start.to_vec()),
            next_inclusive: true,
            end: end.map(<[u8]>::to_vec),
            buf: VecDeque::new(),
            batch: Self::FIRST_BATCH,
        };
        src.refill();
        (!src.buf.is_empty()).then_some(src)
    }

    fn refill(&mut self) {
        let Some(start) = self.next_start.take() else {
            return;
        };
        let lo: Bound<&[u8]> = if self.next_inclusive {
            Bound::Included(start.as_slice())
        } else {
            Bound::Excluded(start.as_slice())
        };
        let hi: Bound<&[u8]> = match self.end.as_deref() {
            Some(e) => Bound::Excluded(e),
            None => Bound::Unbounded,
        };
        if let (Bound::Included(s) | Bound::Excluded(s), Bound::Excluded(e)) = (lo, hi)
            && s >= e
        {
            return;
        }
        let mut n = 0usize;
        for (k, v) in self.map.range::<_, [u8]>((lo, hi)) {
            self.buf
                .push_back((k.to_vec(), v.as_ref().map(|v| v.to_vec())));
            n += 1;
            if n >= self.batch {
                break;
            }
        }
        if n >= self.batch {
            if let Some((last, _)) = self.buf.back() {
                self.next_start = Some(last.clone());
                self.next_inclusive = false;
            }
            self.batch = (self.batch * 4).min(Self::MAX_BATCH);
        }
    }

    /// Next entry in ascending key order (`None` value = tombstone).
    pub fn next_entry(&mut self) -> Option<KvOpt> {
        if self.buf.is_empty() {
            self.refill();
        }
        self.buf.pop_front()
    }
}

#[derive(Debug)]
struct ForkNode {
    parent: Option<ForkId>,
    children: Vec<ForkId>,
    tables: BTreeMap<u8, BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    dirty_bytes: u64,
    entry_count: usize,
}

impl ForkNode {
    fn new(parent: Option<ForkId>) -> Self {
        Self {
            parent,
            children: Vec::new(),
            tables: BTreeMap::new(),
            dirty_bytes: 0,
            entry_count: 0,
        }
    }
}

/// Stack/tree of unfinalized EngineTree fork overlays layered over canonical L0.
///
/// - `create_fork(parent_id)`: O(1) branch off canonical L0 (`None`) or an existing fork.
/// - `put_fork(fork_id, ...)`: O(log dirty) write into the fork's isolated delta.
/// - `get_fork(fork_id, ...)`: walks fork -> ancestors -> returns `LookupState::Miss` to
///   fall through to canonical L0 and on-disk slabs.
/// - `promote_fork(fork_id, canonical_l0)`: O(dirty) merge of the fork's ancestry path into
///   canonical L0, re-parenting surviving descendants to canonical and discarding conflicting
///   sibling branches.
/// - `drop_fork(fork_id)`: O(1) free reorg for a leaf fork (and cleans up any descendants).
#[derive(Debug, Default)]
pub struct ForkOverlayStack {
    next_id: ForkId,
    forks: HashMap<ForkId, ForkNode>,
}

impl ForkOverlayStack {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            forks: HashMap::new(),
        }
    }

    /// Create a new fork branching off `parent_id` (`None` = canonical L0).
    pub fn create_fork(&mut self, parent_id: Option<ForkId>) -> Result<ForkId> {
        if let Some(pid) = parent_id
            && !self.forks.contains_key(&pid)
        {
            return Err(Error::NotFound);
        }
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(Error::InvalidConfig("ForkId overflow"))?;
        self.forks.insert(id, ForkNode::new(parent_id));
        if let Some(pid) = parent_id
            && let Some(parent) = self.forks.get_mut(&pid)
        {
            parent.children.push(id);
        }
        Ok(id)
    }

    /// Write `(table_id, key) -> value` (`None` = tombstone) into `fork_id`.
    pub fn put_fork(
        &mut self,
        fork_id: ForkId,
        table_id: u8,
        key: Vec<u8>,
        value: Option<Vec<u8>>,
    ) -> Result<()> {
        let node = self.forks.get_mut(&fork_id).ok_or(Error::NotFound)?;
        let new_bytes = entry_ram_bytes(key.len(), &value);
        let key_len = key.len();
        let table = node.tables.entry(table_id).or_default();
        match table.insert(key, value) {
            Some(old_val) => {
                let old_bytes = entry_ram_bytes(key_len, &old_val);
                node.dirty_bytes = node
                    .dirty_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
            }
            None => {
                node.dirty_bytes = node.dirty_bytes.saturating_add(new_bytes);
                node.entry_count += 1;
            }
        }
        Ok(())
    }

    /// Look up `(table_id, key)` along `fork_id`'s ancestry chain up to canonical L0.
    ///
    /// Returns `Err(Error::NotFound)` if `fork_id` does not exist.
    pub fn get_fork(&self, fork_id: ForkId, table_id: u8, key: &[u8]) -> Result<LookupState> {
        if !self.forks.contains_key(&fork_id) {
            return Err(Error::NotFound);
        }
        let mut cur = Some(fork_id);
        while let Some(fid) = cur {
            let Some(node) = self.forks.get(&fid) else {
                break;
            };
            if let Some(val_opt) = node.tables.get(&table_id).and_then(|t| t.get(key)) {
                return Ok(match val_opt {
                    Some(v) => LookupState::Present(v.clone()),
                    None => LookupState::Tombstone,
                });
            }
            cur = node.parent;
        }
        Ok(LookupState::Miss)
    }

    /// Collect merged range entries along `fork_id`'s ancestry chain (newest fork wins).
    pub fn collect_range_fork(
        &self,
        fork_id: ForkId,
        table_id: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Vec<KvOpt>> {
        let chain = self.ancestry_root_to_leaf(fork_id)?;
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for fid in chain {
            if let Some(node) = self.forks.get(&fid)
                && let Some(table) = node.tables.get(&table_id)
            {
                let range_iter = match end {
                    Some(e) => table.range::<[u8], _>((Bound::Included(start), Bound::Excluded(e))),
                    None => table.range::<[u8], _>((Bound::Included(start), Bound::Unbounded)),
                };
                for (k, v) in range_iter {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    /// Promote `fork_id` (and any unpromoted ancestors) into `canonical_l0` in O(dirty).
    ///
    /// Direct children of `fork_id` are re-parented onto canonical L0 (`parent = None`).
    /// Competing sibling subtrees that branched off promoted ancestors are dropped cleanly.
    /// Returns the number of dirty entries merged into `canonical_l0`.
    pub fn promote_fork(&mut self, fork_id: ForkId, canonical_l0: &L0Memtable) -> Result<usize> {
        let chain = self.ancestry_root_to_leaf(fork_id)?;
        let mut promoted_entries = 0usize;

        // Collect competing sibling branches hanging off ancestors before removing chain nodes.
        let mut siblings_to_drop = Vec::new();
        for (pos, &fid) in chain.iter().enumerate() {
            let next_in_chain = chain.get(pos + 1).copied();
            if let Some(node) = self.forks.get(&fid)
                && let Some(kept_child) = next_in_chain
            {
                for &ch in &node.children {
                    if ch != kept_child {
                        siblings_to_drop.push(ch);
                    }
                }
            }
        }

        // Remove promoted nodes from root -> leaf and merge each into canonical L0 in order.
        let mut surviving_children = Vec::new();
        for &fid in &chain {
            if let Some(node) = self.forks.remove(&fid) {
                if fid == fork_id {
                    surviving_children = node.children;
                }
                for (table_id, table) in node.tables {
                    for (key, value) in table {
                        canonical_l0.put(table_id, key, value)?;
                        promoted_entries += 1;
                    }
                }
            }
        }

        // Re-parent direct children of the promoted fork onto canonical L0.
        for ch in surviving_children {
            if let Some(child_node) = self.forks.get_mut(&ch) {
                child_node.parent = None;
            }
        }

        // Drop competing sibling subtrees off promoted ancestors.
        for sib in siblings_to_drop {
            self.drop_subtree(sib);
        }

        Ok(promoted_entries)
    }

    /// Drop `fork_id` (and any descendants) for O(1) free reorg on a leaf fork.
    pub fn drop_fork(&mut self, fork_id: ForkId) -> Result<()> {
        let Some(node) = self.forks.remove(&fork_id) else {
            return Err(Error::NotFound);
        };
        if let Some(pid) = node.parent
            && let Some(parent) = self.forks.get_mut(&pid)
            && let Some(pos) = parent.children.iter().position(|&c| c == fork_id)
        {
            parent.children.swap_remove(pos);
        }
        for child in node.children {
            self.drop_subtree(child);
        }
        Ok(())
    }

    #[inline]
    pub fn fork_count(&self) -> usize {
        self.forks.len()
    }

    #[inline]
    pub fn contains_fork(&self, fork_id: ForkId) -> bool {
        self.forks.contains_key(&fork_id)
    }

    pub fn fork_dirty_bytes(&self, fork_id: ForkId) -> Result<u64> {
        let node = self.forks.get(&fork_id).ok_or(Error::NotFound)?;
        Ok(node.dirty_bytes)
    }

    fn ancestry_root_to_leaf(&self, fork_id: ForkId) -> Result<Vec<ForkId>> {
        if !self.forks.contains_key(&fork_id) {
            return Err(Error::NotFound);
        }
        let mut chain = Vec::new();
        let mut cur = Some(fork_id);
        while let Some(fid) = cur {
            chain.push(fid);
            cur = self.forks.get(&fid).and_then(|n| n.parent);
        }
        chain.reverse();
        Ok(chain)
    }

    fn drop_subtree(&mut self, root: ForkId) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if let Some(node) = self.forks.remove(&id) {
                stack.extend(node.children);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l0_coalescing_tracks_overwrites_and_bytes() {
        let l0 = L0Memtable::new();
        assert!(!l0.put(1, b"k1".to_vec(), Some(vec![1; 32])).unwrap());
        assert_eq!(l0.entry_count(), 1);
        assert_eq!(l0.coalesced_writes(), 0);
        assert_eq!(l0.dirty_bytes(), 1 + 2 + 32);

        // Overwrite same key 10 times with different lengths.
        for i in 0..10u8 {
            assert!(l0.put(1, b"k1".to_vec(), Some(vec![i; 64])).unwrap());
        }
        assert_eq!(l0.entry_count(), 1);
        assert_eq!(l0.total_writes(), 11);
        assert_eq!(l0.coalesced_writes(), 10);
        assert_eq!(l0.dirty_bytes(), 1 + 2 + 64);
        assert_eq!(l0.get(1, b"k1").unwrap(), LookupState::Present(vec![9; 64]));

        // Tombstone overwrites value and shrinks dirty_bytes.
        assert!(l0.delete(1, b"k1".to_vec()).unwrap());
        assert_eq!(l0.coalesced_writes(), 11);
        assert_eq!(l0.dirty_bytes(), 1 + 2);
        assert_eq!(l0.get(1, b"k1").unwrap(), LookupState::Tombstone);
    }

    #[test]
    fn fork_overlay_branch_reorg_and_promote() {
        let l0 = L0Memtable::new();
        l0.put(0, b"a".to_vec(), Some(b"canon_a".to_vec())).unwrap();

        let mut stack = ForkOverlayStack::new();
        let f1 = stack.create_fork(None).unwrap();
        stack
            .put_fork(f1, 0, b"a".to_vec(), Some(b"f1_a".to_vec()))
            .unwrap();
        stack
            .put_fork(f1, 0, b"b".to_vec(), Some(b"f1_b".to_vec()))
            .unwrap();

        let f2a = stack.create_fork(Some(f1)).unwrap();
        stack.put_fork(f2a, 0, b"a".to_vec(), None).unwrap(); // tombstone in f2a
        stack
            .put_fork(f2a, 0, b"c".to_vec(), Some(b"f2a_c".to_vec()))
            .unwrap();

        let f2b = stack.create_fork(Some(f1)).unwrap();
        stack
            .put_fork(f2b, 0, b"c".to_vec(), Some(b"f2b_c".to_vec()))
            .unwrap();

        let f3a = stack.create_fork(Some(f2a)).unwrap();
        stack
            .put_fork(f3a, 0, b"d".to_vec(), Some(b"f3a_d".to_vec()))
            .unwrap();

        // Check isolation across forks.
        assert_eq!(
            stack.get_fork(f2a, 0, b"a").unwrap(),
            LookupState::Tombstone
        );
        assert_eq!(
            stack.get_fork(f2b, 0, b"a").unwrap(),
            LookupState::Present(b"f1_a".to_vec())
        );
        assert_eq!(
            stack.get_fork(f3a, 0, b"b").unwrap(),
            LookupState::Present(b"f1_b".to_vec())
        );

        // Drop reorged sibling f2b -> O(1) free.
        stack.drop_fork(f2b).unwrap();
        assert!(!stack.contains_fork(f2b));
        assert!(stack.contains_fork(f2a));

        // Promote f2a -> merges f1 + f2a into canonical L0, re-parents f3a to canonical.
        let merged = stack.promote_fork(f2a, &l0).unwrap();
        assert_eq!(merged, 4);
        assert!(!stack.contains_fork(f1));
        assert!(!stack.contains_fork(f2a));
        assert!(stack.contains_fork(f3a));

        assert_eq!(l0.get(0, b"a").unwrap(), LookupState::Tombstone);
        assert_eq!(
            l0.get(0, b"b").unwrap(),
            LookupState::Present(b"f1_b".to_vec())
        );
        assert_eq!(
            l0.get(0, b"c").unwrap(),
            LookupState::Present(b"f2a_c".to_vec())
        );
        // f3a still sees its own writes and falls through to canonical for b/c.
        assert_eq!(
            stack.get_fork(f3a, 0, b"d").unwrap(),
            LookupState::Present(b"f3a_d".to_vec())
        );
        assert_eq!(stack.get_fork(f3a, 0, b"b").unwrap(), LookupState::Miss);
    }
}
