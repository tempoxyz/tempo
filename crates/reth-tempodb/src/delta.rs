//! Per-transaction write overlay and merged forward/reverse iterators over `EvmdbDiskStore`.
//!
//! All tables (Normal, FixedDup, GenericDup) share a single unified sorted byte representation
//! (`evmdb_key -> Option<evmdb_val>`), so transaction overlays, MVCC undo deltas, and on-disk
//! `EvmdbDiskStore::RangeIter` merge cleanly in one code path.

use std::{
    collections::BTreeMap,
    ops::Bound,
};

use evmdb_disk::RangeIter;
use reth_db_api::DatabaseError;

/// Per-table uncommitted writes inside a single `TempoDbTxMut`.
#[derive(Debug, Default, Clone)]
pub(crate) struct TableOverlay {
    /// If `true`, the table was cleared inside this transaction before `writes` were applied.
    pub(crate) cleared: bool,
    /// Uncommitted mutations keyed by encoded `evmdb_key` (`None` = tombstone).
    pub(crate) writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl TableOverlay {
    #[inline]
    pub(crate) fn put(&mut self, dk: Vec<u8>, dv: Vec<u8>) {
        self.writes.insert(dk, Some(dv));
    }

    #[inline]
    pub(crate) fn delete(&mut self, dk: Vec<u8>) {
        if self.cleared {
            self.writes.remove(&dk);
        } else {
            self.writes.insert(dk, None);
        }
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.cleared = true;
        self.writes.clear();
    }

    /// Collects overlay entries in `[start, end)` sorted ascending.
    pub(crate) fn collect_range(
        &self,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let range = match end {
            Some(e) => self
                .writes
                .range::<[u8], _>((Bound::Included(start), Bound::Excluded(e))),
            None => self
                .writes
                .range::<[u8], _>((Bound::Included(start), Bound::Unbounded)),
        };
        range.map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

/// Complete uncommitted write overlay for one `TempoDbTxMut`.
#[derive(Debug, Default)]
pub(crate) struct TxWriteOverlay {
    /// Keyed by `(disk_table_id, custom_prefix)` -> per-table overlay.
    pub(crate) tables: BTreeMap<(u8, Vec<u8>), TableOverlay>,
    pub(crate) dirty: bool,
    /// Monotonic counter bumped on every mutation to invalidate cursor range caches.
    pub(crate) write_epoch: u64,
}

impl TxWriteOverlay {
    #[inline]
    pub(crate) fn table_mut(&mut self, disk_tid: u8, custom_prefix: Vec<u8>) -> &mut TableOverlay {
        self.dirty = true;
        self.write_epoch = self.write_epoch.wrapping_add(1);
        self.tables
            .entry((disk_tid, custom_prefix))
            .or_default()
    }

    #[inline]
    pub(crate) fn table(&self, disk_tid: u8, custom_prefix: &[u8]) -> Option<&TableOverlay> {
        self.tables.get(&(disk_tid, custom_prefix.to_vec()))
    }
}

type MemIter = std::vec::IntoIter<(Vec<u8>, Option<Vec<u8>>)>;

/// Streaming 3-tier merged forward iterator:
///   Tier 0: uncommitted `TxWriteOverlay` (highest priority)
///   Tier 1: MVCC `Undo` entries for pinned older readers
///   Tier 2: `EvmdbDiskStore::RangeIter` (L0 + L1/L2 slabs)
pub(crate) struct MergedForwardIter {
    t0: Option<MemIter>,
    t0_peek: Option<(Vec<u8>, Option<Vec<u8>>)>,
    t1: Option<MemIter>,
    t1_peek: Option<(Vec<u8>, Option<Vec<u8>>)>,
    t2: Option<RangeIter>,
    t2_peek: Option<(Vec<u8>, Vec<u8>)>,
    failed: bool,
}

impl std::fmt::Debug for MergedForwardIter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergedForwardIter")
            .field("has_t0", &self.t0.is_some())
            .field("has_t1", &self.t1.is_some())
            .field("has_t2", &self.t2.is_some())
            .finish()
    }
}

impl MergedForwardIter {
    pub(crate) fn new(
        overlay: Option<Vec<(Vec<u8>, Option<Vec<u8>>)>>,
        undo: Option<Vec<(Vec<u8>, Option<Vec<u8>>)>>,
        disk: Option<RangeIter>,
    ) -> Result<Self, DatabaseError> {
        let mut t0 = overlay.map(IntoIterator::into_iter);
        let t0_peek = t0.as_mut().and_then(Iterator::next);

        let mut t1 = undo.map(IntoIterator::into_iter);
        let t1_peek = t1.as_mut().and_then(Iterator::next);

        let mut t2 = disk;
        let t2_peek = match t2.as_mut().and_then(Iterator::next) {
            Some(Ok(kv)) => Some(kv),
            Some(Err(e)) => {
                return Err(DatabaseError::Other(format!("evmdb-disk scan failed: {e}")));
            }
            None => None,
        };

        Ok(Self {
            t0,
            t0_peek,
            t1,
            t1_peek,
            t2,
            t2_peek,
            failed: false,
        })
    }

    /// Fast-path single-tier constructor directly wrapping `EvmdbDiskStore::RangeIter`.
    pub(crate) fn disk_only(disk: RangeIter) -> Result<Self, DatabaseError> {
        Self::new(None, None, Some(disk))
    }

    pub(crate) fn next_pair(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>, DatabaseError> {
        if self.failed {
            return Ok(None);
        }
        loop {
            // Pick the smallest key among the three tiers.
            let min_key: Option<&[u8]> = [
                self.t0_peek.as_ref().map(|(k, _)| k.as_slice()),
                self.t1_peek.as_ref().map(|(k, _)| k.as_slice()),
                self.t2_peek.as_ref().map(|(k, _)| k.as_slice()),
            ]
            .into_iter()
            .flatten()
            .min();

            let Some(min_k) = min_key else {
                return Ok(None);
            };
            let min_k_owned = min_k.to_vec();

            let mut winner: Option<Option<Vec<u8>>> = None;

            if self
                .t0_peek
                .as_ref()
                .is_some_and(|(k, _)| k.as_slice() == min_k_owned.as_slice())
            {
                let (_, v) = self.t0_peek.take().expect("checked");
                self.t0_peek = self.t0.as_mut().and_then(Iterator::next);
                winner = Some(v);
            }

            if self
                .t1_peek
                .as_ref()
                .is_some_and(|(k, _)| k.as_slice() == min_k_owned.as_slice())
            {
                let (_, v) = self.t1_peek.take().expect("checked");
                self.t1_peek = self.t1.as_mut().and_then(Iterator::next);
                if winner.is_none() {
                    winner = Some(v);
                }
            }

            if self
                .t2_peek
                .as_ref()
                .is_some_and(|(k, _)| k.as_slice() == min_k_owned.as_slice())
            {
                let (_, v) = self.t2_peek.take().expect("checked");
                self.t2_peek = match self.t2.as_mut().and_then(Iterator::next) {
                    Some(Ok(kv)) => Some(kv),
                    Some(Err(e)) => {
                        self.failed = true;
                        return Err(DatabaseError::Other(format!("evmdb-disk scan failed: {e}")));
                    }
                    None => None,
                };
                if winner.is_none() {
                    winner = Some(Some(v));
                }
            }

            if let Some(Some(val)) = winner {
                return Ok(Some((min_k_owned, val)));
            }
            // Winner was a tombstone (None) -> continue to next key.
        }
    }
}
