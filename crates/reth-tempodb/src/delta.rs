//! Per-transaction write overlay and merged forward/reverse iterators over `EvmdbDiskStore`.
//!
//! All tables (Normal, FixedDup, GenericDup) share a single unified sorted byte representation
//! (`evmdb_key -> Option<evmdb_val>`), so transaction overlays and on-disk
//! `EvmdbDiskStore::RangeIter` merge cleanly in one code path.

use std::{
    collections::BTreeMap,
    ops::Bound,
};

use evmdb_disk::{RangeIter, l0::KvOpt};
use reth_db_api::DatabaseError;

/// A key and its live value, in the order the table codec stores them.
pub(crate) type EncodedRow = (Vec<u8>, Vec<u8>);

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
    ) -> Vec<KvOpt> {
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

/// Merge the uncommitted writes with a pinned view, letting writes (including
/// tombstones) take precedence. Don't advance the disk cursor until needed.
#[derive(Debug)]
pub(crate) struct MergedForwardIter {
    changes: std::iter::Peekable<std::vec::IntoIter<KvOpt>>,
    disk: Option<std::iter::Peekable<RangeIter>>,
}

impl MergedForwardIter {
    pub(crate) fn new(changes: Vec<KvOpt>, disk: Option<RangeIter>) -> Self {
        Self {
            changes: changes.into_iter().peekable(),
            disk: disk.map(Iterator::peekable),
        }
    }

    pub(crate) fn next_pair(&mut self) -> Result<Option<EncodedRow>, DatabaseError> {
        loop {
            if let Some(disk) = &mut self.disk {
                match (self.changes.peek(), disk.peek()) {
                    (Some((k, _)), Some(Ok((dk, _)))) if k <= dk => {
                        if k == dk {
                            disk.next()
                                .transpose()
                                .map_err(|e| DatabaseError::Other(format!("scan evmdb: {e}")))?;
                        }
                    }
                    (_, Some(_)) => {
                        return disk
                            .next()
                            .transpose()
                            .map_err(|e| DatabaseError::Other(format!("scan evmdb: {e}")));
                    }
                    (_, None) => {}
                }
            }
            match self.changes.next() {
                Some((key, Some(value))) => return Ok(Some((key, value))),
                Some((_, None)) => continue,
                None => return Ok(None),
            }
        }
    }
}
