//! Read-only (`TempoDbCursorRO`) and read-write (`TempoDbCursorRW`) cursors over
//! `evmdb-disk::EvmdbDiskStore` with full MDBX `DUPSORT` parity, streaming forward `RangeIter`
//! caching, and 1.00x 512 B `O_DIRECT` point lookups for `seek_exact` / `seek_by_key_subkey`.

use std::{
    marker::PhantomData,
    ops::{Bound, RangeBounds},
    sync::Arc,
};

use parking_lot::RwLock;
use reth_db_api::{
    DatabaseError,
    common::{PairResult, ValueOnlyResult},
    cursor::{
        DbCursorRO, DbCursorRW, DbDupCursorRO, DbDupCursorRW, DupWalker, RangeWalker, ReverseWalker,
        Walker,
    },
    table::{Compress, Decode, Decompress, DupSort, Encode, IntoVec, Table},
};

use alloy_primitives::{B256, keccak256};
use reth_db_api::Tables;
use reth_primitives_traits::StorageEntry;
use tempodb_primitives::H256;

use crate::{
    codec::{
        TableId, TableSchema, bump_byte_at, is_trie_table_type, min_end_bound, next_lex_key,
        prefix_exclusive_end, table_bounds,
    },
    delta::{MergedForwardIter, TableOverlay, TxWriteOverlay},
    env::TempoDbEnv,
    radix_view::td_u256_to_alloy,
};

fn radix_fallback_storage_seek<T: Table>(
    env: &TempoDbEnv,
    key: &[u8],
    subkey: &[u8],
) -> Result<Option<T::Value>, DatabaseError> {
    let (ha, hs) = match T::TABLE {
        Some(Tables::PlainStorageState) if key.len() == 20 && subkey.len() == 32 => {
            (H256(keccak256(key).0), H256(keccak256(subkey).0))
        }
        Some(Tables::HashedStorages) if key.len() == 32 && subkey.len() == 32 => {
            let mut a = [0u8; 32];
            let mut s = [0u8; 32];
            a.copy_from_slice(key);
            s.copy_from_slice(subkey);
            (H256(a), H256(s))
        }
        _ => return Ok(None),
    };
    let val_opt = env
        .inner
        .radix
        .get_storage_hashed_with_hint(&ha, &hs)
        .map_err(|e| DatabaseError::Other(format!("radix storage seek: {e}")))?
        .0;
    let Some(val) = val_opt else {
        return Ok(None);
    };
    if val.is_zero() {
        return Ok(None);
    }
    let entry = StorageEntry {
        key: B256::from_slice(subkey),
        value: td_u256_to_alloy(val),
    };
    let mut buf = Vec::new();
    entry.compress_to_buf(&mut buf);
    Ok(Some(T::Value::decompress(&buf)?))
}

/// Active cursor position expressed in encoded `evmdb_key` space.
#[derive(Debug, Clone)]
enum CursorPos {
    Unpositioned,
    At { dk: Vec<u8>, dv: Vec<u8> },
    AfterDelete { dk: Vec<u8> },
}

#[inline]
fn decode_pair<T: Table>(
    schema: TableSchema,
    custom_prefix_len: usize,
    dk: &[u8],
    dv: &[u8],
) -> Result<(T::Key, T::Value), DatabaseError> {
    let (k, v) = schema
        .decode_entry(custom_prefix_len, dk, dv)
        .ok_or_else(|| {
            DatabaseError::Other(format!("corrupt evmdb-disk entry in table {}", T::NAME))
        })?;
    Ok((T::Key::decode(&k)?, T::Value::decompress(&v)?))
}

#[inline]
fn decode_val<T: Table>(
    schema: TableSchema,
    custom_prefix_len: usize,
    dk: &[u8],
    dv: &[u8],
) -> Result<T::Value, DatabaseError> {
    let (_, v) = schema
        .decode_entry(custom_prefix_len, dk, dv)
        .ok_or_else(|| {
            DatabaseError::Other(format!("corrupt evmdb-disk entry in table {}", T::NAME))
        })?;
    Ok(T::Value::decompress(&v)?)
}

/// Finds the first live entry in `[start, end)`, using a narrowed subkey bucket probe when L0
/// is large to avoid copying tens of thousands of L0 entries on `seek_by_key_subkey` misses.
fn first_in_range_smart(
    env: &TempoDbEnv,
    read_version: u64,
    overlay: Option<&TableOverlay>,
    disk_tid: u8,
    start: &[u8],
    end: Option<&[u8]>,
    subkey_byte_offset: Option<usize>,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, DatabaseError> {
    if let Some(sk_off) = subkey_byte_offset
        && start.len() > sk_off
        && env.store().telemetry().l0_bytes > 16 * 1024
    {
        if let Some(narrow_end) = bump_byte_at(start, sk_off) {
            let eff_end = min_end_bound(Some(narrow_end), end.map(|e| e.to_vec()));
            let mut it =
                env.mvcc_scan_forward(read_version, overlay, disk_tid, start, eff_end.as_deref())?;
            if let Some(pair) = it.next_pair()? {
                return Ok(Some(pair));
            }
            // Narrow bucket was empty; resume only from eff_end to end.
            if let Some(resume) = eff_end {
                if end.is_some_and(|e| resume.as_slice() >= e) {
                    return Ok(None);
                }
                let mut it2 =
                    env.mvcc_scan_forward(read_version, overlay, disk_tid, &resume, end)?;
                return it2.next_pair();
            }
            return Ok(None);
        }
    }

    let mut it = env.mvcc_scan_forward(read_version, overlay, disk_tid, start, end)?;
    it.next_pair()
}

/// Returns the last live `(dk, dv)` in `[start, end)` with byte-prefix narrowing on large tables.
fn last_in_range(
    env: &TempoDbEnv,
    read_version: u64,
    overlay: Option<&TableOverlay>,
    disk_tid: u8,
    start: &[u8],
    end: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, DatabaseError> {
    if let Some(e) = end
        && start >= e
    {
        return Ok(None);
    }

    // Fast path when table was cleared in this tx: read straight from overlay BTreeMap.
    if let Some(ov) = overlay
        && ov.cleared
    {
        let range = match end {
            Some(e) => ov
                .writes
                .range::<[u8], _>((Bound::Included(start), Bound::Excluded(e))),
            None => ov
                .writes
                .range::<[u8], _>((Bound::Included(start), Bound::Unbounded)),
        };
        for (k, v) in range.rev() {
            if let Some(val) = v {
                return Ok(Some((k.clone(), val.clone())));
            }
        }
        return Ok(None);
    }

    let t = env.store().telemetry();
    // Small tables: one direct forward scan is fastest and exact.
    if t.active_slabs == 0 && t.l0_bytes < 64 * 1024 {
        return scan_take_last(env, read_version, overlay, disk_tid, start, end);
    }

    // Large tables: narrow by leading byte after common prefix to scan only ~1/256th of the table.
    let prefix_len = match end {
        Some(e) => common_prefix_len(start, e),
        None => start.len(),
    };

    // Case 1: full table or prefix-bounded range where `start` has length == prefix_len.
    if start.len() == prefix_len {
        let hi_byte: u8 = match end {
            Some(e) if e.len() > prefix_len => e[prefix_len].saturating_sub(1),
            _ => 255,
        };
        let mut probe_prefix = start.to_vec();
        probe_prefix.push(0);

        // Quick probe for big-endian small integers (e.g. block numbers starting with 0x00).
        let mut lo: u16 = 0;
        let mut hi: u16 = u16::from(hi_byte);
        let mut best: Option<u8> = None;

        if hi >= 0x80 {
            probe_prefix[prefix_len] = 0x80;
            if has_any(env, read_version, overlay, disk_tid, &probe_prefix, end)? {
                best = Some(0x80);
                lo = 0x81;
            } else {
                hi = 0x7F;
                if hi >= 1 {
                    probe_prefix[prefix_len] = 1;
                    if !has_any(env, read_version, overlay, disk_tid, &probe_prefix, end)? {
                        hi = 0;
                    } else {
                        best = Some(1);
                        lo = 2;
                    }
                }
            }
        }

        while lo <= hi {
            let mid = ((lo + hi) / 2) as u8;
            probe_prefix[prefix_len] = mid;
            if has_any(env, read_version, overlay, disk_tid, &probe_prefix, end)? {
                best = Some(mid);
                lo = u16::from(mid) + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = u16::from(mid) - 1;
            }
        }

        if let Some(b) = best {
            probe_prefix[prefix_len] = b;
            let bucket_end = if b < 255 {
                let mut be = probe_prefix.clone();
                be[prefix_len] = b + 1;
                min_end_bound(Some(be), end.map(|e| e.to_vec()))
            } else {
                end.map(|e| e.to_vec())
            };
            if let Some(found) = scan_take_last(
                env,
                read_version,
                overlay,
                disk_tid,
                &probe_prefix,
                bucket_end.as_deref(),
            )? {
                return Ok(Some(found));
            }
        }

        // Finally check exact key == `start`.
        if let Some(val) = point_get_with_overlay(env, read_version, overlay, disk_tid, start)? {
            return Ok(Some((start.to_vec(), val)));
        }
        return Ok(None);
    }

    // Case 2: `prev_before(end)` where `end` is `Some(cur_k)` and `cur_k.len() > prefix_len`.
    if let Some(e) = end
        && e.len() > prefix_len
    {
        // First try the same bucket `[e[..=prefix_len] .. e)`.
        let same_bucket_start = if start.len() > prefix_len && start[..=prefix_len] == e[..=prefix_len]
        {
            start.to_vec()
        } else {
            e[..=prefix_len].to_vec()
        };
        if same_bucket_start.as_slice() >= start && same_bucket_start.as_slice() < e {
            if let Some(found) =
                scan_take_last(env, read_version, overlay, disk_tid, &same_bucket_start, Some(e))?
            {
                return Ok(Some(found));
            }
        }

        // Otherwise search buckets strictly below `e[prefix_len]`.
        let target_hi = e[prefix_len];
        let min_b = if start.len() > prefix_len {
            start[prefix_len]
        } else {
            0
        };
        if target_hi > min_b {
            let mut probe = e[..prefix_len].to_vec();
            probe.push(0);
            let mut lo = u16::from(min_b);
            let mut hi = u16::from(target_hi - 1);
            let mut best: Option<u8> = None;
            while lo <= hi {
                let mid = ((lo + hi) / 2) as u8;
                probe[prefix_len] = mid;
                let probe_start = if probe.as_slice() < start {
                    start
                } else {
                    probe.as_slice()
                };
                if has_any(env, read_version, overlay, disk_tid, probe_start, Some(e))? {
                    best = Some(mid);
                    lo = u16::from(mid) + 1;
                } else if mid == 0 {
                    break;
                } else {
                    hi = u16::from(mid) - 1;
                }
            }
            if let Some(b) = best {
                probe[prefix_len] = b;
                let bucket_start = if probe.as_slice() < start {
                    start
                } else {
                    probe.as_slice()
                };
                let mut be = probe.clone();
                be[prefix_len] = b + 1;
                let bucket_end = min_end_bound(Some(be), Some(e.to_vec()));
                if let Some(found) = scan_take_last(
                    env,
                    read_version,
                    overlay,
                    disk_tid,
                    bucket_start,
                    bucket_end.as_deref(),
                )? {
                    return Ok(Some(found));
                }
            }
        }
    }

    scan_take_last(env, read_version, overlay, disk_tid, start, end)
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn has_any(
    env: &TempoDbEnv,
    read_version: u64,
    overlay: Option<&TableOverlay>,
    disk_tid: u8,
    start: &[u8],
    end: Option<&[u8]>,
) -> Result<bool, DatabaseError> {
    if let Some(e) = end
        && start >= e
    {
        return Ok(false);
    }
    let mut it = env.mvcc_scan_forward(read_version, overlay, disk_tid, start, end)?;
    Ok(it.next_pair()?.is_some())
}

fn scan_take_last(
    env: &TempoDbEnv,
    read_version: u64,
    overlay: Option<&TableOverlay>,
    disk_tid: u8,
    start: &[u8],
    end: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, DatabaseError> {
    let mut it = env.mvcc_scan_forward(read_version, overlay, disk_tid, start, end)?;
    let mut last = None;
    while let Some(pair) = it.next_pair()? {
        last = Some(pair);
    }
    Ok(last)
}

fn point_get_with_overlay(
    env: &TempoDbEnv,
    read_version: u64,
    overlay: Option<&TableOverlay>,
    disk_tid: u8,
    dk: &[u8],
) -> Result<Option<Vec<u8>>, DatabaseError> {
    if let Some(ov) = overlay {
        if let Some(entry) = ov.writes.get(dk) {
            return Ok(entry.clone());
        }
        if ov.cleared {
            return Ok(None);
        }
    }
    env.mvcc_get(read_version, disk_tid, dk)
}

// ================================ Read-Only Cursor ================================

pub struct TempoDbCursorRO<T: Table> {
    env: TempoDbEnv,
    read_version: u64,
    disk_tid: u8,
    custom_prefix: Vec<u8>,
    schema: TableSchema,
    pos: CursorPos,
    /// Cached streaming forward iterator for O(1)-amortized `walk` / `next`.
    active_iter: Option<MergedForwardIter>,
    /// True if `active_iter` is bounded to a single key's duplicates rather than the whole table.
    active_iter_dup_bounded: bool,
    _marker: PhantomData<T>,
}

impl<T: Table> std::fmt::Debug for TempoDbCursorRO<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbCursorRO")
            .field("table", &T::NAME)
            .field("read_version", &self.read_version)
            .finish()
    }
}

impl<T: Table> TempoDbCursorRO<T> {
    pub(crate) fn new(env: TempoDbEnv, read_version: u64) -> Self {
        let id = TableId::for_table::<T>();
        Self {
            env,
            read_version,
            disk_tid: id.disk_table_id(),
            custom_prefix: id.custom_prefix(),
            schema: TableSchema::for_table::<T>(),
            pos: CursorPos::Unpositioned,
            active_iter: None,
            active_iter_dup_bounded: false,
            _marker: PhantomData,
        }
    }

    #[inline]
    fn invalidate_iter(&mut self) {
        self.active_iter = None;
        self.active_iter_dup_bounded = false;
    }

    #[inline]
    fn set_pos(&mut self, found: Option<(Vec<u8>, Vec<u8>)>) -> PairResult<T> {
        match found {
            Some((dk, dv)) => {
                let decoded = decode_pair::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => Ok(None),
        }
    }

    fn open_table_iter(
        &mut self,
        start: &[u8],
        end: Option<&[u8]>,
        dup_bounded: bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, DatabaseError> {
        let mut iter = self.env.mvcc_scan_forward(
            self.read_version,
            None,
            self.disk_tid,
            start,
            end,
        )?;
        let first = iter.next_pair()?;
        if first.is_some() {
            self.active_iter = Some(iter);
            self.active_iter_dup_bounded = dup_bounded;
        } else {
            self.invalidate_iter();
        }
        Ok(first)
    }
}

impl<T: Table> DbCursorRO<T> for TempoDbCursorRO<T> {
    fn first(&mut self) -> PairResult<T> {
        let (start, end) = table_bounds(&self.custom_prefix);
        let found = self.open_table_iter(&start, end.as_deref(), false)?;
        self.set_pos(found)
    }

    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        self.invalidate_iter();
        let encoded = key.encode();
        if !T::DUPSORT {
            let dk = self
                .schema
                .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
            let found = self
                .env
                .mvcc_get(self.read_version, self.disk_tid, &dk)?
                .map(|dv| (dk, dv));
            return self.set_pos(found);
        }

        let prefix = self
            .schema
            .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
        let end = prefix_exclusive_end(&prefix);
        let found = self.open_table_iter(&prefix, end.as_deref(), true)?;
        self.set_pos(found)
    }

    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        let encoded = key.encode();
        let start = self
            .schema
            .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
        let (_, table_end) = table_bounds(&self.custom_prefix);
        let found = self.open_table_iter(&start, table_end.as_deref(), false)?;
        self.set_pos(found)
    }

    fn next(&mut self) -> PairResult<T> {
        if matches!(self.pos, CursorPos::Unpositioned) {
            return self.first();
        }
        if !self.active_iter_dup_bounded
            && let Some(ref mut iter) = self.active_iter
        {
            let found = iter.next_pair()?;
            if found.is_none() {
                self.invalidate_iter();
            }
            return self.set_pos(found);
        }
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => unreachable!(),
        };
        let start = next_lex_key(&cur_dk);
        let (_, table_end) = table_bounds(&self.custom_prefix);
        let found = self.open_table_iter(&start, table_end.as_deref(), false)?;
        self.set_pos(found)
    }

    fn prev(&mut self) -> PairResult<T> {
        self.invalidate_iter();
        match &self.pos {
            CursorPos::Unpositioned => self.last(),
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => {
                let (table_start, _) = table_bounds(&self.custom_prefix);
                let found = last_in_range(
                    &self.env,
                    self.read_version,
                    None,
                    self.disk_tid,
                    &table_start,
                    Some(dk),
                )?;
                self.set_pos(found)
            }
        }
    }

    fn last(&mut self) -> PairResult<T> {
        self.invalidate_iter();
        let (start, end) = table_bounds(&self.custom_prefix);
        let found = last_in_range(
            &self.env,
            self.read_version,
            None,
            self.disk_tid,
            &start,
            end.as_deref(),
        )?;
        self.set_pos(found)
    }

    fn current(&mut self) -> PairResult<T> {
        match &self.pos {
            CursorPos::At { dk, dv } => Ok(Some(decode_pair::<T>(
                self.schema,
                self.custom_prefix.len(),
                dk,
                dv,
            )?)),
            CursorPos::Unpositioned | CursorPos::AfterDelete { .. } => Ok(None),
        }
    }

    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        let start = match start_key {
            Some(k) => self.seek(k).transpose(),
            None => self.first().transpose(),
        };
        Ok(Walker::new(self, start))
    }

    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        let start = match range.start_bound().cloned() {
            Bound::Included(key) => self.seek(key),
            Bound::Excluded(_) => unreachable!("Bound::Excluded not supported for start"),
            Bound::Unbounded => self.first(),
        }
        .transpose();
        Ok(RangeWalker::new(self, start, range.end_bound().cloned()))
    }

    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        let start = match start_key {
            Some(k) => self.seek(k),
            None => self.last(),
        }
        .transpose();
        Ok(ReverseWalker::new(self, start))
    }
}

impl<T: DupSort> DbDupCursorRO<T> for TempoDbCursorRO<T> {
    fn prev_dup(&mut self) -> PairResult<T> {
        self.invalidate_iter();
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let found = last_in_range(
            &self.env,
            self.read_version,
            None,
            self.disk_tid,
            &prefix,
            Some(&cur_dk),
        )?;
        self.set_pos(found)
    }

    fn next_dup(&mut self) -> PairResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };

        if self.active_iter_dup_bounded
            && let Some(ref mut iter) = self.active_iter
        {
            let found = iter.next_pair()?;
            if found.is_none() {
                self.invalidate_iter();
            }
            return self.set_pos(found);
        }

        let start = next_lex_key(&cur_dk);
        let end = prefix_exclusive_end(&prefix);
        if end.as_deref().is_some_and(|e| start.as_slice() >= e) {
            return Ok(None);
        }
        let found = self.open_table_iter(&start, end.as_deref(), true)?;
        self.set_pos(found)
    }

    fn last_dup(&mut self) -> ValueOnlyResult<T> {
        self.invalidate_iter();
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let end = prefix_exclusive_end(&prefix);
        let found = last_in_range(
            &self.env,
            self.read_version,
            None,
            self.disk_tid,
            &prefix,
            end.as_deref(),
        )?;
        match found {
            Some((dk, dv)) => {
                let decoded = decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => Ok(None),
        }
    }

    fn next_no_dup(&mut self) -> PairResult<T> {
        self.invalidate_iter();
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return self.first(),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let Some(next_prefix) = prefix_exclusive_end(&prefix) else {
            return Ok(None);
        };
        let (_, table_end) = table_bounds(&self.custom_prefix);
        if table_end
            .as_deref()
            .is_some_and(|te| next_prefix.as_slice() >= te)
        {
            return Ok(None);
        }
        let found = self.open_table_iter(&next_prefix, table_end.as_deref(), false)?;
        self.set_pos(found)
    }

    fn next_dup_val(&mut self) -> ValueOnlyResult<T> {
        Ok(self.next_dup()?.map(|(_, v)| v))
    }

    fn seek_by_key_subkey(
        &mut self,
        key: T::Key,
        subkey: T::SubKey,
    ) -> ValueOnlyResult<T> {
        self.invalidate_iter();
        let ek = key.encode();
        let es = subkey.encode();

        // Fast path 0: L0-only DupSort prefix cache (zero SlabCursor / zero disk I/O for
        // contracts with no on-disk slab entries, e.g. NONCE_PRECOMPILE expiring nonces).
        if matches!(self.schema, TableSchema::FixedDup { .. }) && self.custom_prefix.is_empty() {
            let start_dk = self
                .schema
                .encode_key_subkey(&self.custom_prefix, ek.as_ref(), es.as_ref());
            if let Some(cached) = self.env.try_l0_only_dup_seek(
                self.read_version,
                None,
                self.disk_tid,
                ek.as_ref(),
                &start_dk,
            ) {
                return match cached {
                    Some((dk, dv)) => {
                        let decoded =
                            decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                        self.pos = CursorPos::At { dk, dv };
                        Ok(Some(decoded))
                    }
                    None => Ok(None),
                };
            }
        }

        // Fast path 1: 1.00x 512 B O_DIRECT NVMe point lookup for fixed-schema DupSort tables!
        if let Some(point_dk) =
            self.schema
                .fixed_dup_point_key(&self.custom_prefix, ek.as_ref(), es.as_ref())
            && let Some(dv) = self
                .env
                .mvcc_get(self.read_version, self.disk_tid, &point_dk)?
        {
            let decoded = decode_val::<T>(self.schema, self.custom_prefix.len(), &point_dk, &dv)?;
            self.pos = CursorPos::At { dk: point_dk, dv };
            return Ok(Some(decoded));
        }

        // Fast path 1b: Direct fallback into embedded EvmdbRadixStore for canonical storage tables.
        if self.env.has_radix_state() && self.custom_prefix.is_empty()
            && let Some(decoded) = radix_fallback_storage_seek::<T>(&self.env, ek.as_ref(), es.as_ref())?
        {
            return Ok(Some(decoded));
        }

        // Exact key missed -> MDBX MDB_GET_BOTH_RANGE fallback (first entry >= subkey for key).
        let prefix = self
            .schema
            .encode_key_prefix(&self.custom_prefix, ek.as_ref());
        let start =
            self.schema
                .encode_key_subkey(&self.custom_prefix, ek.as_ref(), es.as_ref());
        let end = prefix_exclusive_end(&prefix);
        let sk_offset = match self.schema {
            TableSchema::FixedDup { key_len, .. } => Some(self.custom_prefix.len() + key_len),
            _ => None,
        };
        let found = first_in_range_smart(
            &self.env,
            self.read_version,
            None,
            self.disk_tid,
            &start,
            end.as_deref(),
            sk_offset,
        )?;
        match found {
            Some((dk, dv)) => {
                let decoded = decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => {
                if matches!(self.schema, TableSchema::FixedDup { .. })
                    && self.custom_prefix.is_empty()
                {
                    self.env.maybe_mark_dup_prefix_empty_on_disk(
                        self.read_version,
                        self.disk_tid,
                        ek.as_ref(),
                    );
                }
                Ok(None)
            }
        }
    }

    fn walk_dup(
        &mut self,
        key: Option<T::Key>,
        subkey: Option<T::SubKey>,
    ) -> Result<DupWalker<'_, T, Self>, DatabaseError> {
        let start = match (key, subkey) {
            (Some(k), Some(sk)) => {
                let val = self.seek_by_key_subkey(k.clone(), sk)?;
                val.map(|v| Ok((k, v)))
            }
            (Some(k), None) => self.seek_exact(k).transpose(),
            (None, Some(sk)) => {
                if let Some((first_k, _)) = self.first()? {
                    let val = self.seek_by_key_subkey(first_k.clone(), sk)?;
                    val.map(|v| Ok((first_k, v)))
                } else {
                    None
                }
            }
            (None, None) => self.first().transpose(),
        };
        Ok(DupWalker {
            cursor: self,
            start,
        })
    }
}

// ================================ Read-Write Cursor ================================

/// Gap cache for sorted `seek_by_key_subkey` misses inside `write_state` / `write_hashed_state`.
#[derive(Debug, Clone)]
struct DupMissGapCache {
    write_epoch: u64,
    key_prefix: Vec<u8>,
    /// Lower bound (encoded `evmdb_key`) known to have NO live entries before `next_existing`.
    gap_start_dk: Vec<u8>,
    /// Next live `(dk, dv)` for `key_prefix`, or `None` if no entries exist `>= gap_start_dk`.
    next_existing: Option<(Vec<u8>, Vec<u8>)>,
}

pub struct TempoDbCursorRW<T: Table> {
    env: TempoDbEnv,
    base_version: u64,
    overlay: Arc<RwLock<TxWriteOverlay>>,
    disk_tid: u8,
    custom_prefix: Vec<u8>,
    schema: TableSchema,
    pos: CursorPos,
    miss_gap: Option<DupMissGapCache>,
    _marker: PhantomData<T>,
}

impl<T: Table> std::fmt::Debug for TempoDbCursorRW<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbCursorRW")
            .field("table", &T::NAME)
            .field("base_version", &self.base_version)
            .finish()
    }
}

impl<T: Table> TempoDbCursorRW<T> {
    pub(crate) fn new(
        env: TempoDbEnv,
        base_version: u64,
        overlay: Arc<RwLock<TxWriteOverlay>>,
    ) -> Self {
        let id = TableId::for_table::<T>();
        Self {
            env,
            base_version,
            overlay,
            disk_tid: id.disk_table_id(),
            custom_prefix: id.custom_prefix(),
            schema: TableSchema::for_table::<T>(),
            pos: CursorPos::Unpositioned,
            miss_gap: None,
            _marker: PhantomData,
        }
    }

    #[inline]
    fn set_pos(&mut self, found: Option<(Vec<u8>, Vec<u8>)>) -> PairResult<T> {
        match found {
            Some((dk, dv)) => {
                let decoded = decode_pair::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => Ok(None),
        }
    }

    fn with_overlay<R>(&self, f: impl FnOnce(Option<&TableOverlay>, u64) -> R) -> R {
        let ov = self.overlay.read();
        let tbl = ov.table(self.disk_tid, &self.custom_prefix);
        f(tbl, ov.write_epoch)
    }

    /// Updates `miss_gap` safely after inserting `inserted_dk` so sorted loops stay cache-hot.
    fn advance_miss_gap_on_put(&mut self, inserted_dk: &[u8], new_epoch: u64) {
        let Some(ref mut gap) = self.miss_gap else {
            return;
        };
        if !inserted_dk.starts_with(&gap.key_prefix) {
            gap.write_epoch = new_epoch;
            return;
        }
        // If inserted key is strictly before `next_existing` (or there is no next_existing),
        // the gap `(inserted_dk, next_existing)` remains completely empty!
        let before_next = match &gap.next_existing {
            Some((next_dk, _)) => inserted_dk < next_dk.as_slice(),
            None => true,
        };
        if before_next {
            let next_start = next_lex_key(inserted_dk);
            if next_start > gap.gap_start_dk {
                gap.gap_start_dk = next_start;
            }
            gap.write_epoch = new_epoch;
        } else {
            self.miss_gap = None;
        }
    }
}

impl<T: Table> DbCursorRO<T> for TempoDbCursorRW<T> {
    fn first(&mut self) -> PairResult<T> {
        let (start, end) = table_bounds(&self.custom_prefix);
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        let encoded = key.encode();
        if !T::DUPSORT {
            let dk = self
                .schema
                .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
            let found = self.with_overlay(|tbl, _| {
                Ok::<_, DatabaseError>(
                    point_get_with_overlay(&self.env, self.base_version, tbl, self.disk_tid, &dk)?
                        .map(|dv| (dk, dv)),
                )
            })?;
            return self.set_pos(found);
        }

        let prefix = self
            .schema
            .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
        let end = prefix_exclusive_end(&prefix);
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &prefix,
                end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        let encoded = key.encode();
        let start = self
            .schema
            .encode_key_prefix(&self.custom_prefix, encoded.as_ref());
        let (_, table_end) = table_bounds(&self.custom_prefix);
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                table_end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn next(&mut self) -> PairResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::Unpositioned => return self.first(),
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
        };
        let start = next_lex_key(&cur_dk);
        let (_, table_end) = table_bounds(&self.custom_prefix);
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                table_end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn prev(&mut self) -> PairResult<T> {
        match &self.pos {
            CursorPos::Unpositioned => self.last(),
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => {
                let cur_dk = dk.clone();
                let (table_start, _) = table_bounds(&self.custom_prefix);
                let found = self.with_overlay(|tbl, _| {
                    last_in_range(
                        &self.env,
                        self.base_version,
                        tbl,
                        self.disk_tid,
                        &table_start,
                        Some(&cur_dk),
                    )
                })?;
                self.set_pos(found)
            }
        }
    }

    fn last(&mut self) -> PairResult<T> {
        let (start, end) = table_bounds(&self.custom_prefix);
        let found = self.with_overlay(|tbl, _| {
            last_in_range(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
            )
        })?;
        self.set_pos(found)
    }

    fn current(&mut self) -> PairResult<T> {
        let CursorPos::At { ref dk, .. } = self.pos else {
            return Ok(None);
        };
        let found = self.with_overlay(|tbl, _| {
            Ok::<_, DatabaseError>(
                point_get_with_overlay(&self.env, self.base_version, tbl, self.disk_tid, dk)?
                    .map(|dv| (dk.clone(), dv)),
            )
        })?;
        match found {
            Some((k, v)) => Ok(Some(decode_pair::<T>(
                self.schema,
                self.custom_prefix.len(),
                &k,
                &v,
            )?)),
            None => Ok(None),
        }
    }

    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        let start = match start_key {
            Some(k) => self.seek(k).transpose(),
            None => self.first().transpose(),
        };
        Ok(Walker::new(self, start))
    }

    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        let start = match range.start_bound().cloned() {
            Bound::Included(key) => self.seek(key),
            Bound::Excluded(_) => unreachable!("Bound::Excluded not supported for start"),
            Bound::Unbounded => self.first(),
        }
        .transpose();
        Ok(RangeWalker::new(self, start, range.end_bound().cloned()))
    }

    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        let start = match start_key {
            Some(k) => self.seek(k),
            None => self.last(),
        }
        .transpose();
        Ok(ReverseWalker::new(self, start))
    }
}

impl<T: DupSort> DbDupCursorRO<T> for TempoDbCursorRW<T> {
    fn prev_dup(&mut self) -> PairResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let found = self.with_overlay(|tbl, _| {
            last_in_range(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &prefix,
                Some(&cur_dk),
            )
        })?;
        self.set_pos(found)
    }

    fn next_dup(&mut self) -> PairResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let start = next_lex_key(&cur_dk);
        let end = prefix_exclusive_end(&prefix);
        if end.as_deref().is_some_and(|e| start.as_slice() >= e) {
            return Ok(None);
        }
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn last_dup(&mut self) -> ValueOnlyResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return Ok(None),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let end = prefix_exclusive_end(&prefix);
        let found = self.with_overlay(|tbl, _| {
            last_in_range(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &prefix,
                end.as_deref(),
            )
        })?;
        match found {
            Some((dk, dv)) => {
                let decoded = decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => Ok(None),
        }
    }

    fn next_no_dup(&mut self) -> PairResult<T> {
        let cur_dk = match &self.pos {
            CursorPos::At { dk, .. } | CursorPos::AfterDelete { dk } => dk.clone(),
            CursorPos::Unpositioned => return self.first(),
        };
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &cur_dk)
        else {
            return Ok(None);
        };
        let Some(next_prefix) = prefix_exclusive_end(&prefix) else {
            return Ok(None);
        };
        let (_, table_end) = table_bounds(&self.custom_prefix);
        if table_end
            .as_deref()
            .is_some_and(|te| next_prefix.as_slice() >= te)
        {
            return Ok(None);
        }
        let found = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &next_prefix,
                table_end.as_deref(),
            )?;
            it.next_pair()
        })?;
        self.set_pos(found)
    }

    fn next_dup_val(&mut self) -> ValueOnlyResult<T> {
        Ok(self.next_dup()?.map(|(_, v)| v))
    }

    fn seek_by_key_subkey(
        &mut self,
        key: T::Key,
        subkey: T::SubKey,
    ) -> ValueOnlyResult<T> {
        let ek = key.encode();
        let es = subkey.encode();

        // Fast path 0: L0-only DupSort prefix cache (avoids SlabCursor scans in write_state /
        // write_hashed_state for L0-only contracts like NONCE_PRECOMPILE).
        if matches!(self.schema, TableSchema::FixedDup { .. }) && self.custom_prefix.is_empty() {
            let start_dk = self
                .schema
                .encode_key_subkey(&self.custom_prefix, ek.as_ref(), es.as_ref());
            let cached_opt = self.with_overlay(|tbl, _| {
                self.env.try_l0_only_dup_seek(
                    self.base_version,
                    tbl,
                    self.disk_tid,
                    ek.as_ref(),
                    &start_dk,
                )
            });
            if let Some(cached) = cached_opt {
                return match cached {
                    Some((dk, dv)) => {
                        let decoded =
                            decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                        self.pos = CursorPos::At { dk, dv };
                        Ok(Some(decoded))
                    }
                    None => Ok(None),
                };
            }
        }

        // Fast path 1: 1.00x 512 B O_DIRECT point lookup for fixed-schema DupSort tables.
        if let Some(point_dk) =
            self.schema
                .fixed_dup_point_key(&self.custom_prefix, ek.as_ref(), es.as_ref())
        {
            let hit = self.with_overlay(|tbl, _| {
                point_get_with_overlay(&self.env, self.base_version, tbl, self.disk_tid, &point_dk)
            })?;
            if let Some(dv) = hit {
                let decoded =
                    decode_val::<T>(self.schema, self.custom_prefix.len(), &point_dk, &dv)?;
                self.pos = CursorPos::At { dk: point_dk, dv };
                return Ok(Some(decoded));
            }
        }

        // Fast path 1b: Direct fallback into embedded EvmdbRadixStore for canonical storage tables.
        if self.env.has_radix_state() && self.custom_prefix.is_empty()
            && let Some(decoded) = radix_fallback_storage_seek::<T>(&self.env, ek.as_ref(), es.as_ref())?
        {
            return Ok(Some(decoded));
        }

        let prefix = self
            .schema
            .encode_key_prefix(&self.custom_prefix, ek.as_ref());
        let start =
            self.schema
                .encode_key_subkey(&self.custom_prefix, ek.as_ref(), es.as_ref());
        let end = prefix_exclusive_end(&prefix);
        let sk_offset = match self.schema {
            TableSchema::FixedDup { key_len, .. } => Some(self.custom_prefix.len() + key_len),
            _ => None,
        };

        // Check sorted-miss gap cache (avoids repeated range scans during sorted write_state loops).
        let (found, epoch) = self.with_overlay(|tbl, write_epoch| {
            if let Some(ref gap) = self.miss_gap
                && gap.write_epoch == write_epoch
                && gap.key_prefix == prefix
                && start >= gap.gap_start_dk
            {
                match &gap.next_existing {
                    None => return Ok::<_, DatabaseError>((None, write_epoch)),
                    Some((next_dk, next_dv)) if start.as_slice() <= next_dk.as_slice() => {
                        return Ok((Some((next_dk.clone(), next_dv.clone())), write_epoch));
                    }
                    _ => {}
                }
            }
            let res = first_in_range_smart(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
                sk_offset,
            )?;
            Ok((res, write_epoch))
        })?;

        self.miss_gap = Some(DupMissGapCache {
            write_epoch: epoch,
            key_prefix: prefix,
            gap_start_dk: start,
            next_existing: found.clone(),
        });

        match found {
            Some((dk, dv)) => {
                let decoded = decode_val::<T>(self.schema, self.custom_prefix.len(), &dk, &dv)?;
                self.pos = CursorPos::At { dk, dv };
                Ok(Some(decoded))
            }
            None => {
                if matches!(self.schema, TableSchema::FixedDup { .. })
                    && self.custom_prefix.is_empty()
                {
                    self.env.maybe_mark_dup_prefix_empty_on_disk(
                        self.base_version,
                        self.disk_tid,
                        ek.as_ref(),
                    );
                }
                Ok(None)
            }
        }
    }

    fn walk_dup(
        &mut self,
        key: Option<T::Key>,
        subkey: Option<T::SubKey>,
    ) -> Result<DupWalker<'_, T, Self>, DatabaseError> {
        let start = match (key, subkey) {
            (Some(k), Some(sk)) => {
                let val = self.seek_by_key_subkey(k.clone(), sk)?;
                val.map(|v| Ok((k, v)))
            }
            (Some(k), None) => self.seek_exact(k).transpose(),
            (None, Some(sk)) => {
                if let Some((first_k, _)) = self.first()? {
                    let val = self.seek_by_key_subkey(first_k.clone(), sk)?;
                    val.map(|v| Ok((first_k, v)))
                } else {
                    None
                }
            }
            (None, None) => self.first().transpose(),
        };
        Ok(DupWalker {
            cursor: self,
            start,
        })
    }
}

impl<T: Table> DbCursorRW<T> for TempoDbCursorRW<T> {
    fn upsert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let k = key.encode().into_vec();
        let mut v = Vec::new();
        value.compress_to_buf(&mut v);
        let (dk, dv) = self.schema.encode_entry(&self.custom_prefix, &k, &v);

        let new_epoch = {
            let mut ov = self.overlay.write();
            ov.table_mut(self.disk_tid, self.custom_prefix.clone())
                .put(dk.clone(), dv.clone());
            ov.write_epoch
        };
        self.advance_miss_gap_on_put(&dk, new_epoch);
        self.pos = CursorPos::At { dk, dv };
        Ok(())
    }

    fn insert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let k = key.encode().into_vec();
        let mut v = Vec::new();
        value.compress_to_buf(&mut v);
        let (dk, dv) = self.schema.encode_entry(&self.custom_prefix, &k, &v);

        let exists = self.with_overlay(|tbl, _| {
            Ok::<_, DatabaseError>(
                point_get_with_overlay(&self.env, self.base_version, tbl, self.disk_tid, &dk)?
                    .is_some(),
            )
        })?;
        if exists {
            return Err(DatabaseError::Other(format!(
                "key already exists in table {}",
                T::NAME
            )));
        }

        let new_epoch = {
            let mut ov = self.overlay.write();
            ov.table_mut(self.disk_tid, self.custom_prefix.clone())
                .put(dk.clone(), dv.clone());
            ov.write_epoch
        };
        self.advance_miss_gap_on_put(&dk, new_epoch);
        self.pos = CursorPos::At { dk, dv };
        Ok(())
    }

    fn append(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let k = key.encode().into_vec();
        let mut v = Vec::new();
        value.compress_to_buf(&mut v);
        let (dk, dv) = self.schema.encode_entry(&self.custom_prefix, &k, &v);

        let (start, end) = table_bounds(&self.custom_prefix);
        let last = self.with_overlay(|tbl, _| {
            last_in_range(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
            )
        })?;
        if let Some((last_dk, _)) = last
            && dk <= last_dk
        {
            return Err(DatabaseError::Other(format!(
                "append key out of order in table {}",
                T::NAME
            )));
        }

        let new_epoch = {
            let mut ov = self.overlay.write();
            ov.table_mut(self.disk_tid, self.custom_prefix.clone())
                .put(dk.clone(), dv.clone());
            ov.write_epoch
        };
        self.advance_miss_gap_on_put(&dk, new_epoch);
        self.pos = CursorPos::At { dk, dv };
        Ok(())
    }

    fn delete_current(&mut self) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let CursorPos::At { dk, .. } = self.pos.clone() else {
            return Ok(());
        };
        self.miss_gap = None;
        let mut ov = self.overlay.write();
        ov.table_mut(self.disk_tid, self.custom_prefix.clone())
            .delete(dk.clone());
        self.pos = CursorPos::AfterDelete { dk };
        Ok(())
    }
}

impl<T: DupSort> DbDupCursorRW<T> for TempoDbCursorRW<T> {
    fn delete_current_duplicates(&mut self) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let CursorPos::At { dk, .. } = self.pos.clone() else {
            return Ok(());
        };
        self.miss_gap = None;
        let Some(prefix) = self
            .schema
            .dup_prefix_of_disk_key(self.custom_prefix.len(), &dk)
        else {
            return Ok(());
        };
        let end = prefix_exclusive_end(&prefix);
        let to_delete = self.with_overlay(|tbl, _| {
            let mut it = self.env.mvcc_scan_forward(
                self.base_version,
                tbl,
                self.disk_tid,
                &prefix,
                end.as_deref(),
            )?;
            let mut keys = Vec::new();
            while let Some((k, _)) = it.next_pair()? {
                keys.push(k);
            }
            Ok::<_, DatabaseError>(keys)
        })?;

        let mut ov = self.overlay.write();
        let tbl = ov.table_mut(self.disk_tid, self.custom_prefix.clone());
        for k in to_delete {
            tbl.delete(k);
        }
        self.pos = CursorPos::AfterDelete { dk };
        Ok(())
    }

    fn append_dup(&mut self, key: T::Key, value: T::Value) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let k = key.encode().into_vec();
        let mut v = Vec::new();
        value.compress_to_buf(&mut v);
        let (dk, dv) = self.schema.encode_entry(&self.custom_prefix, &k, &v);

        let (start, end) = table_bounds(&self.custom_prefix);
        let last = self.with_overlay(|tbl, _| {
            last_in_range(
                &self.env,
                self.base_version,
                tbl,
                self.disk_tid,
                &start,
                end.as_deref(),
            )
        })?;
        if let Some((last_dk, _)) = last
            && dk <= last_dk
        {
            return Err(DatabaseError::Other(format!(
                "append_dup entry out of order in table {}",
                T::NAME
            )));
        }

        let new_epoch = {
            let mut ov = self.overlay.write();
            ov.table_mut(self.disk_tid, self.custom_prefix.clone())
                .put(dk.clone(), dv.clone());
            ov.write_epoch
        };
        self.advance_miss_gap_on_put(&dk, new_epoch);
        self.pos = CursorPos::At { dk, dv };
        Ok(())
    }
}
