//! Read-only (`TempoDbTx`) and read-write (`TempoDbTxMut`) MVCC transactions backed by
//! `evmdb-disk::EvmdbDiskStore`.

use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

use parking_lot::RwLock;
use reth_db_api::{
    DatabaseError, Tables,
    table::{Compress, Decompress, DupSort, Encode, IntoVec, Table, TableImporter},
    transaction::{DbTx, DbTxMut},
};

use crate::{
    codec::{
        TableId, TableSchema, is_trie_table_type, prefix_exclusive_end, table_bounds,
    },
    cursor::{TempoDbCursorRO, TempoDbCursorRW},
    delta::TxWriteOverlay,
    env::{TempoDbEnv, UndoDelta, WriterPermit},
};

pub struct TempoDbTx {
    env: TempoDbEnv,
    read_version: u64,
}

impl std::fmt::Debug for TempoDbTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbTx")
            .field("read_version", &self.read_version)
            .finish()
    }
}

impl TempoDbTx {
    pub(crate) fn new(env: TempoDbEnv, read_version: u64) -> Self {
        Self { env, read_version }
    }

    #[inline]
    fn get_decompressed<T: Table>(&self, key: &[u8]) -> Result<Option<T::Value>, DatabaseError> {
        if let Some(Tables::Bytecodes) = T::TABLE
            && let Some(bytes) = self.env.inner.hot.get_bytecode(self.read_version, key)
        {
            return Ok(Some(T::Value::decompress(&bytes)?));
        }

        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let schema = TableSchema::for_table::<T>();

        if !T::DUPSORT {
            let dk = schema.encode_key_prefix(&custom_prefix, key);
            let raw = self.env.mvcc_get(self.read_version, disk_tid, &dk)?;
            if let Some(bytes) = raw {
                if let Some(Tables::Bytecodes) = T::TABLE
                    && self.env.inner.hot.is_current(self.read_version)
                {
                    self.env.inner.hot.insert_bytecode(key, &bytes);
                }
                return Ok(Some(T::Value::decompress(&bytes)?));
            }
            return Ok(None);
        }

        // DupSort table get(): returns the first duplicate value for `key` (matching MDBX).
        let prefix = schema.encode_key_prefix(&custom_prefix, key);
        let end = prefix_exclusive_end(&prefix);
        let mut iter = self.env.mvcc_scan_forward(
            self.read_version,
            None,
            disk_tid,
            &prefix,
            end.as_deref(),
        )?;
        let Some((dk, dv)) = iter.next_pair()? else {
            return Ok(None);
        };
        let Some((_, val)) = schema.decode_entry(custom_prefix.len(), &dk, &dv) else {
            return Ok(None);
        };
        Ok(Some(T::Value::decompress(&val)?))
    }
}

impl Drop for TempoDbTx {
    fn drop(&mut self) {
        self.env.unregister_reader(self.read_version);
    }
}

impl DbTx for TempoDbTx {
    type Cursor<T: Table> = TempoDbCursorRO<T>;
    type DupCursor<T: DupSort> = TempoDbCursorRO<T>;

    fn get<T: Table>(&self, key: T::Key) -> Result<Option<T::Value>, DatabaseError> {
        let encoded = key.encode();
        self.get_by_encoded_key::<T>(&encoded)
    }

    fn get_by_encoded_key<T: Table>(
        &self,
        key: &<T::Key as Encode>::Encoded,
    ) -> Result<Option<T::Value>, DatabaseError> {
        self.get_decompressed::<T>(key.as_ref())
    }

    fn commit(self) -> Result<(), DatabaseError> {
        Ok(())
    }

    fn abort(self) {}

    fn cursor_read<T: Table>(&self) -> Result<Self::Cursor<T>, DatabaseError> {
        Ok(TempoDbCursorRO::new(self.env.clone(), self.read_version))
    }

    fn cursor_dup_read<T: DupSort>(&self) -> Result<Self::DupCursor<T>, DatabaseError> {
        Ok(TempoDbCursorRO::new(self.env.clone(), self.read_version))
    }

    fn entries<T: Table>(&self) -> Result<usize, DatabaseError> {
        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let (start, end) = table_bounds(&custom_prefix);
        let mut iter = self.env.mvcc_scan_forward(
            self.read_version,
            None,
            disk_tid,
            &start,
            end.as_deref(),
        )?;
        let mut count = 0usize;
        while iter.next_pair()?.is_some() {
            count += 1;
        }
        Ok(count)
    }

    fn disable_long_read_transaction_safety(&mut self) {}
}

pub struct TempoDbTxMut {
    env: TempoDbEnv,
    base_version: u64,
    overlay: Arc<RwLock<TxWriteOverlay>>,
    _permit: WriterPermit,
}

impl std::fmt::Debug for TempoDbTxMut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbTxMut")
            .field("base_version", &self.base_version)
            .finish()
    }
}

impl TempoDbTxMut {
    pub(crate) fn new(env: TempoDbEnv, base_version: u64, permit: WriterPermit) -> Self {
        Self {
            env,
            base_version,
            overlay: Arc::new(RwLock::new(TxWriteOverlay::default())),
            _permit: permit,
        }
    }

    fn get_decompressed<T: Table>(&self, key: &[u8]) -> Result<Option<T::Value>, DatabaseError> {
        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let schema = TableSchema::for_table::<T>();

        if !T::DUPSORT {
            let dk = schema.encode_key_prefix(&custom_prefix, key);
            {
                let ov = self.overlay.read();
                if let Some(tbl) = ov.table(disk_tid, &custom_prefix) {
                    if let Some(entry) = tbl.writes.get(&dk) {
                        return match entry {
                            Some(bytes) => Ok(Some(T::Value::decompress(bytes)?)),
                            None => Ok(None),
                        };
                    }
                    if tbl.cleared {
                        return Ok(None);
                    }
                }
            }
            let raw = self.env.mvcc_get(self.base_version, disk_tid, &dk)?;
            return match raw {
                Some(bytes) => Ok(Some(T::Value::decompress(&bytes)?)),
                None => Ok(None),
            };
        }

        let prefix = schema.encode_key_prefix(&custom_prefix, key);
        let end = prefix_exclusive_end(&prefix);
        let ov = self.overlay.read();
        let tbl_ov = ov.table(disk_tid, &custom_prefix);
        let mut iter = self.env.mvcc_scan_forward(
            self.base_version,
            tbl_ov,
            disk_tid,
            &prefix,
            end.as_deref(),
        )?;
        drop(ov);

        let Some((dk, dv)) = iter.next_pair()? else {
            return Ok(None);
        };
        let Some((_, val)) = schema.decode_entry(custom_prefix.len(), &dk, &dv) else {
            return Ok(None);
        };
        Ok(Some(T::Value::decompress(&val)?))
    }
}

impl DbTx for TempoDbTxMut {
    type Cursor<T: Table> = TempoDbCursorRW<T>;
    type DupCursor<T: DupSort> = TempoDbCursorRW<T>;

    fn get<T: Table>(&self, key: T::Key) -> Result<Option<T::Value>, DatabaseError> {
        let encoded = key.encode();
        self.get_by_encoded_key::<T>(&encoded)
    }

    fn get_by_encoded_key<T: Table>(
        &self,
        key: &<T::Key as Encode>::Encoded,
    ) -> Result<Option<T::Value>, DatabaseError> {
        self.get_decompressed::<T>(key.as_ref())
    }

    fn commit(self) -> Result<(), DatabaseError> {
        let Self {
            env,
            base_version,
            overlay,
            _permit,
        } = self;

        let mut ov = overlay.write();
        if !ov.dirty || ov.tables.is_empty() {
            return Ok(());
        }
        let tables = std::mem::take(&mut ov.tables);
        drop(ov);

        let new_version = base_version + 1;
        let bytecodes_tid = Tables::Bytecodes as u8;

        // Materialize all mutations (expanding cleared tables into explicit tombstones).
        let mut batch: Vec<(u8, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        let mut cleared_tids: Vec<u8> = Vec::new();
        let mut bytecodes_cleared = false;
        let mut bytecodes_updates: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();

        for ((disk_tid, custom_prefix), tbl_ov) in tables {
            if tbl_ov.cleared {
                cleared_tids.push(disk_tid);
                if disk_tid == bytecodes_tid && custom_prefix.is_empty() {
                    bytecodes_cleared = true;
                }
                let (start, end) = table_bounds(&custom_prefix);
                let existing = env
                    .inner
                    .store
                    .scan_range(disk_tid, &start, end.as_deref())
                    .map_err(|e| {
                        DatabaseError::Other(format!("evmdb-disk scan on clear failed: {e}"))
                    })?;
                for item in existing {
                    let (ek, _) = item.map_err(|e| {
                        DatabaseError::Other(format!("evmdb-disk clear iter failed: {e}"))
                    })?;
                    if !tbl_ov.writes.contains_key(&ek) {
                        batch.push((disk_tid, ek, None));
                    }
                }
            }

            for (dk, dv) in tbl_ov.writes {
                if disk_tid == bytecodes_tid && custom_prefix.is_empty() {
                    bytecodes_updates.push((dk.clone(), dv.clone()));
                }
                batch.push((disk_tid, dk, dv));
            }
        }

        if batch.is_empty() {
            return Ok(());
        }

        // Apply atomically under undo_log write lock so pinned older readers keep exact snapshot isolation.
        {
            let mut undo_guard = env.inner.undo_log.write();
            if env.has_older_readers(base_version) {
                let mut undo_tables: BTreeMap<u8, BTreeMap<Vec<u8>, Option<Vec<u8>>>> =
                    BTreeMap::new();
                for (tid, dk, _) in &batch {
                    let prev = env
                        .inner
                        .store
                        .get(*tid, dk)
                        .map_err(|e| {
                            DatabaseError::Other(format!("evmdb-disk mvcc undo read failed: {e}"))
                        })?;
                    undo_tables
                        .entry(*tid)
                        .or_default()
                        .entry(dk.clone())
                        .or_insert(prev);
                }
                undo_guard.push_back(UndoDelta {
                    version: new_version,
                    tables: undo_tables,
                });
            }

            {
                let mut l0_dup = env.inner.l0_only_dup.write();
                if !l0_dup.is_empty() {
                    for (tid, dk, dv) in &batch {
                        if let Some(klen) = TempoDbEnv::fixed_dup_key_len_for_tid(*tid)
                            && dk.len() >= klen
                            && let Some(map) = l0_dup.get_mut(&(*tid, dk[..klen].to_vec()))
                        {
                            match dv {
                                Some(v) => {
                                    map.insert(dk.clone(), v.clone());
                                }
                                None => {
                                    map.remove(dk);
                                }
                            }
                        }
                    }
                }
            }

            env.inner.hot.apply_commit_batch(&cleared_tids, &batch);

            env.inner
                .store
                .put_batch(batch)
                .map_err(|e| DatabaseError::Other(format!("evmdb-disk commit failed: {e}")))?;

            if bytecodes_cleared {
                env.inner.hot.clear();
            }
            for (k, v) in &bytecodes_updates {
                match v {
                    Some(bytes) => env.inner.hot.insert_bytecode(k, bytes),
                    None => env.inner.hot.clear(),
                }
            }
            env.inner.hot.set_version(new_version);
            env.inner
                .current_version
                .store(new_version, Ordering::Release);
        }

        let total_commits = env.inner.commits.fetch_add(1, Ordering::Relaxed) + 1;
        env.maybe_auto_checkpoint(total_commits)?;

        drop(_permit);
        Ok(())
    }

    fn abort(self) {}

    fn cursor_read<T: Table>(&self) -> Result<Self::Cursor<T>, DatabaseError> {
        Ok(TempoDbCursorRW::new(
            self.env.clone(),
            self.base_version,
            self.overlay.clone(),
        ))
    }

    fn cursor_dup_read<T: DupSort>(&self) -> Result<Self::DupCursor<T>, DatabaseError> {
        Ok(TempoDbCursorRW::new(
            self.env.clone(),
            self.base_version,
            self.overlay.clone(),
        ))
    }

    fn entries<T: Table>(&self) -> Result<usize, DatabaseError> {
        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let (start, end) = table_bounds(&custom_prefix);
        let ov = self.overlay.read();
        let tbl_ov = ov.table(disk_tid, &custom_prefix);
        let mut iter = self.env.mvcc_scan_forward(
            self.base_version,
            tbl_ov,
            disk_tid,
            &start,
            end.as_deref(),
        )?;
        drop(ov);
        let mut count = 0usize;
        while iter.next_pair()?.is_some() {
            count += 1;
        }
        Ok(count)
    }

    fn disable_long_read_transaction_safety(&mut self) {}
}

impl DbTxMut for TempoDbTxMut {
    type CursorMut<T: Table> = TempoDbCursorRW<T>;
    type DupCursorMut<T: DupSort> = TempoDbCursorRW<T>;

    fn put<T: Table>(&self, key: T::Key, value: T::Value) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let k = key.encode().into_vec();
        let mut v = Vec::new();
        value.compress_to_buf(&mut v);

        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let schema = TableSchema::for_table::<T>();
        let (dk, dv) = schema.encode_entry(&custom_prefix, &k, &v);

        let mut ov = self.overlay.write();
        ov.table_mut(disk_tid, custom_prefix).put(dk, dv);
        Ok(())
    }

    fn delete<T: Table>(
        &self,
        key: T::Key,
        value: Option<T::Value>,
    ) -> Result<bool, DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(false);
        }
        let k = key.encode().into_vec();
        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let schema = TableSchema::for_table::<T>();

        if !T::DUPSORT {
            let dk = schema.encode_key_prefix(&custom_prefix, &k);
            let exists = self.point_exists(disk_tid, &custom_prefix, &dk)?;
            if !exists {
                return Ok(false);
            }
            let mut ov = self.overlay.write();
            ov.table_mut(disk_tid, custom_prefix).delete(dk);
            return Ok(true);
        }

        if let Some(val) = value {
            let mut v = Vec::new();
            val.compress_to_buf(&mut v);
            let (dk, dv) = schema.encode_entry(&custom_prefix, &k, &v);
            let cur = self.point_get_raw(disk_tid, &custom_prefix, &dk)?;
            if cur.as_deref() != Some(dv.as_slice()) {
                return Ok(false);
            }
            let mut ov = self.overlay.write();
            ov.table_mut(disk_tid, custom_prefix).delete(dk);
            return Ok(true);
        }

        // Delete all duplicates for `key`.
        let prefix = schema.encode_key_prefix(&custom_prefix, &k);
        let end = prefix_exclusive_end(&prefix);
        let to_delete = {
            let ov = self.overlay.read();
            let tbl_ov = ov.table(disk_tid, &custom_prefix);
            let mut iter = self.env.mvcc_scan_forward(
                self.base_version,
                tbl_ov,
                disk_tid,
                &prefix,
                end.as_deref(),
            )?;
            let mut keys = Vec::new();
            while let Some((dk, _)) = iter.next_pair()? {
                keys.push(dk);
            }
            keys
        };
        if to_delete.is_empty() {
            return Ok(false);
        }
        let mut ov = self.overlay.write();
        let tbl = ov.table_mut(disk_tid, custom_prefix);
        for dk in to_delete {
            tbl.delete(dk);
        }
        Ok(true)
    }

    fn clear<T: Table>(&self) -> Result<(), DatabaseError> {
        if self.env.skip_trie_writes() && is_trie_table_type::<T>() {
            return Ok(());
        }
        let id = TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let mut ov = self.overlay.write();
        ov.table_mut(disk_tid, custom_prefix).clear();
        Ok(())
    }

    fn cursor_write<T: Table>(&self) -> Result<Self::CursorMut<T>, DatabaseError> {
        Ok(TempoDbCursorRW::new(
            self.env.clone(),
            self.base_version,
            self.overlay.clone(),
        ))
    }

    fn cursor_dup_write<T: DupSort>(&self) -> Result<Self::DupCursorMut<T>, DatabaseError> {
        Ok(TempoDbCursorRW::new(
            self.env.clone(),
            self.base_version,
            self.overlay.clone(),
        ))
    }
}

impl TempoDbTxMut {
    fn point_get_raw(
        &self,
        disk_tid: u8,
        custom_prefix: &[u8],
        dk: &[u8],
    ) -> Result<Option<Vec<u8>>, DatabaseError> {
        {
            let ov = self.overlay.read();
            if let Some(tbl) = ov.table(disk_tid, custom_prefix) {
                if let Some(entry) = tbl.writes.get(dk) {
                    return Ok(entry.clone());
                }
                if tbl.cleared {
                    return Ok(None);
                }
            }
        }
        self.env.mvcc_get(self.base_version, disk_tid, dk)
    }

    fn point_exists(
        &self,
        disk_tid: u8,
        custom_prefix: &[u8],
        dk: &[u8],
    ) -> Result<bool, DatabaseError> {
        Ok(self.point_get_raw(disk_tid, custom_prefix, dk)?.is_some())
    }
}

impl TableImporter for TempoDbTxMut {}
