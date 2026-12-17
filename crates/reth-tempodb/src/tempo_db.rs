//! Top-level storage backend bypass enum `TempoDb` supporting both stock MDBX (`--storage.v2`)
//! and TempoDB/evmdb (`--storage.v3`) under a single concrete `Database` type.
//!
//! Wiring `TempoFullNodeTypes = RethFullAdapter<TempoDb, TempoNode>` allows Commonware consensus,
//! RPC, and the node launcher to share one unified type across `--storage.v2` and `--storage.v3`,
//! while execution & prewarm hot paths bypass Reth's generic `Database`/`DbTx`/`DbDupCursorRO`
//! layers via `TempoDb::as_evmdb_radix()` and `TempoDb::state_view()`.

use std::{
    ops::{Bound, RangeBounds},
    path::PathBuf,
    sync::Arc,
};

use evmdb_radix::EvmdbRadixStore;
use metrics::Label;
use reth_db::DatabaseEnv;
use reth_db_api::{
    DatabaseError,
    common::{IterPairResult, PairResult, ValueOnlyResult},
    cursor::{
        DbCursorRO, DbCursorRW, DbDupCursorRO, DbDupCursorRW, DupWalker, RangeWalker, ReverseWalker,
        Walker,
    },
    database::Database,
    database_metrics::DatabaseMetrics,
    table::{DupSort, Encode, Table, TableImporter},
    transaction::{DbTx, DbTxMut},
};

fn walk_cursor<T: Table, C: DbCursorRO<T>>(
    cursor: &mut C,
    start_key: Option<T::Key>,
) -> Result<Walker<'_, T, C>, DatabaseError> {
    let start: IterPairResult<T> = match start_key {
        Some(key) => cursor.seek(key).transpose(),
        None => cursor.first().transpose(),
    };
    Ok(Walker::new(cursor, start))
}

fn walk_range_cursor<T: Table, C: DbCursorRO<T>>(
    cursor: &mut C,
    range: impl RangeBounds<T::Key>,
) -> Result<RangeWalker<'_, T, C>, DatabaseError> {
    let start: IterPairResult<T> = match range.start_bound().cloned() {
        Bound::Included(key) => cursor.seek(key).transpose(),
        Bound::Excluded(key) => match cursor.seek(key) {
            Ok(Some((found, val))) => {
                if found == *match range.start_bound() {
                    Bound::Excluded(k) => k,
                    _ => unreachable!(),
                } {
                    cursor.next().transpose()
                } else {
                    Some(Ok((found, val)))
                }
            }
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        },
        Bound::Unbounded => cursor.first().transpose(),
    };
    let end_key = range.end_bound().cloned();
    Ok(RangeWalker::new(cursor, start, end_key))
}

fn walk_back_cursor<T: Table, C: DbCursorRO<T>>(
    cursor: &mut C,
    start_key: Option<T::Key>,
) -> Result<ReverseWalker<'_, T, C>, DatabaseError> {
    let start: IterPairResult<T> = match start_key {
        Some(key) => match cursor.seek(key.clone()) {
            Ok(Some((found, val))) if found == key => Some(Ok((found, val))),
            Ok(Some(_)) => cursor.prev().transpose(),
            Ok(None) => cursor.last().transpose(),
            Err(e) => Some(Err(e)),
        },
        None => cursor.last().transpose(),
    };
    Ok(ReverseWalker::new(cursor, start))
}

use crate::{
    cursor::{TempoDbCursorRO, TempoDbCursorRW},
    env::TempoDbEnv,
    radix_view::EvmdbRadixStateView,
    tx::{TempoDbTx, TempoDbTxMut},
};

type MdbxTxRO = <DatabaseEnv as Database>::TX;
type MdbxTxRW = <DatabaseEnv as Database>::TXMut;
type MdbxCursorRO<T> = <MdbxTxRO as DbTx>::Cursor<T>;
type MdbxDupCursorRO<T> = <MdbxTxRO as DbTx>::DupCursor<T>;
type MdbxCursorRW<T> = <MdbxTxRW as DbTx>::Cursor<T>;
type MdbxDupCursorRW<T> = <MdbxTxRW as DbTx>::DupCursor<T>;

/// Unified top-level database handle for `TempoNode`.
///
/// - `TempoDb::Mdbx`: Stock MDBX (`--storage.v2`).
/// - `TempoDb::Evmdb`: On-disk `evmdb-radix` + `evmdb-disk` + `EvmdbTrie` (`--storage.v3`),
///   exposing zero-overhead direct bypass access via `as_evmdb_radix()` and `state_view()`.
#[derive(Clone, Debug)]
pub enum TempoDb {
    Mdbx(Arc<DatabaseEnv>),
    Evmdb(Arc<TempoDbEnv>),
}

impl TempoDb {
    /// Wrap a stock MDBX `DatabaseEnv`.
    #[inline]
    pub fn mdbx(db: DatabaseEnv) -> Self {
        Self::Mdbx(Arc::new(db))
    }

    /// Wrap a `TempoDbEnv` (`--storage.v3`).
    #[inline]
    pub fn evmdb(db: Arc<TempoDbEnv>) -> Self {
        Self::Evmdb(db)
    }

    /// Returns the attached [`crate::TempoArchiveProvider`] when running `--storage.v3 --storage.v3-history`.
    #[inline]
    pub fn archive(&self) -> Option<Arc<crate::archive::TempoArchiveProvider>> {
        match self {
            Self::Mdbx(_) => None,
            Self::Evmdb(env) => env.archive(),
        }
    }

    /// Returns `true` if backed by `evmdb` (`--storage.v3`).
    #[inline]
    pub const fn is_evmdb(&self) -> bool {
        matches!(self, Self::Evmdb(_))
    }

    /// Returns the underlying `DatabaseEnv` when running on `--storage.v2`.
    #[inline]
    pub fn as_mdbx(&self) -> Option<&Arc<DatabaseEnv>> {
        match self {
            Self::Mdbx(db) => Some(db),
            Self::Evmdb(_) => None,
        }
    }

    /// Returns the underlying `TempoDbEnv` when running on `--storage.v3`.
    #[inline]
    pub fn as_evmdb(&self) -> Option<&Arc<TempoDbEnv>> {
        match self {
            Self::Mdbx(_) => None,
            Self::Evmdb(db) => Some(db),
        }
    }

    /// Direct fast-path access to the 256-partition `EvmdbRadixStore`, bypassing Reth's
    /// generic `Database` / `DbTx` / `DbDupCursorRO` layers completely.
    #[inline]
    pub fn as_evmdb_radix(&self) -> Option<&Arc<EvmdbRadixStore>> {
        match self {
            Self::Mdbx(_) => None,
            Self::Evmdb(db) => Some(db.radix()),
        }
    }

    /// Constructs a zero-alloc `EvmdbRadixStateView` directly over `EvmdbRadixStore` when
    /// running on `--storage.v3`.
    #[inline]
    pub fn state_view(&self) -> Option<EvmdbRadixStateView> {
        match self {
            Self::Mdbx(_) => None,
            Self::Evmdb(db) => Some(db.state_view()),
        }
    }
}

impl From<DatabaseEnv> for TempoDb {
    #[inline]
    fn from(db: DatabaseEnv) -> Self {
        Self::Mdbx(Arc::new(db))
    }
}

impl From<Arc<DatabaseEnv>> for TempoDb {
    #[inline]
    fn from(db: Arc<DatabaseEnv>) -> Self {
        Self::Mdbx(db)
    }
}

impl From<Arc<TempoDbEnv>> for TempoDb {
    #[inline]
    fn from(db: Arc<TempoDbEnv>) -> Self {
        Self::Evmdb(db)
    }
}

impl Database for TempoDb {
    type TX = TempoDbTxEnum;
    type TXMut = TempoDbTxMutEnum;

    #[inline]
    fn tx(&self) -> Result<Self::TX, DatabaseError> {
        match self {
            Self::Mdbx(db) => Ok(TempoDbTxEnum::Mdbx(db.tx()?)),
            Self::Evmdb(db) => Ok(TempoDbTxEnum::Evmdb(db.tx()?)),
        }
    }

    #[inline]
    fn tx_mut(&self) -> Result<Self::TXMut, DatabaseError> {
        match self {
            Self::Mdbx(db) => Ok(TempoDbTxMutEnum::Mdbx(db.tx_mut()?)),
            Self::Evmdb(db) => Ok(TempoDbTxMutEnum::Evmdb(db.tx_mut()?)),
        }
    }

    #[inline]
    fn path(&self) -> PathBuf {
        match self {
            Self::Mdbx(db) => db.path(),
            Self::Evmdb(db) => db.path(),
        }
    }

    #[inline]
    fn oldest_reader_txnid(&self) -> Option<u64> {
        match self {
            Self::Mdbx(db) => db.oldest_reader_txnid(),
            Self::Evmdb(db) => db.oldest_reader_txnid(),
        }
    }

    #[inline]
    fn last_txnid(&self) -> Option<u64> {
        match self {
            Self::Mdbx(db) => db.last_txnid(),
            Self::Evmdb(db) => db.last_txnid(),
        }
    }
}

impl DatabaseMetrics for TempoDb {
    fn report_metrics(&self) {
        match self {
            Self::Mdbx(db) => db.report_metrics(),
            Self::Evmdb(db) => db.report_metrics(),
        }
    }

    fn gauge_metrics(&self) -> Vec<(&'static str, f64, Vec<Label>)> {
        match self {
            Self::Mdbx(db) => db.gauge_metrics(),
            Self::Evmdb(db) => db.gauge_metrics(),
        }
    }

    fn counter_metrics(&self) -> Vec<(&'static str, u64, Vec<Label>)> {
        match self {
            Self::Mdbx(db) => db.counter_metrics(),
            Self::Evmdb(db) => db.counter_metrics(),
        }
    }

    fn histogram_metrics(&self) -> Vec<(&'static str, f64, Vec<Label>)> {
        match self {
            Self::Mdbx(db) => db.histogram_metrics(),
            Self::Evmdb(db) => db.histogram_metrics(),
        }
    }
}

/// Read-only transaction enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbTxEnum {
    Mdbx(MdbxTxRO),
    Evmdb(TempoDbTx),
}

impl DbTx for TempoDbTxEnum {
    type Cursor<T: Table> = TempoDbCursorROEnum<T>;
    type DupCursor<T: DupSort> = TempoDbDupCursorROEnum<T>;

    #[inline]
    fn get<T: Table>(&self, key: T::Key) -> Result<Option<T::Value>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.get::<T>(key),
            Self::Evmdb(tx) => tx.get::<T>(key),
        }
    }

    #[inline]
    fn get_by_encoded_key<T: Table>(
        &self,
        key: &<T::Key as Encode>::Encoded,
    ) -> Result<Option<T::Value>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.get_by_encoded_key::<T>(key),
            Self::Evmdb(tx) => tx.get_by_encoded_key::<T>(key),
        }
    }

    #[inline]
    fn commit(self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.commit(),
            Self::Evmdb(tx) => tx.commit(),
        }
    }

    #[inline]
    fn abort(self) {
        match self {
            Self::Mdbx(tx) => tx.abort(),
            Self::Evmdb(tx) => tx.abort(),
        }
    }

    #[inline]
    fn cursor_read<T: Table>(&self) -> Result<Self::Cursor<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbCursorROEnum::Mdbx(tx.cursor_read::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbCursorROEnum::Evmdb(tx.cursor_read::<T>()?)),
        }
    }

    #[inline]
    fn cursor_dup_read<T: DupSort>(&self) -> Result<Self::DupCursor<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbDupCursorROEnum::Mdbx(tx.cursor_dup_read::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbDupCursorROEnum::Evmdb(tx.cursor_dup_read::<T>()?)),
        }
    }

    #[inline]
    fn entries<T: Table>(&self) -> Result<usize, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.entries::<T>(),
            Self::Evmdb(tx) => tx.entries::<T>(),
        }
    }

    #[inline]
    fn disable_long_read_transaction_safety(&mut self) {
        match self {
            Self::Mdbx(tx) => tx.disable_long_read_transaction_safety(),
            Self::Evmdb(tx) => tx.disable_long_read_transaction_safety(),
        }
    }
}

/// Read-write transaction enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbTxMutEnum {
    Mdbx(MdbxTxRW),
    Evmdb(TempoDbTxMut),
}

impl DbTx for TempoDbTxMutEnum {
    type Cursor<T: Table> = TempoDbCursorRWEnum<T>;
    type DupCursor<T: DupSort> = TempoDbDupCursorRWEnum<T>;

    #[inline]
    fn get<T: Table>(&self, key: T::Key) -> Result<Option<T::Value>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.get::<T>(key),
            Self::Evmdb(tx) => tx.get::<T>(key),
        }
    }

    #[inline]
    fn get_by_encoded_key<T: Table>(
        &self,
        key: &<T::Key as Encode>::Encoded,
    ) -> Result<Option<T::Value>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.get_by_encoded_key::<T>(key),
            Self::Evmdb(tx) => tx.get_by_encoded_key::<T>(key),
        }
    }

    #[inline]
    fn commit(self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.commit(),
            Self::Evmdb(tx) => tx.commit(),
        }
    }

    #[inline]
    fn abort(self) {
        match self {
            Self::Mdbx(tx) => tx.abort(),
            Self::Evmdb(tx) => tx.abort(),
        }
    }

    #[inline]
    fn cursor_read<T: Table>(&self) -> Result<Self::Cursor<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbCursorRWEnum::Mdbx(tx.cursor_read::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbCursorRWEnum::Evmdb(tx.cursor_read::<T>()?)),
        }
    }

    #[inline]
    fn cursor_dup_read<T: DupSort>(&self) -> Result<Self::DupCursor<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbDupCursorRWEnum::Mdbx(tx.cursor_dup_read::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbDupCursorRWEnum::Evmdb(tx.cursor_dup_read::<T>()?)),
        }
    }

    #[inline]
    fn entries<T: Table>(&self) -> Result<usize, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.entries::<T>(),
            Self::Evmdb(tx) => tx.entries::<T>(),
        }
    }

    #[inline]
    fn disable_long_read_transaction_safety(&mut self) {
        match self {
            Self::Mdbx(tx) => tx.disable_long_read_transaction_safety(),
            Self::Evmdb(tx) => tx.disable_long_read_transaction_safety(),
        }
    }
}

impl DbTxMut for TempoDbTxMutEnum {
    type CursorMut<T: Table> = TempoDbCursorRWEnum<T>;
    type DupCursorMut<T: DupSort> = TempoDbDupCursorRWEnum<T>;

    #[inline]
    fn put<T: Table>(&self, key: T::Key, value: T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.put::<T>(key, value),
            Self::Evmdb(tx) => tx.put::<T>(key, value),
        }
    }

    #[inline]
    fn delete<T: Table>(
        &self,
        key: T::Key,
        value: Option<T::Value>,
    ) -> Result<bool, DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.delete::<T>(key, value),
            Self::Evmdb(tx) => tx.delete::<T>(key, value),
        }
    }

    #[inline]
    fn clear<T: Table>(&self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(tx) => tx.clear::<T>(),
            Self::Evmdb(tx) => tx.clear::<T>(),
        }
    }

    #[inline]
    fn cursor_write<T: Table>(&self) -> Result<Self::CursorMut<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbCursorRWEnum::Mdbx(tx.cursor_write::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbCursorRWEnum::Evmdb(tx.cursor_write::<T>()?)),
        }
    }

    #[inline]
    fn cursor_dup_write<T: DupSort>(&self) -> Result<Self::DupCursorMut<T>, DatabaseError> {
        match self {
            Self::Mdbx(tx) => Ok(TempoDbDupCursorRWEnum::Mdbx(tx.cursor_dup_write::<T>()?)),
            Self::Evmdb(tx) => Ok(TempoDbDupCursorRWEnum::Evmdb(tx.cursor_dup_write::<T>()?)),
        }
    }
}

impl TableImporter for TempoDbTxMutEnum {}

/// Read-only table cursor enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbCursorROEnum<T: Table> {
    Mdbx(MdbxCursorRO<T>),
    Evmdb(TempoDbCursorRO<T>),
}

impl<T: Table> DbCursorRO<T> for TempoDbCursorROEnum<T> {
    #[inline]
    fn first(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.first(),
            Self::Evmdb(c) => c.first(),
        }
    }

    #[inline]
    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_exact(key),
            Self::Evmdb(c) => c.seek_exact(key),
        }
    }

    #[inline]
    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek(key),
            Self::Evmdb(c) => c.seek(key),
        }
    }

    #[inline]
    fn next(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next(),
            Self::Evmdb(c) => c.next(),
        }
    }

    #[inline]
    fn prev(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev(),
            Self::Evmdb(c) => c.prev(),
        }
    }

    #[inline]
    fn last(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.last(),
            Self::Evmdb(c) => c.last(),
        }
    }

    #[inline]
    fn current(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.current(),
            Self::Evmdb(c) => c.current(),
        }
    }

    #[inline]
    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        walk_cursor(self, start_key)
    }

    #[inline]
    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        walk_range_cursor(self, range)
    }

    #[inline]
    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        walk_back_cursor(self, start_key)
    }
}

/// Read-only `DupSort` cursor enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbDupCursorROEnum<T: DupSort> {
    Mdbx(MdbxDupCursorRO<T>),
    Evmdb(TempoDbCursorRO<T>),
}

impl<T: DupSort> DbCursorRO<T> for TempoDbDupCursorROEnum<T> {
    #[inline]
    fn first(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.first(),
            Self::Evmdb(c) => c.first(),
        }
    }

    #[inline]
    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_exact(key),
            Self::Evmdb(c) => c.seek_exact(key),
        }
    }

    #[inline]
    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek(key),
            Self::Evmdb(c) => c.seek(key),
        }
    }

    #[inline]
    fn next(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next(),
            Self::Evmdb(c) => c.next(),
        }
    }

    #[inline]
    fn prev(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev(),
            Self::Evmdb(c) => c.prev(),
        }
    }

    #[inline]
    fn last(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.last(),
            Self::Evmdb(c) => c.last(),
        }
    }

    #[inline]
    fn current(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.current(),
            Self::Evmdb(c) => c.current(),
        }
    }

    #[inline]
    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        walk_cursor(self, start_key)
    }

    #[inline]
    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        walk_range_cursor(self, range)
    }

    #[inline]
    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        walk_back_cursor(self, start_key)
    }
}

impl<T: DupSort> DbDupCursorRO<T> for TempoDbDupCursorROEnum<T> {
    #[inline]
    fn prev_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev_dup(),
            Self::Evmdb(c) => c.prev_dup(),
        }
    }

    #[inline]
    fn next_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next_dup(),
            Self::Evmdb(c) => c.next_dup(),
        }
    }

    #[inline]
    fn last_dup(&mut self) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.last_dup(),
            Self::Evmdb(c) => c.last_dup(),
        }
    }

    #[inline]
    fn next_no_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next_no_dup(),
            Self::Evmdb(c) => c.next_no_dup(),
        }
    }

    #[inline]
    fn next_dup_val(&mut self) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.next_dup_val(),
            Self::Evmdb(c) => c.next_dup_val(),
        }
    }

    #[inline]
    fn seek_by_key_subkey(&mut self, key: T::Key, subkey: T::SubKey) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_by_key_subkey(key, subkey),
            Self::Evmdb(c) => c.seek_by_key_subkey(key, subkey),
        }
    }

    #[inline]
    fn walk_dup(
        &mut self,
        key: Option<T::Key>,
        subkey: Option<T::SubKey>,
    ) -> Result<DupWalker<'_, T, Self>, DatabaseError> {
        let start: IterPairResult<T> = match (key, subkey) {
            (Some(key), Some(subkey)) => self
                .seek_by_key_subkey(key.clone(), subkey)
                .transpose()
                .map(|res| res.map(|val| (key, val))),
            (Some(key), None) => self.seek_exact(key).transpose(),
            (None, Some(subkey)) => self
                .first()
                .transpose()
                .and_then(|res| match res {
                    Ok((key, _)) => self
                        .seek_by_key_subkey(key.clone(), subkey)
                        .transpose()
                        .map(|r| r.map(|val| (key, val))),
                    Err(e) => Some(Err(e)),
                }),
            (None, None) => self.first().transpose(),
        };
        Ok(reth_db_api::cursor::DupWalker { cursor: self, start })
    }
}

/// Read-write table cursor enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbCursorRWEnum<T: Table> {
    Mdbx(MdbxCursorRW<T>),
    Evmdb(TempoDbCursorRW<T>),
}

impl<T: Table> DbCursorRO<T> for TempoDbCursorRWEnum<T> {
    #[inline]
    fn first(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.first(),
            Self::Evmdb(c) => c.first(),
        }
    }

    #[inline]
    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_exact(key),
            Self::Evmdb(c) => c.seek_exact(key),
        }
    }

    #[inline]
    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek(key),
            Self::Evmdb(c) => c.seek(key),
        }
    }

    #[inline]
    fn next(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next(),
            Self::Evmdb(c) => c.next(),
        }
    }

    #[inline]
    fn prev(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev(),
            Self::Evmdb(c) => c.prev(),
        }
    }

    #[inline]
    fn last(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.last(),
            Self::Evmdb(c) => c.last(),
        }
    }

    #[inline]
    fn current(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.current(),
            Self::Evmdb(c) => c.current(),
        }
    }

    #[inline]
    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        walk_cursor(self, start_key)
    }

    #[inline]
    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        walk_range_cursor(self, range)
    }

    #[inline]
    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        walk_back_cursor(self, start_key)
    }
}

impl<T: Table> DbCursorRW<T> for TempoDbCursorRWEnum<T> {
    #[inline]
    fn upsert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.upsert(key, value),
            Self::Evmdb(c) => c.upsert(key, value),
        }
    }

    #[inline]
    fn insert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.insert(key, value),
            Self::Evmdb(c) => c.insert(key, value),
        }
    }

    #[inline]
    fn append(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.append(key, value),
            Self::Evmdb(c) => c.append(key, value),
        }
    }

    #[inline]
    fn delete_current(&mut self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.delete_current(),
            Self::Evmdb(c) => c.delete_current(),
        }
    }
}

/// Read-write `DupSort` cursor enum for `TempoDb`.
#[derive(Debug)]
pub enum TempoDbDupCursorRWEnum<T: DupSort> {
    Mdbx(MdbxDupCursorRW<T>),
    Evmdb(TempoDbCursorRW<T>),
}

impl<T: DupSort> DbCursorRO<T> for TempoDbDupCursorRWEnum<T> {
    #[inline]
    fn first(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.first(),
            Self::Evmdb(c) => c.first(),
        }
    }

    #[inline]
    fn seek_exact(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_exact(key),
            Self::Evmdb(c) => c.seek_exact(key),
        }
    }

    #[inline]
    fn seek(&mut self, key: T::Key) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.seek(key),
            Self::Evmdb(c) => c.seek(key),
        }
    }

    #[inline]
    fn next(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next(),
            Self::Evmdb(c) => c.next(),
        }
    }

    #[inline]
    fn prev(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev(),
            Self::Evmdb(c) => c.prev(),
        }
    }

    #[inline]
    fn last(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.last(),
            Self::Evmdb(c) => c.last(),
        }
    }

    #[inline]
    fn current(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.current(),
            Self::Evmdb(c) => c.current(),
        }
    }

    #[inline]
    fn walk(&mut self, start_key: Option<T::Key>) -> Result<Walker<'_, T, Self>, DatabaseError> {
        walk_cursor(self, start_key)
    }

    #[inline]
    fn walk_range(
        &mut self,
        range: impl RangeBounds<T::Key>,
    ) -> Result<RangeWalker<'_, T, Self>, DatabaseError> {
        walk_range_cursor(self, range)
    }

    #[inline]
    fn walk_back(
        &mut self,
        start_key: Option<T::Key>,
    ) -> Result<ReverseWalker<'_, T, Self>, DatabaseError> {
        walk_back_cursor(self, start_key)
    }
}

impl<T: DupSort> DbDupCursorRO<T> for TempoDbDupCursorRWEnum<T> {
    #[inline]
    fn prev_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.prev_dup(),
            Self::Evmdb(c) => c.prev_dup(),
        }
    }

    #[inline]
    fn next_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next_dup(),
            Self::Evmdb(c) => c.next_dup(),
        }
    }

    #[inline]
    fn last_dup(&mut self) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.last_dup(),
            Self::Evmdb(c) => c.last_dup(),
        }
    }

    #[inline]
    fn next_no_dup(&mut self) -> PairResult<T> {
        match self {
            Self::Mdbx(c) => c.next_no_dup(),
            Self::Evmdb(c) => c.next_no_dup(),
        }
    }

    #[inline]
    fn next_dup_val(&mut self) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.next_dup_val(),
            Self::Evmdb(c) => c.next_dup_val(),
        }
    }

    #[inline]
    fn seek_by_key_subkey(&mut self, key: T::Key, subkey: T::SubKey) -> ValueOnlyResult<T> {
        match self {
            Self::Mdbx(c) => c.seek_by_key_subkey(key, subkey),
            Self::Evmdb(c) => c.seek_by_key_subkey(key, subkey),
        }
    }

    #[inline]
    fn walk_dup(
        &mut self,
        key: Option<T::Key>,
        subkey: Option<T::SubKey>,
    ) -> Result<DupWalker<'_, T, Self>, DatabaseError> {
        let start: IterPairResult<T> = match (key, subkey) {
            (Some(key), Some(subkey)) => self
                .seek_by_key_subkey(key.clone(), subkey)
                .transpose()
                .map(|res| res.map(|val| (key, val))),
            (Some(key), None) => self.seek_exact(key).transpose(),
            (None, Some(subkey)) => self
                .first()
                .transpose()
                .and_then(|res| match res {
                    Ok((key, _)) => self
                        .seek_by_key_subkey(key.clone(), subkey)
                        .transpose()
                        .map(|r| r.map(|val| (key, val))),
                    Err(e) => Some(Err(e)),
                }),
            (None, None) => self.first().transpose(),
        };
        Ok(reth_db_api::cursor::DupWalker { cursor: self, start })
    }
}

impl<T: DupSort> DbCursorRW<T> for TempoDbDupCursorRWEnum<T> {
    #[inline]
    fn upsert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.upsert(key, value),
            Self::Evmdb(c) => c.upsert(key, value),
        }
    }

    #[inline]
    fn insert(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.insert(key, value),
            Self::Evmdb(c) => c.insert(key, value),
        }
    }

    #[inline]
    fn append(&mut self, key: T::Key, value: &T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.append(key, value),
            Self::Evmdb(c) => c.append(key, value),
        }
    }

    #[inline]
    fn delete_current(&mut self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.delete_current(),
            Self::Evmdb(c) => c.delete_current(),
        }
    }
}

impl<T: DupSort> DbDupCursorRW<T> for TempoDbDupCursorRWEnum<T> {
    #[inline]
    fn delete_current_duplicates(&mut self) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.delete_current_duplicates(),
            Self::Evmdb(c) => c.delete_current_duplicates(),
        }
    }

    #[inline]
    fn append_dup(&mut self, key: T::Key, value: T::Value) -> Result<(), DatabaseError> {
        match self {
            Self::Mdbx(c) => c.append_dup(key, value),
            Self::Evmdb(c) => c.append_dup(key, value),
        }
    }
}
