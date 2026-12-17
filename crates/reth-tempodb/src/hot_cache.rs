//! Lightweight `tempodb_hot::CodeCache` + bounded read-through cache for `TempoDbEnv`.
//!
//! Cold reads go through `evmdb-disk::EvmdbDiskStore` (512 B `O_DIRECT` NVMe slabs via `io_uring`).
//! Promoting just-read state entries into a strictly bounded (64K-entry) read-through cache
//! eliminates redundant QD=1 NVMe re-reads when Reth's `write_state` / `write_hashed_state`
//! probes the exact same slots 10 ms later in the same block, while keeping memory strictly
//! bounded and 100% MVCC-consistent.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};

use parking_lot::RwLock;
use reth_db_api::Tables;
use tempodb_hot::CodeCache;
use tempodb_primitives::H256;

const MAX_READ_CACHE_ENTRIES: usize = 65_536;

#[inline]
fn is_cacheable_state_tid(tid: u8) -> bool {
    tid == (Tables::PlainAccountState as u8)
        || tid == (Tables::PlainStorageState as u8)
        || tid == (Tables::HashedAccounts as u8)
        || tid == (Tables::HashedStorages as u8)
}

pub(crate) struct HotStateCache {
    version: AtomicU64,
    code_cache: RwLock<CodeCache>,
    read_cache: RwLock<HashMap<(u8, Vec<u8>), Vec<u8>>>,
}

impl std::fmt::Debug for HotStateCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotStateCache")
            .field("version", &self.version.load(Ordering::Relaxed))
            .field("read_cache_len", &self.read_cache.read().len())
            .finish()
    }
}

impl HotStateCache {
    pub(crate) fn new(initial_version: u64) -> Self {
        Self {
            version: AtomicU64::new(initial_version),
            code_cache: RwLock::new(CodeCache::with_capacity(16_384, 32 * 1024 * 1024)),
            read_cache: RwLock::new(HashMap::with_capacity(4_096)),
        }
    }

    #[inline]
    pub(crate) fn is_current(&self, snap_version: u64) -> bool {
        self.version.load(Ordering::Acquire) == snap_version
    }

    #[inline]
    pub(crate) fn clear(&self) {
        self.code_cache.write().clear();
        self.read_cache.write().clear();
    }

    #[inline]
    pub(crate) fn set_version(&self, new_version: u64) {
        self.version.store(new_version, Ordering::Release);
    }

    #[inline]
    pub(crate) fn insert_bytecode(&self, key: &[u8], val: &[u8]) {
        if key.len() == 32 {
            let mut h = [0u8; 32];
            h.copy_from_slice(key);
            let _ = self.code_cache.write().insert(H256(h), val);
        }
    }

    #[inline]
    pub(crate) fn get_bytecode(&self, snap_version: u64, key: &[u8]) -> Option<Vec<u8>> {
        if !self.is_current(snap_version) || key.len() != 32 {
            return None;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(key);
        let cached = self.code_cache.read().get(&H256(h)).map(|b| b.to_vec())?;
        self.is_current(snap_version).then_some(cached)
    }

    /// Looks up a cached state value for `(disk_tid, dk)` if `snap_version` is latest.
    #[inline]
    pub(crate) fn get_state(&self, snap_version: u64, disk_tid: u8, dk: &[u8]) -> Option<Vec<u8>> {
        if !is_cacheable_state_tid(disk_tid) || !self.is_current(snap_version) {
            return None;
        }
        // Check under shared read lock (zero allocation on lookup via tuple key borrow not possible
        // for (u8, Vec<u8>), so only allocate when cache is non-empty).
        let guard = self.read_cache.read();
        if guard.is_empty() {
            return None;
        }
        let val = guard.get(&(disk_tid, dk.to_vec())).cloned()?;
        drop(guard);
        self.is_current(snap_version).then_some(val)
    }

    /// Promotes a freshly read state entry into the bounded read-through cache.
    #[inline]
    pub(crate) fn put_state(&self, snap_version: u64, disk_tid: u8, dk: Vec<u8>, dv: Vec<u8>) {
        if !is_cacheable_state_tid(disk_tid) || !self.is_current(snap_version) {
            return;
        }
        let mut guard = self.read_cache.write();
        if !self.is_current(snap_version) {
            return;
        }
        if guard.len() >= MAX_READ_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert((disk_tid, dk), dv);
    }

    /// Batch-promotes freshly prewarmed state entries into the bounded read-through cache.
    pub(crate) fn put_state_batch(
        &self,
        snap_version: u64,
        entries: impl IntoIterator<Item = (u8, Vec<u8>, Vec<u8>)>,
    ) {
        if !self.is_current(snap_version) {
            return;
        }
        let mut guard = self.read_cache.write();
        if !self.is_current(snap_version) {
            return;
        }
        for (tid, dk, dv) in entries {
            if !is_cacheable_state_tid(tid) {
                continue;
            }
            if guard.len() >= MAX_READ_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert((tid, dk), dv);
        }
    }

    /// Applies committed mutations atomically (called under `undo_log.write()` before bumping version).
    pub(crate) fn apply_commit_batch(
        &self,
        cleared_tids: &[u8],
        batch: &[(u8, Vec<u8>, Option<Vec<u8>>)],
    ) {
        let mut guard = self.read_cache.write();
        if !cleared_tids.is_empty() && !guard.is_empty() {
            guard.retain(|(tid, _), _| !cleared_tids.contains(tid));
        }
        for (tid, dk, dv) in batch {
            if !is_cacheable_state_tid(*tid) {
                continue;
            }
            match dv {
                Some(v) => {
                    if guard.len() >= MAX_READ_CACHE_ENTRIES {
                        guard.clear();
                    }
                    guard.insert((*tid, dk.clone()), v.clone());
                }
                None => {
                    guard.remove(&(*tid, dk.clone()));
                }
            }
        }
    }
}
