//! Transaction snapshots, checkpointing, and batched prewarm for EVMDB.

use std::{
    collections::BTreeMap,
    ops::{Bound, RangeInclusive},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use alloy_primitives::{Address, B256, U256, keccak256};
use evmdb_disk::{
    ActiveIoBackend, CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle, ReadSnapshot,
    SUPERBLOCK_FILENAME, StoreConfig, TelemetrySnapshot,
};
use metrics::Label;
use parking_lot::{Condvar, Mutex, RwLock};
use reth_db_api::{
    DatabaseError, Tables,
    database::Database,
    database_metrics::DatabaseMetrics,
    table::{Decompress, Encode},
};
use reth_primitives_traits::{Account, StorageEntry};
use tempodb_primitives::H256;

use crate::{
    codec::next_lex_key,
    delta::{EncodedRow, MergedForwardIter, TableOverlay},
    hot_cache::HotStateCache,
    tx::{TempoDbTx, TempoDbTxMut},
};

/// Default dirty L0 byte threshold before automatically spilling L0 to an immutable L1 slab.
pub const DEFAULT_MAX_L0_BYTES: u64 = 64 * 1024 * 1024;

/// Configuration for `TempoDbEnv`.
#[derive(Debug, Clone)]
pub struct TempoDbConfig {
    /// Underlying `evmdb-disk::EvmdbDiskStore` configuration (`O_DIRECT`, batch size, compaction).
    pub store: StoreConfig,
    /// Omit trie nodes when using an external root calculator. The node
    /// overrides the library default (`true`) to keep incremental reth roots.
    pub skip_trie_writes: bool,
    /// Maximum dirty L0 bytes before automatically flushing an immutable L1 slab (`0` disables).
    /// Defaults to 64 MiB.
    pub max_l0_bytes: u64,
    /// Optional commit-count interval for periodic checkpoint flushes (`0` disables).
    /// Defaults to `0` (use `max_l0_bytes` or explicit `flush_checkpoint`).
    pub checkpoint_interval_commits: u64,
    /// Flush remaining dirty L0 to an immutable slab + superblock on graceful `Drop` of the last
    /// `TempoDbEnv` handle. Defaults to `true`.
    pub flush_on_drop: bool,
}

impl Default for TempoDbConfig {
    fn default() -> Self {
        Self {
            store: StoreConfig::default(),
            skip_trie_writes: true,
            max_l0_bytes: DEFAULT_MAX_L0_BYTES,
            checkpoint_interval_commits: 0,
            flush_on_drop: true,
        }
    }
}

impl TempoDbConfig {
    pub fn with_skip_trie_writes(mut self, skip: bool) -> Self {
        self.skip_trie_writes = skip;
        self
    }

    pub fn with_max_l0_bytes(mut self, bytes: u64) -> Self {
        self.max_l0_bytes = bytes;
        self
    }

    pub fn with_checkpoint_interval_commits(mut self, commits: u64) -> Self {
        self.checkpoint_interval_commits = commits;
        self
    }

    pub fn with_o_direct(mut self, o_direct: bool) -> Self {
        self.store.o_direct = o_direct;
        self
    }

    pub fn with_background_worker(mut self, background_worker: bool) -> Self {
        self.store.background_worker = background_worker;
        self
    }

    pub fn with_l1_compaction_trigger(mut self, trigger: usize) -> Self {
        self.store.l1_compaction_trigger = trigger;
        self
    }
}

/// Option B (Static Files = WAL) crash recovery plan comparing persisted `evmdb.superblock`
/// `checkpoint_block` `C` against `static_file_tip` `S`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionBRecoveryStatus {
    pub checkpoint_block: u64,
    pub static_file_tip: u64,
    pub blocks_to_replay: u64,
    pub replay_range: Option<RangeInclusive<u64>>,
}

/// Readers share one view until the next commit. A commit publishes the new
/// view after applying the entire batch. Old readers keep the old map roots
/// instead of asking the writer to look up and log every overwritten value.
#[derive(Debug)]
pub(crate) struct Version {
    pub(crate) number: u64,
    pub(crate) disk: ReadSnapshot,
}

pub(crate) struct WriterGate {
    active: Mutex<bool>,
    cvar: Condvar,
}

impl WriterGate {
    pub(crate) fn new() -> Self {
        Self {
            active: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }
}

pub(crate) struct WriterPermit {
    inner: Arc<TempoDbInner>,
}

impl std::fmt::Debug for WriterPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriterPermit")
    }
}

impl WriterPermit {
    pub(crate) fn acquire(inner: Arc<TempoDbInner>) -> Self {
        let mut active = inner.write_gate.active.lock();
        while *active {
            inner.write_gate.cvar.wait(&mut active);
        }
        *active = true;
        drop(active);
        Self { inner }
    }
}

impl Drop for WriterPermit {
    fn drop(&mut self) {
        let mut active = self.inner.write_gate.active.lock();
        *active = false;
        self.inner.write_gate.cvar.notify_one();
    }
}

pub(crate) struct TempoDbInner {
    pub(crate) path: PathBuf,
    pub(crate) store: Arc<EvmdbDiskStore>,
    pub(crate) config: TempoDbConfig,
    pub(crate) hot: HotStateCache,
    pub(crate) head: RwLock<Arc<Version>>,
    /// A prewarm reads the live store, not a pinned view. Don't promote
    /// partial writes to the cache while a batch is being applied.
    pub(crate) publication: RwLock<()>,
    /// Serializes write transactions (matching MDBX single-writer MVCC semantics)
    /// while readers never acquire this lock.
    pub(crate) write_gate: WriterGate,
    pub(crate) active_readers: Mutex<BTreeMap<u64, usize>>,
    pub(crate) commits: AtomicU64,
    pub(crate) checkpoints: AtomicU64,
    pub(crate) flush_on_drop: AtomicBool,
    /// Automatic checkpoint flush running on the store's background worker, if any. The next
    /// automatic flush waits for it, so at most one frozen L0 is queued behind the active one.
    pub(crate) pending_flush: Mutex<Option<FlushHandle>>,
}

impl std::fmt::Debug for TempoDbInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbInner")
            .field("path", &self.path)
            .field("version", &self.head.read().number)
            .field("checkpoint_block", &self.store.checkpoint_block())
            .field("skip_trie_writes", &self.config.skip_trie_writes)
            .finish()
    }
}

impl Drop for TempoDbInner {
    fn drop(&mut self) {
        if self.flush_on_drop.load(Ordering::Acquire) {
            let _ = self.store.wait_background();
            if self.store.telemetry().l0_bytes > 0 {
                let cp_block = self.store.checkpoint_block();
                let cp_hash = self.store.checkpoint_hash();
                let cp_root = self.store.state_root();
                let _ = self
                    .store
                    .flush_checkpoint(cp_block, cp_hash, cp_root, cp_block);
            }
        }
    }
}

/// TempoDB database environment implementing reth's `Database` trait with ZERO libmdbx,
/// backed directly by `evmdb-disk::EvmdbDiskStore`.
#[derive(Clone, Debug)]
pub struct TempoDbEnv {
    pub(crate) inner: Arc<TempoDbInner>,
}

impl TempoDbEnv {
    /// Opens or creates an on-disk `TempoDbEnv` at `path` with default `--storage.v3` config.
    ///
    /// Creates `evmdb.superblock` and immutable 4 KiB `slab_*.slab` files —
    /// ZERO `mdbx.dat`, ZERO `tempodb.wal`, ZERO full-DB `tempodb.ckpt`.
    pub fn open(path: impl AsRef<Path>) -> eyre::Result<Self> {
        Self::open_with_config(path, TempoDbConfig::default())
    }

    /// Opens or creates an on-disk `TempoDbEnv` at `path` with explicit `TempoDbConfig`.
    pub fn open_with_config(path: impl AsRef<Path>, config: TempoDbConfig) -> eyre::Result<Self> {
        let dir = path.as_ref().to_path_buf();
        let store = EvmdbDiskStore::open_with_config(&dir, config.store.clone())
            .map_err(|e| eyre::eyre!("open evmdb-disk store at {}: {e}", dir.display()))?;
        let initial_version = store.superblock_generation();
        let flush_on_drop = config.flush_on_drop;
        let inner = Arc::new(TempoDbInner {
            path: dir,
            head: RwLock::new(Arc::new(Version {
                number: initial_version,
                disk: store.snapshot()?,
            })),
            store: Arc::new(store),
            config,
            hot: HotStateCache::new(initial_version),
            publication: RwLock::new(()),
            write_gate: WriterGate::new(),
            active_readers: Mutex::new(BTreeMap::new()),
            commits: AtomicU64::new(0),
            checkpoints: AtomicU64::new(0),
            flush_on_drop: AtomicBool::new(flush_on_drop),
            pending_flush: Mutex::new(None),
        });
        Ok(Self { inner })
    }

    /// Returns a reference to the underlying `evmdb-disk::EvmdbDiskStore`.
    #[inline]
    pub fn store(&self) -> &Arc<EvmdbDiskStore> {
        &self.inner.store
    }

    /// Returns `true` if trie table (`AccountsTrie`, `StoragesTrie`) writes are NO-OPs.
    #[inline]
    pub fn skip_trie_writes(&self) -> bool {
        self.inner.config.skip_trie_writes
    }

    /// Returns the path of the dual-slot CRC32C `evmdb.superblock` file.
    pub fn superblock_path(&self) -> PathBuf {
        self.inner.path.join(SUPERBLOCK_FILENAME)
    }

    /// Current durable checkpoint block `C` recorded in `evmdb.superblock`.
    #[inline]
    pub fn checkpoint_block(&self) -> u64 {
        self.inner.store.checkpoint_block()
    }

    /// Current durable checkpoint block hash recorded in `evmdb.superblock`.
    #[inline]
    pub fn checkpoint_hash(&self) -> B256 {
        B256::from(self.inner.store.checkpoint_hash().0)
    }

    /// Current durable checkpoint state root recorded in `evmdb.superblock`.
    #[inline]
    pub fn state_root(&self) -> B256 {
        B256::from(self.inner.store.state_root().0)
    }

    /// Monotonic generation of `evmdb.superblock`.
    #[inline]
    pub fn superblock_generation(&self) -> u64 {
        self.inner.store.superblock_generation()
    }

    /// Point-in-time `evmdb-disk` telemetry (cold `O_DIRECT` reads, L0 hits, coalescing, flush bytes).
    #[inline]
    pub fn telemetry(&self) -> TelemetrySnapshot {
        self.inner.store.telemetry()
    }

    /// Active I/O backend (`UringODirect` vs `PreadFallback`).
    pub fn active_io_backend(&self) -> eyre::Result<ActiveIoBackend> {
        self.inner
            .store
            .active_io_backend()
            .map_err(|e| eyre::eyre!("evmdb-disk active_io_backend: {e}"))
    }

    /// Total write transactions committed since open.
    #[inline]
    pub fn commits(&self) -> u64 {
        self.inner.commits.load(Ordering::Relaxed)
    }

    /// Total checkpoint flushes completed since open.
    #[inline]
    pub fn checkpoints(&self) -> u64 {
        self.inner.checkpoints.load(Ordering::Relaxed)
    }

    /// Clears the optional in-RAM `CodeCache` (useful before cold-disk benchmarks).
    pub fn clear_hot_cache(&self) {
        self.inner.hot.clear();
    }

    /// Controls whether dropping the last `TempoDbEnv` flushes dirty L0.
    /// Set to `false` in tests simulating an abrupt SIGKILL crash for Option B recovery.
    pub fn set_flush_on_drop(&self, enabled: bool) {
        self.inner.flush_on_drop.store(enabled, Ordering::Release);
    }

    // =========================================================================
    // Zero-WAL Option B Checkpointing & Recovery
    // =========================================================================

    /// Synchronous Zero-WAL Option B checkpoint flush.
    ///
    /// Enforces the Static Files = WAL invariant (`checkpoint_block <= static_file_tip`),
    /// freezes L0 into an immutable sorted 4 KiB L1 slab, `fsync`s slab + dir,
    /// updates the DRAM `FingerprintIndex`, and atomically flips `evmdb.superblock`.
    pub fn flush_checkpoint(
        &self,
        checkpoint_block: u64,
        checkpoint_hash: B256,
        state_root: B256,
        static_file_tip: u64,
    ) -> eyre::Result<CheckpointReceipt> {
        let _publication = self.inner.publication.write();
        // Let queued background flushes land first so slab ids stay in write order.
        self.wait_pending_flush()
            .map_err(|e| eyre::eyre!("evmdb-disk background flush failed: {e}"))?;
        self.inner
            .store
            .wait_background()
            .map_err(|e| eyre::eyre!("evmdb-disk wait_background failed: {e}"))?;
        let receipt = self
            .inner
            .store
            .flush_checkpoint(
                checkpoint_block,
                H256(checkpoint_hash.0),
                H256(state_root.0),
                static_file_tip,
            )
            .map_err(|e| eyre::eyre!("evmdb-disk flush_checkpoint failed: {e}"))?;
        self.refresh_snapshot()?;
        self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(receipt)
    }

    /// Non-blocking background Zero-WAL Option B checkpoint flush.
    pub fn flush_checkpoint_async(
        &self,
        checkpoint_block: u64,
        checkpoint_hash: B256,
        state_root: B256,
        static_file_tip: u64,
    ) -> eyre::Result<FlushHandle> {
        let _publication = self.inner.publication.write();
        let handle = self
            .inner
            .store
            .flush_checkpoint_async(
                checkpoint_block,
                H256(checkpoint_hash.0),
                H256(state_root.0),
                static_file_tip,
            )
            .map_err(|e| eyre::eyre!("evmdb-disk flush_checkpoint_async failed: {e}"))?;
        self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(handle)
    }

    /// Convenience synchronous checkpoint flushing current L0 to an immutable L1 slab and
    /// flipping `evmdb.superblock` at the current durable checkpoint block (enforcing `S >= C`).
    pub fn checkpoint(&self) -> eyre::Result<()> {
        let cp_block = self.inner.store.checkpoint_block();
        let cp_hash = self.checkpoint_hash();
        let cp_root = self.state_root();
        let _ = self.flush_checkpoint(cp_block, cp_hash, cp_root, cp_block)?;
        Ok(())
    }

    /// Synchronously compacts all active L1 + L2 slabs into a single bottom-level L2 slab,
    /// reclaiming tombstones and obsolete slab files.
    pub fn compact(&self) -> eyre::Result<Option<CompactionStats>> {
        let _publication = self.inner.publication.write();
        let stats = self.inner.store.compact_l1_to_l2()?;
        self.refresh_snapshot()?;
        Ok(stats)
    }

    // A manual flush or compaction changes the physical layers but not the
    // transaction number. Release the old view even if no more writes follow.
    fn refresh_snapshot(&self) -> eyre::Result<()> {
        let disk = self.inner.store.snapshot()?;
        let mut head = self.inner.head.write();
        *head = Arc::new(Version {
            number: head.number,
            disk,
        });
        Ok(())
    }

    /// Waits for all queued background flush and compaction jobs to finish.
    pub fn wait_background(&self) -> eyre::Result<()> {
        let _publication = self.inner.publication.write();
        self.inner.store.wait_background()?;
        self.refresh_snapshot()
    }

    /// Evaluates Option B crash recovery status comparing persisted `checkpoint_block` `C`
    /// against `static_file_tip` `S`. Refuses if `C > S`.
    pub fn check_option_b_recovery(
        &self,
        static_file_tip: u64,
    ) -> eyre::Result<OptionBRecoveryStatus> {
        let checkpoint_block = self.checkpoint_block();
        if checkpoint_block > static_file_tip {
            eyre::bail!(
                "Option B invariant violated: checkpoint_block ({checkpoint_block}) > static_file_tip ({static_file_tip})"
            );
        }
        let blocks_to_replay = static_file_tip - checkpoint_block;
        let replay_range = if blocks_to_replay > 0 {
            Some((checkpoint_block + 1)..=static_file_tip)
        } else {
            None
        };
        Ok(OptionBRecoveryStatus {
            checkpoint_block,
            static_file_tip,
            blocks_to_replay,
            replay_range,
        })
    }

    /// Executes Option B crash recovery when `static_file_tip S > checkpoint_block C`.
    ///
    /// Invokes `replay_block(block_num)` for each block in `(C + 1)..=S` (returning
    /// `(block_hash, state_root)`), then atomically flushes a durable checkpoint at block `S`.
    pub fn recover_option_b<F>(
        &self,
        static_file_tip: u64,
        mut replay_block: F,
    ) -> eyre::Result<OptionBRecoveryStatus>
    where
        F: FnMut(u64) -> eyre::Result<(B256, B256)>,
    {
        let status = self.check_option_b_recovery(static_file_tip)?;
        if let Some(range) = status.replay_range.clone() {
            let mut last_hash = self.checkpoint_hash();
            let mut last_root = self.state_root();
            for block_num in range {
                let (h, r) = replay_block(block_num)?;
                last_hash = h;
                last_root = r;
            }
            let _ = self.flush_checkpoint(static_file_tip, last_hash, last_root, static_file_tip)?;
        }
        Ok(status)
    }

    // =========================================================================
    // Batched UringIo O_DIRECT Multi-Get & Prewarm
    // =========================================================================

    /// Raw batched `io_uring` `O_DIRECT` lookup directly through `EvmdbDiskStore::get_batch`.
    pub fn get_batch_raw(&self, keys: &[(u8, &[u8])]) -> eyre::Result<Vec<Option<Vec<u8>>>> {
        self.inner
            .store
            .get_batch(keys)
            .map_err(|e| eyre::eyre!("evmdb-disk get_batch failed: {e}"))
    }

    /// Batched `io_uring` `O_DIRECT` lookup for `PlainAccountState` addresses.
    pub fn get_batch_plain_accounts(
        &self,
        addrs: &[Address],
    ) -> eyre::Result<Vec<Option<Account>>> {
        let tid = Tables::PlainAccountState as u8;
        let encoded: Vec<[u8; 20]> = addrs.iter().map(|a| a.encode()).collect();
        let reqs: Vec<(u8, &[u8])> = encoded.iter().map(|k| (tid, k.as_slice())).collect();
        let raw = self.get_batch_raw(&reqs)?;
        let mut out = Vec::with_capacity(raw.len());
        for item in raw {
            match item {
                Some(bytes) => {
                    let acct = Account::decompress(&bytes)
                        .map_err(|e| eyre::eyre!("decompress PlainAccountState: {e}"))?;
                    out.push(Some(acct));
                }
                None => out.push(None),
            }
        }
        Ok(out)
    }

    /// Batched `io_uring` `O_DIRECT` lookup for `PlainStorageState` `(address, slot)` pairs.
    pub fn get_batch_plain_storages(
        &self,
        keys: &[(Address, B256)],
    ) -> eyre::Result<Vec<Option<U256>>> {
        let tid = Tables::PlainStorageState as u8;
        let mut encoded = Vec::with_capacity(keys.len());
        for &(addr, slot) in keys {
            let mut buf = [0u8; 52];
            buf[..20].copy_from_slice(addr.as_slice());
            buf[20..52].copy_from_slice(slot.as_slice());
            encoded.push(buf);
        }
        let reqs: Vec<(u8, &[u8])> = encoded.iter().map(|k| (tid, k.as_slice())).collect();
        let raw = self.get_batch_raw(&reqs)?;
        let mut out = Vec::with_capacity(raw.len());
        for (i, item) in raw.into_iter().enumerate() {
            match item {
                Some(val_tail) => {
                    let mut full = Vec::with_capacity(32 + val_tail.len());
                    full.extend_from_slice(keys[i].1.as_slice());
                    full.extend_from_slice(&val_tail);
                    let entry = StorageEntry::decompress(&full)
                        .map_err(|e| eyre::eyre!("decompress PlainStorageState: {e}"))?;
                    out.push(Some(entry.value));
                }
                None => out.push(None),
            }
        }
        Ok(out)
    }

    /// Prewarms a block's plain accounts and storage slots in a SINGLE batched `io_uring`
    /// `O_DIRECT` submission via `EvmdbDiskStore::prewarm`.
    pub fn prewarm_plain_state(
        &self,
        addrs: &[Address],
        storages: &[(Address, B256)],
    ) -> eyre::Result<(Vec<Option<Account>>, Vec<Option<U256>>)> {
        let acct_tid = Tables::PlainAccountState as u8;
        let stor_tid = Tables::PlainStorageState as u8;

        let encoded_accts: Vec<[u8; 20]> = addrs.iter().map(|a| a.encode()).collect();
        let mut encoded_stors = Vec::with_capacity(storages.len());
        for &(addr, slot) in storages {
            let mut buf = [0u8; 52];
            buf[..20].copy_from_slice(addr.as_slice());
            buf[20..52].copy_from_slice(slot.as_slice());
            encoded_stors.push(buf);
        }

        let mut reqs: Vec<(u8, &[u8])> = Vec::with_capacity(addrs.len() + storages.len());
        for k in &encoded_accts {
            reqs.push((acct_tid, k.as_slice()));
        }
        for k in &encoded_stors {
            reqs.push((stor_tid, k.as_slice()));
        }

        let published = self.inner.publication.read();
        let version = self.inner.head.read().number;
        let raw = self
            .inner
            .store
            .prewarm(&reqs)
            .map_err(|e| eyre::eyre!("evmdb-disk prewarm failed: {e}"))?;
        self.inner.hot.put_state_batch(
            version,
            reqs.iter()
                .zip(raw.iter())
                .filter_map(|(&(tid, k), v)| v.as_ref().map(|b| (tid, k.to_vec(), b.clone()))),
        );
        drop(published);

        let mut accts = Vec::with_capacity(addrs.len());
        for item in &raw[..addrs.len()] {
            match item {
                Some(bytes) => {
                    let acct = Account::decompress(bytes)
                        .map_err(|e| eyre::eyre!("decompress PlainAccountState: {e}"))?;
                    accts.push(Some(acct));
                }
                None => accts.push(None),
            }
        }

        let mut stors = Vec::with_capacity(storages.len());
        for (i, item) in raw[addrs.len()..].iter().enumerate() {
            match item {
                Some(val_tail) => {
                    let mut full = Vec::with_capacity(32 + val_tail.len());
                    full.extend_from_slice(storages[i].1.as_slice());
                    full.extend_from_slice(val_tail);
                    let entry = StorageEntry::decompress(&full)
                        .map_err(|e| eyre::eyre!("decompress PlainStorageState: {e}"))?;
                    stors.push(Some(entry.value));
                }
                None => stors.push(None),
            }
        }

        Ok((accts, stors))
    }

    /// Prewarms a block's canonical hashed accounts (`HashedAccounts`) and hashed storage slots
    /// (`HashedStorages`) in a SINGLE batched `io_uring` `O_DIRECT` submission via
    /// `EvmdbDiskStore::prewarm`.
    pub fn prewarm_hashed_state(
        &self,
        addrs: &[Address],
        storages: &[(Address, B256)],
    ) -> eyre::Result<(Vec<Option<Account>>, Vec<Option<U256>>)> {
        let acct_tid = Tables::HashedAccounts as u8;
        let stor_tid = Tables::HashedStorages as u8;

        let encoded_accts: Vec<[u8; 32]> = addrs.iter().map(|a| keccak256(a.as_slice()).0).collect();
        let mut encoded_stors: Vec<[u8; 64]> = Vec::with_capacity(storages.len());
        let mut hashed_slots: Vec<B256> = Vec::with_capacity(storages.len());
        for &(addr, slot) in storages {
            let h_addr = keccak256(addr.as_slice());
            let h_slot = keccak256(slot.as_slice());
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(h_addr.as_slice());
            buf[32..64].copy_from_slice(h_slot.as_slice());
            encoded_stors.push(buf);
            hashed_slots.push(h_slot);
        }

        let mut reqs: Vec<(u8, &[u8])> = Vec::with_capacity(addrs.len() + storages.len());
        for k in &encoded_accts {
            reqs.push((acct_tid, k.as_slice()));
        }
        for k in &encoded_stors {
            reqs.push((stor_tid, k.as_slice()));
        }

        let published = self.inner.publication.read();
        let version = self.inner.head.read().number;
        let raw = self
            .inner
            .store
            .prewarm(&reqs)
            .map_err(|e| eyre::eyre!("evmdb-disk prewarm_hashed_state failed: {e}"))?;
        self.inner.hot.put_state_batch(
            version,
            reqs.iter()
                .zip(raw.iter())
                .filter_map(|(&(tid, k), v)| v.as_ref().map(|b| (tid, k.to_vec(), b.clone()))),
        );
        drop(published);

        let mut accts = Vec::with_capacity(addrs.len());
        for item in &raw[..addrs.len()] {
            match item {
                Some(bytes) => {
                    let acct = Account::decompress(bytes)
                        .map_err(|e| eyre::eyre!("decompress HashedAccounts: {e}"))?;
                    accts.push(Some(acct));
                }
                None => accts.push(None),
            }
        }

        let mut stors = Vec::with_capacity(storages.len());
        for (i, item) in raw[addrs.len()..].iter().enumerate() {
            match item {
                Some(val_tail) => {
                    let mut full = Vec::with_capacity(32 + val_tail.len());
                    full.extend_from_slice(hashed_slots[i].as_slice());
                    full.extend_from_slice(val_tail);
                    let entry = StorageEntry::decompress(&full)
                        .map_err(|e| eyre::eyre!("decompress HashedStorages: {e}"))?;
                    stors.push(Some(entry.value));
                }
                None => stors.push(None),
            }
        }

        Ok((accts, stors))
    }

    // =========================================================================
    // Internal MVCC Helpers
    // =========================================================================

    pub(crate) fn unregister_reader(&self, txnid: u64) {
        let mut readers = self.inner.active_readers.lock();
        if let Some(count) = readers.get_mut(&txnid) {
            *count -= 1;
            if *count == 0 {
                readers.remove(&txnid);
            }
        }
    }

    pub(crate) fn mvcc_get(
        &self,
        view: &Version,
        table: u8,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, DatabaseError> {
        if let Some(hit) = self.inner.hot.get_state(view.number, table, key) {
            return Ok(Some(hit));
        }
        let row = view
            .disk
            .first(table, key, Some(&next_lex_key(key)))
            .map_err(|e| DatabaseError::Other(format!("read evmdb table {table}: {e}")))?;
        if let Some((key, value)) = row {
            self.inner
                .hot
                .put_state(view.number, table, key, value.clone());
            Ok(Some(value))
        } else {
            Ok(None)
        }
    }

    /// Look up one successor without materializing the rest of a transaction's writes.
    pub(crate) fn first(
        &self,
        view: &Version,
        overlay: Option<&TableOverlay>,
        table: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<EncodedRow>, DatabaseError> {
        let read = |from: &[u8], until: Option<&[u8]>| {
            view.disk
                .first(table, from, until)
                .map_err(|e| DatabaseError::Other(format!("seek evmdb table {table}: {e}")))
        };
        let Some(writes) = overlay else {
            return read(start, end);
        };
        let mut lower = start;
        let mut after;
        for (k, v) in writes
            .writes
            .range::<[u8], _>((Bound::Included(start), Bound::Unbounded))
        {
            if end.is_some_and(|e| k.as_slice() >= e) {
                break;
            }
            if !writes.cleared
                && lower < k.as_slice()
                && let Some(row) = read(lower, Some(k))?
            {
                return Ok(Some(row));
            }
            if let Some(value) = v {
                return Ok(Some((k.clone(), value.clone())));
            }
            after = next_lex_key(k);
            lower = &after;
        }
        if writes.cleared {
            return Ok(None);
        }
        read(lower, end)
    }

    pub(crate) fn mvcc_scan_forward(
        &self,
        view: &Version,
        overlay: Option<&TableOverlay>,
        table: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<MergedForwardIter, DatabaseError> {
        let changes = overlay
            .map(|ov| ov.collect_range(start, end))
            .unwrap_or_default();
        let disk = if overlay.is_some_and(|ov| ov.cleared) {
            None
        } else {
            Some(
                view.disk
                    .scan_range(table, start, end)
                    .map_err(|e| DatabaseError::Other(format!("scan evmdb table {table}: {e}")))?,
            )
        };
        Ok(MergedForwardIter::new(changes, disk))
    }

    /// Waits for the automatic background flush started by [`Self::maybe_auto_checkpoint`],
    /// if one is still running.
    pub(crate) fn wait_pending_flush(&self) -> Result<(), DatabaseError> {
        let pending = self.inner.pending_flush.lock().take();
        if let Some(handle) = pending {
            handle.wait().map_err(|e| {
                DatabaseError::Other(format!("evmdb-disk background flush_checkpoint failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// Checks auto-flush policy (`max_l0_bytes` / `checkpoint_interval_commits`) after commit.
    ///
    /// The flush runs on the store's background worker: commit only freezes the active L0, and
    /// readers keep seeing the frozen L0 until its slab is published. Writing and fsyncing a
    /// 1 GiB slab inline stalled block persistence for tens of seconds.
    pub(crate) fn maybe_auto_checkpoint(&self, total_commits: u64) -> Result<(), DatabaseError> {
        let cfg = &self.inner.config;
        let by_interval = cfg.checkpoint_interval_commits > 0
            && total_commits.is_multiple_of(cfg.checkpoint_interval_commits);
        let by_l0_bytes =
            cfg.max_l0_bytes > 0 && self.inner.store.active_l0_bytes() >= cfg.max_l0_bytes;
        if by_interval || by_l0_bytes {
            // Backpressure: never queue more than one frozen L0 behind the background worker.
            self.wait_pending_flush()?;
            let cp_block = self.inner.store.checkpoint_block();
            let cp_hash = self.inner.store.checkpoint_hash();
            let cp_root = self.inner.store.state_root();
            let handle = self
                .inner
                .store
                .flush_checkpoint_async(cp_block, cp_hash, cp_root, cp_block)
                .map_err(|e| {
                    DatabaseError::Other(format!("evmdb-disk auto flush_checkpoint failed: {e}"))
                })?;
            *self.inner.pending_flush.lock() = Some(handle);
            self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl Database for TempoDbEnv {
    type TX = TempoDbTx;
    type TXMut = TempoDbTxMut;

    fn tx(&self) -> Result<Self::TX, DatabaseError> {
        let mut readers = self.inner.active_readers.lock();
        let read_version = self.inner.head.read().clone();
        *readers.entry(read_version.number).or_default() += 1;
        Ok(TempoDbTx::new(self.clone(), read_version))
    }

    fn tx_mut(&self) -> Result<Self::TXMut, DatabaseError> {
        let permit = WriterPermit::acquire(self.inner.clone());
        let base_version = self.inner.head.read().clone();
        Ok(TempoDbTxMut::new(self.clone(), base_version, permit))
    }

    fn path(&self) -> PathBuf {
        self.inner.path.clone()
    }

    fn oldest_reader_txnid(&self) -> Option<u64> {
        self.inner.active_readers.lock().keys().next().copied()
    }

    fn last_txnid(&self) -> Option<u64> {
        Some(self.inner.head.read().number)
    }
}

impl DatabaseMetrics for TempoDbEnv {
    fn gauge_metrics(&self) -> Vec<(&'static str, f64, Vec<Label>)> {
        let t = self.telemetry();
        vec![
            ("tempodb.cold_reads", t.cold_reads as f64, vec![]),
            ("tempodb.cold_read_bytes", t.cold_read_bytes as f64, vec![]),
            ("tempodb.l0_hits", t.l0_hits as f64, vec![]),
            ("tempodb.l0_bytes", t.l0_bytes as f64, vec![]),
            (
                "tempodb.flush_bytes_written",
                t.flush_bytes_written as f64,
                vec![],
            ),
            (
                "tempodb.compaction_bytes_written",
                t.compaction_bytes_written as f64,
                vec![],
            ),
            ("tempodb.active_slabs", t.active_slabs as f64, vec![]),
            ("tempodb.index_bytes", t.index_bytes as f64, vec![]),
            ("tempodb.commits", self.commits() as f64, vec![]),
            ("tempodb.checkpoints", self.checkpoints() as f64, vec![]),
        ]
    }
}
