//! `TempoDbEnv`: Zero-MDBX reth `Database` implementation backed by real on-disk
//! `evmdb-disk::EvmdbDiskStore` (256-shard L0 coalescing DRAM buffer -> immutable 512 B
//! `O_DIRECT` CRC32C slabs + 8 B/slot DRAM `FingerprintIndex` + batched `io_uring` +
//! Zero-WAL Option B dual-slot `evmdb.superblock` enforcing `static_file_tip >= checkpoint_block`).

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::{Bound, RangeInclusive},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use alloy_primitives::{Address, B256, U256, keccak256};
use evmdb_disk::{
    ActiveIoBackend, CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle,
    SUPERBLOCK_FILENAME, StoreConfig, TelemetrySnapshot,
};
use evmdb_radix::{EvmdbRadixStore, RadixConfig};
use evmdb_trie::EvmdbTrieConfig;
use metrics::Label;
use parking_lot::{Condvar, Mutex, RwLock};
use reth_db_api::{
    DatabaseError, Tables,
    database::Database,
    database_metrics::DatabaseMetrics,
    table::{Compress, Decompress, Encode, Table},
};
use reth_primitives_traits::{Account, StorageEntry};
use tempodb_primitives::H256;

use crate::{
    codec::{TableSchema, prefix_exclusive_end},
    delta::{MergedForwardIter, TableOverlay},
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
    /// Under `--storage.v3`, writes to `AccountsTrie` and `StoragesTrie` are NO-OPs
    /// (zero trie DB writes). Defaults to `true`.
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
    /// Number of persistent worker threads for the embedded 256-partition `EvmdbRadixStore`.
    pub radix_workers: usize,
    /// Prefer Linux `io_uring` with 256 fixed files & fixed 4 KiB buffers in `EvmdbRadixStore`.
    pub radix_prefer_uring: bool,
    /// Optional bounded 4 KiB page cache entries per partition in `EvmdbRadixStore` (0 = strictly cold O_DIRECT).
    pub radix_page_cache_pages_per_partition: usize,
    /// Maximum RAM budget in bytes for bounded-RAM CLOCK `EvmdbTrie`.
    pub trie_max_ram_bytes: usize,
}

impl Default for TempoDbConfig {
    fn default() -> Self {
        let avail = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            store: StoreConfig::default(),
            skip_trie_writes: true,
            max_l0_bytes: DEFAULT_MAX_L0_BYTES,
            checkpoint_interval_commits: 0,
            flush_on_drop: true,
            radix_workers: avail.clamp(1, 16),
            radix_prefer_uring: true,
            radix_page_cache_pages_per_partition: 0,
            trie_max_ram_bytes: 256 * 1024 * 1024,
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

    pub fn with_radix_workers(mut self, workers: usize) -> Self {
        self.radix_workers = workers.max(1);
        self
    }

    pub fn with_radix_prefer_uring(mut self, prefer_uring: bool) -> Self {
        self.radix_prefer_uring = prefer_uring;
        self
    }

    pub fn with_radix_page_cache_pages(mut self, pages_per_partition: usize) -> Self {
        self.radix_page_cache_pages_per_partition = pages_per_partition;
        self
    }

    pub fn with_trie_max_ram_bytes(mut self, max_ram_bytes: usize) -> Self {
        self.trie_max_ram_bytes = max_ram_bytes;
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

/// MVCC undo delta capturing pre-mutation values for pinned older readers.
#[derive(Debug)]
pub(crate) struct UndoDelta {
    /// Transaction version introduced by the commit that created this undo record.
    pub(crate) version: u64,
    /// Per `disk_table_id` map of `evmdb_key -> previous Option<evmdb_val>` BEFORE `version`.
    pub(crate) tables: BTreeMap<u8, BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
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
    pub(crate) radix: Arc<EvmdbRadixStore>,
    pub(crate) archive: RwLock<Option<Arc<crate::archive::TempoArchiveProvider>>>,
    pub(crate) trie_dir: PathBuf,
    pub(crate) has_radix_state: AtomicBool,
    pub(crate) config: TempoDbConfig,
    pub(crate) hot: HotStateCache,
    /// MVCC undo log (oldest -> newest) retained ONLY while older readers are pinned.
    pub(crate) undo_log: RwLock<VecDeque<UndoDelta>>,
    /// Exact in-RAM mirror for `FixedDup` primary keys verified to have ZERO entries in on-disk
    /// slabs (e.g. `NONCE_PRECOMPILE` before flush). Cleared on every checkpoint flush.
    pub(crate) l0_only_dup: RwLock<HashMap<(u8, Vec<u8>), BTreeMap<Vec<u8>, Vec<u8>>>>,
    /// Serializes write transactions (matching MDBX single-writer MVCC semantics)
    /// while readers never acquire this lock.
    pub(crate) write_gate: WriterGate,
    pub(crate) current_version: AtomicU64,
    pub(crate) active_readers: Mutex<BTreeMap<u64, usize>>,
    pub(crate) commits: AtomicU64,
    pub(crate) checkpoints: AtomicU64,
    pub(crate) flush_on_drop: AtomicBool,
}

impl std::fmt::Debug for TempoDbInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbInner")
            .field("path", &self.path)
            .field("version", &self.current_version.load(Ordering::Relaxed))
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
    /// Creates `evmdb.superblock` and immutable 512 B `O_DIRECT` `slab_*.slab` files —
    /// ZERO `mdbx.dat`, ZERO `tempodb.wal`, ZERO full-DB `tempodb.ckpt`.
    pub fn open(path: impl AsRef<Path>) -> eyre::Result<Self> {
        Self::open_with_config(path, TempoDbConfig::default())
    }

    /// Opens or creates an on-disk `TempoDbEnv` at `path` with explicit `TempoDbConfig`.
    pub fn open_with_config(path: impl AsRef<Path>, config: TempoDbConfig) -> eyre::Result<Self> {
        let dir = path.as_ref().to_path_buf();
        let store = EvmdbDiskStore::open_with_config(&dir, config.store.clone())
            .map_err(|e| eyre::eyre!("open evmdb-disk store at {}: {e}", dir.display()))?;
        let radix_dir = dir.join("radix");
        let mut radix_cfg = RadixConfig::new(&radix_dir);
        radix_cfg.num_workers = config.radix_workers.max(1);
        radix_cfg.prefer_uring = config.radix_prefer_uring;
        radix_cfg.page_cache_pages_per_partition = config.radix_page_cache_pages_per_partition;
        let radix = EvmdbRadixStore::open(radix_cfg)
            .map_err(|e| eyre::eyre!("open evmdb-radix store at {}: {e}", radix_dir.display()))?;
        let radix_sb = radix.superblock();
        let has_radix_state = radix_sb.total_accounts > 0
            || radix_sb.total_storage_slots > 0
            || radix_sb.bytecode_slab_len > 0;
        let trie_dir = dir.join("trie");
        let initial_version = store.superblock_generation();
        let flush_on_drop = config.flush_on_drop;
        let inner = Arc::new(TempoDbInner {
            path: dir,
            store: Arc::new(store),
            radix: Arc::new(radix),
            archive: RwLock::new(None),
            trie_dir,
            has_radix_state: AtomicBool::new(has_radix_state),
            config,
            hot: HotStateCache::new(initial_version),
            undo_log: RwLock::new(VecDeque::new()),
            l0_only_dup: RwLock::new(HashMap::new()),
            write_gate: WriterGate::new(),
            current_version: AtomicU64::new(initial_version),
            active_readers: Mutex::new(BTreeMap::new()),
            commits: AtomicU64::new(0),
            checkpoints: AtomicU64::new(0),
            flush_on_drop: AtomicBool::new(flush_on_drop),
        });
        Ok(Self { inner })
    }

    /// Returns a reference to the underlying `evmdb-disk::EvmdbDiskStore` (metadata/headers/Reth tables).
    #[inline]
    pub fn store(&self) -> &Arc<EvmdbDiskStore> {
        &self.inner.store
    }

    /// Returns a reference to the embedded 256-partition `evmdb-radix::EvmdbRadixStore`
    /// (canonical hashed EVM accounts, storage slots, bytecodes, co-located 4 KiB state+Merkle pages).
    #[inline]
    pub fn radix(&self) -> &Arc<EvmdbRadixStore> {
        &self.inner.radix
    }

    /// Attaches a [`crate::TempoArchiveProvider`] (`--storage.v3-history`) so state checkpoints
    /// coordinate `evmdb_checkpoint_block` (`C`) with the archive manifest (`S >= C`).
    pub fn attach_archive(&self, archive: Arc<crate::archive::TempoArchiveProvider>) {
        *self.inner.archive.write() = Some(archive);
    }

    /// Detaches any attached [`crate::TempoArchiveProvider`].
    pub fn detach_archive(&self) {
        *self.inner.archive.write() = None;
    }

    /// Returns the attached [`crate::TempoArchiveProvider`], if `--storage.v3-history` is active.
    pub fn archive(&self) -> Option<Arc<crate::archive::TempoArchiveProvider>> {
        self.inner.archive.read().clone()
    }

    /// Directory reserved for the bounded-RAM CLOCK `EvmdbTrie` (`DiskMerkleSlabs`).
    #[inline]
    pub fn trie_dir(&self) -> &Path {
        &self.inner.trie_dir
    }

    /// Opens or creates a bounded-RAM CLOCK `TempoDbBoundedTrie` inside this environment's `trie/` directory.
    pub fn open_bounded_trie(&self) -> eyre::Result<crate::radix_view::TempoDbBoundedTrie> {
        let cfg = EvmdbTrieConfig {
            max_ram_bytes: self.inner.config.trie_max_ram_bytes,
            worker_threads: self.inner.config.radix_workers.max(1),
            ..EvmdbTrieConfig::default()
        };
        crate::radix_view::TempoDbBoundedTrie::open_dir(&self.inner.trie_dir, cfg)
    }

    /// Returns `true` if canonical EVM state has been populated in the embedded `EvmdbRadixStore`.
    #[inline]
    pub fn has_radix_state(&self) -> bool {
        self.inner.has_radix_state.load(Ordering::Acquire)
    }

    /// Marks the embedded `EvmdbRadixStore` as populated (enabling transparent fallback from
    /// generic Reth `DbTx` / `DbDupCursorRO` lookups into `EvmdbRadixStore`).
    #[inline]
    pub fn mark_radix_populated(&self) {
        self.inner.has_radix_state.store(true, Ordering::Release);
    }

    /// Constructs a zero-alloc `EvmdbRadixStateView` directly over the embedded `EvmdbRadixStore`.
    #[inline]
    pub fn state_view(&self) -> crate::radix_view::EvmdbRadixStateView {
        crate::radix_view::EvmdbRadixStateView::new(
            Arc::clone(&self.inner.radix),
            Some(Arc::clone(&self.inner.store)),
        )
    }

    /// Encodes a single Reth table `(key, value)` pair into `evmdb-disk`'s exact on-disk
    /// `(table_id, key, Some(val))` `SlabEntry` format for streaming `bulk_ingest_metadata_l2`.
    pub fn encode_table_slab_entry<T: Table>(key: T::Key, value: T::Value) -> evmdb_disk::SlabEntry {
        let id = crate::codec::TableId::for_table::<T>();
        let disk_tid = id.disk_table_id();
        let custom_prefix = id.custom_prefix();
        let schema = TableSchema::for_table::<T>();
        let ek = key.encode();
        let mut val_buf = Vec::new();
        value.compress_to_buf(&mut val_buf);
        let (dk, dv) = schema.encode_entry(&custom_prefix, ek.as_ref(), &val_buf);
        (disk_tid, dk, Some(dv))
    }

    /// Returns the `evmdb-disk` `table_id` for standard Reth table `T`.
    #[inline]
    pub fn disk_table_id<T: Table>() -> u8 {
        crate::codec::TableId::for_table::<T>().disk_table_id()
    }

    /// Streaming sorted bulk-ingest of metadata/header/index tables directly into an immutable L2
    /// slab on `EvmdbDiskStore` (zero L0 spill, zero intermediate compaction, 1 superblock flip).
    pub fn bulk_ingest_metadata_l2<I>(
        &self,
        entries: I,
        checkpoint_block: u64,
        checkpoint_hash: B256,
        state_root: B256,
        static_file_tip: u64,
    ) -> eyre::Result<CheckpointReceipt>
    where
        I: IntoIterator<Item = evmdb_disk::SlabEntry>,
    {
        self.inner.l0_only_dup.write().clear();
        let receipt = self
            .inner
            .store
            .bulk_ingest_l2_slab(
                entries,
                checkpoint_block,
                H256(checkpoint_hash.0),
                H256(state_root.0),
                static_file_tip,
            )
            .map_err(|e| eyre::eyre!("evmdb-disk bulk_ingest_l2_slab failed: {e}"))?;
        self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(receipt)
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
    /// freezes L0 into an immutable sorted 512 B `O_DIRECT` L1 slab, `fsync`s slab + dir,
    /// updates the DRAM `FingerprintIndex`, and atomically flips `evmdb.superblock`.
    pub fn flush_checkpoint(
        &self,
        checkpoint_block: u64,
        checkpoint_hash: B256,
        state_root: B256,
        static_file_tip: u64,
    ) -> eyre::Result<CheckpointReceipt> {
        let attached_archive = self.archive();
        if let Some(ref archive) = attached_archive {
            let manifest = archive.manifest()?;
            if manifest.has_blocks {
                if checkpoint_block > manifest.static_tip_block {
                    eyre::bail!(
                        "archive checkpoint invariant violated: checkpoint_block ({checkpoint_block}) > archive static_tip_block ({})",
                        manifest.static_tip_block
                    );
                }
            } else if checkpoint_block > 0 {
                eyre::bail!(
                    "archive checkpoint invariant violated: checkpoint_block ({checkpoint_block}) > empty archive"
                );
            }
        }
        self.inner.l0_only_dup.write().clear();
        if self.has_radix_state() {
            let _ = self
                .inner
                .radix
                .flush_all(
                    checkpoint_block,
                    H256(checkpoint_hash.0),
                    H256(state_root.0),
                    static_file_tip,
                )
                .map_err(|e| eyre::eyre!("evmdb-radix flush_all failed: {e}"))?;
        }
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
        self.inner.l0_only_dup.write().clear();
        self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        if let Some(ref archive) = attached_archive
            && archive.manifest()?.has_blocks
        {
            archive.set_evmdb_checkpoint(checkpoint_block)?;
        }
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
        self.inner.l0_only_dup.write().clear();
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
        self.inner
            .store
            .compact_l1_to_l2()
            .map_err(|e| eyre::eyre!("evmdb-disk compact_l1_to_l2 failed: {e}"))
    }

    /// Waits for all queued background flush and compaction jobs to finish.
    pub fn wait_background(&self) -> eyre::Result<()> {
        self.inner
            .store
            .wait_background()
            .map_err(|e| eyre::eyre!("evmdb-disk wait_background failed: {e}"))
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

        let ver_before = self.inner.current_version.load(Ordering::Acquire);
        let raw = self
            .inner
            .store
            .prewarm(&reqs)
            .map_err(|e| eyre::eyre!("evmdb-disk prewarm failed: {e}"))?;
        if self.inner.current_version.load(Ordering::Acquire) == ver_before {
            self.inner.hot.put_state_batch(
                ver_before,
                reqs.iter()
                    .zip(raw.iter())
                    .filter_map(|(&(tid, k), v)| v.as_ref().map(|b| (tid, k.to_vec(), b.clone()))),
            );
        }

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

        let ver_before = self.inner.current_version.load(Ordering::Acquire);
        let raw = self
            .inner
            .store
            .prewarm(&reqs)
            .map_err(|e| eyre::eyre!("evmdb-disk prewarm_hashed_state failed: {e}"))?;
        if self.inner.current_version.load(Ordering::Acquire) == ver_before {
            self.inner.hot.put_state_batch(
                ver_before,
                reqs.iter()
                    .zip(raw.iter())
                    .filter_map(|(&(tid, k), v)| v.as_ref().map(|b| (tid, k.to_vec(), b.clone()))),
            );
        }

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

    pub(crate) fn register_reader(&self) -> u64 {
        let mut readers = self.inner.active_readers.lock();
        let ver = self.inner.current_version.load(Ordering::Acquire);
        *readers.entry(ver).or_insert(0) += 1;
        ver
    }

    pub(crate) fn unregister_reader(&self, txnid: u64) {
        let oldest_remaining = {
            let mut readers = self.inner.active_readers.lock();
            if let Some(count) = readers.get_mut(&txnid) {
                *count -= 1;
                if *count == 0 {
                    readers.remove(&txnid);
                }
            }
            readers.keys().next().copied()
        };

        let mut undo = self.inner.undo_log.write();
        match oldest_remaining {
            None => undo.clear(),
            Some(oldest) => {
                while undo.front().is_some_and(|d| d.version <= oldest) {
                    undo.pop_front();
                }
            }
        }
    }

    pub(crate) fn has_older_readers(&self, committed_before_version: u64) -> bool {
        self.inner
            .active_readers
            .lock()
            .keys()
            .next()
            .is_some_and(|&min_v| min_v <= committed_before_version)
    }

    /// Snapshot-isolated point lookup at `read_version` for an encoded `evmdb_key`.
    pub(crate) fn mvcc_get(
        &self,
        read_version: u64,
        disk_tid: u8,
        dk: &[u8],
    ) -> Result<Option<Vec<u8>>, DatabaseError> {
        // Fast path when reader is at latest committed version: check bounded read-through cache
        // first, then hit EvmdbDiskStore (L0 -> DRAM FingerprintIndex -> 512 B O_DIRECT NVMe).
        if self.inner.current_version.load(Ordering::Acquire) == read_version {
            if let Some(hit) = self.inner.hot.get_state(read_version, disk_tid, dk) {
                return Ok(Some(hit));
            }
            let val = self
                .inner
                .store
                .get(disk_tid, dk)
                .map_err(|e| DatabaseError::Other(format!("evmdb-disk get failed: {e}")))?;
            if self.inner.current_version.load(Ordering::Acquire) == read_version {
                if let Some(ref bytes) = val {
                    self.inner
                        .hot
                        .put_state(read_version, disk_tid, dk.to_vec(), bytes.clone());
                }
                return Ok(val);
            }
        }

        // Snapshot path: check earliest undo delta with version > read_version.
        let undo = self.inner.undo_log.read();
        for delta in undo.iter() {
            if delta.version <= read_version {
                continue;
            }
            if let Some(prev) = delta.tables.get(&disk_tid).and_then(|t| t.get(dk)) {
                return Ok(prev.clone());
            }
        }
        // Key has not been mutated since read_version; read from store under shared undo lock.
        self.inner
            .store
            .get(disk_tid, dk)
            .map_err(|e| DatabaseError::Other(format!("evmdb-disk get failed: {e}")))
    }

    /// Snapshot-isolated forward iterator over `[start, end)` at `read_version`, optionally
    /// layered beneath an uncommitted `TableOverlay`.
    pub(crate) fn mvcc_scan_forward(
        &self,
        read_version: u64,
        overlay: Option<&TableOverlay>,
        disk_tid: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<MergedForwardIter, DatabaseError> {
        if let Some(ov) = overlay {
            let ov_vec = ov.collect_range(start, end);
            if ov.cleared {
                return MergedForwardIter::new(Some(ov_vec), None, None);
            }
            let (undo_vec, disk_iter) =
                self.open_undo_and_disk_scan(read_version, disk_tid, start, end)?;
            return MergedForwardIter::new(Some(ov_vec), undo_vec, Some(disk_iter));
        }

        let (undo_vec, disk_iter) =
            self.open_undo_and_disk_scan(read_version, disk_tid, start, end)?;
        if undo_vec.is_none() {
            MergedForwardIter::disk_only(disk_iter)
        } else {
            MergedForwardIter::new(None, undo_vec, Some(disk_iter))
        }
    }

    fn open_undo_and_disk_scan(
        &self,
        read_version: u64,
        disk_tid: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<(Option<Vec<(Vec<u8>, Option<Vec<u8>>)>>, evmdb_disk::RangeIter), DatabaseError> {
        let undo = self.inner.undo_log.read();
        let disk_iter = self
            .inner
            .store
            .scan_range(disk_tid, start, end)
            .map_err(|e| DatabaseError::Other(format!("evmdb-disk scan_range failed: {e}")))?;

        let cur = self.inner.current_version.load(Ordering::Acquire);
        if cur == read_version || undo.is_empty() {
            return Ok((None, disk_iter));
        }

        let mut merged_undo: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for delta in undo.iter() {
            if delta.version <= read_version {
                continue;
            }
            if let Some(tbl) = delta.tables.get(&disk_tid) {
                let range = match end {
                    Some(e) => {
                        tbl.range::<[u8], _>((Bound::Included(start), Bound::Excluded(e)))
                    }
                    None => tbl.range::<[u8], _>((Bound::Included(start), Bound::Unbounded)),
                };
                for (k, v) in range {
                    merged_undo.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        drop(undo);

        let undo_vec = if merged_undo.is_empty() {
            None
        } else {
            Some(merged_undo.into_iter().collect())
        };
        Ok((undo_vec, disk_iter))
    }

    /// Checks auto-flush policy (`max_l0_bytes` / `checkpoint_interval_commits`) after commit.
    pub(crate) fn maybe_auto_checkpoint(&self, total_commits: u64) -> Result<(), DatabaseError> {
        let cfg = &self.inner.config;
        let by_interval = cfg.checkpoint_interval_commits > 0
            && total_commits.is_multiple_of(cfg.checkpoint_interval_commits);
        let by_l0_bytes =
            cfg.max_l0_bytes > 0 && self.inner.store.telemetry().l0_bytes >= cfg.max_l0_bytes;
        if by_interval || by_l0_bytes {
            let cp_block = self.inner.store.checkpoint_block();
            let cp_hash = self.inner.store.checkpoint_hash();
            let cp_root = self.inner.store.state_root();
            self.inner.l0_only_dup.write().clear();
            self.inner
                .store
                .flush_checkpoint(cp_block, cp_hash, cp_root, cp_block)
                .map_err(|e| {
                    DatabaseError::Other(format!("evmdb-disk auto flush_checkpoint failed: {e}"))
                })?;
            self.inner.l0_only_dup.write().clear();
            self.inner.checkpoints.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Fixed key length for standard `FixedDup` tables (returns `None` for other tables).
    #[inline]
    pub(crate) fn fixed_dup_key_len_for_tid(disk_tid: u8) -> Option<usize> {
        if disk_tid == (Tables::PlainStorageState as u8) {
            Some(20)
        } else if disk_tid == (Tables::HashedStorages as u8) {
            Some(32)
        } else if disk_tid == (Tables::StorageChangeSets as u8) {
            Some(28)
        } else if disk_tid == (Tables::AccountChangeSets as u8) {
            Some(8)
        } else {
            None
        }
    }

    /// Attempts to answer `seek_by_key_subkey` from `l0_only_dup` when `read_version` is latest
    /// and `(disk_tid, key_prefix)` is known to have zero on-disk slab entries.
    ///
    /// Returns `Some(result)` if answered from the L0-only cache, or `None` if the key prefix
    /// may have entries in on-disk slabs.
    pub(crate) fn try_l0_only_dup_seek(
        &self,
        read_version: u64,
        overlay: Option<&TableOverlay>,
        disk_tid: u8,
        key_prefix: &[u8],
        start_dk: &[u8],
    ) -> Option<Option<(Vec<u8>, Vec<u8>)>> {
        if self.inner.current_version.load(Ordering::Acquire) != read_version {
            return None;
        }
        let undo = self.inner.undo_log.read();
        if self.inner.current_version.load(Ordering::Acquire) != read_version {
            return None;
        }
        let cache = self.inner.l0_only_dup.read();
        let base_map = cache.get(&(disk_tid, key_prefix.to_vec()))?;

        // Fast path: no overlay (RO cursor or untouched table in RW tx).
        let Some(ov) = overlay else {
            let found = base_map
                .range::<[u8], _>((Bound::Included(start_dk), Bound::Unbounded))
                .next()
                .map(|(k, v)| (k.clone(), v.clone()));
            drop(cache);
            drop(undo);
            return Some(found);
        };

        let end = prefix_exclusive_end(key_prefix);
        if ov.cleared {
            let range = match end.as_deref() {
                Some(e) => ov
                    .writes
                    .range::<[u8], _>((Bound::Included(start_dk), Bound::Excluded(e))),
                None => ov
                    .writes
                    .range::<[u8], _>((Bound::Included(start_dk), Bound::Unbounded)),
            };
            for (k, v) in range {
                if let Some(val) = v {
                    return Some(Some((k.clone(), val.clone())));
                }
            }
            return Some(None);
        }

        // Merge overlay range and base_map range to find the first live key >= start_dk.
        let mut ov_iter = match end.as_deref() {
            Some(e) => ov
                .writes
                .range::<[u8], _>((Bound::Included(start_dk), Bound::Excluded(e))),
            None => ov
                .writes
                .range::<[u8], _>((Bound::Included(start_dk), Bound::Unbounded)),
        };
        let mut base_iter = base_map.range::<[u8], _>((Bound::Included(start_dk), Bound::Unbounded));
        let mut o_next = ov_iter.next();
        let mut b_next = base_iter.next();
        loop {
            match (o_next, b_next) {
                (None, None) => return Some(None),
                (Some((ok, ov_val)), None) => {
                    if let Some(v) = ov_val {
                        return Some(Some((ok.clone(), v.clone())));
                    }
                    o_next = ov_iter.next();
                }
                (None, Some((bk, bv))) => {
                    return Some(Some((bk.clone(), bv.clone())));
                }
                (Some((ok, ov_val)), Some((bk, bv))) => match ok.cmp(bk) {
                    std::cmp::Ordering::Less => {
                        if let Some(v) = ov_val {
                            return Some(Some((ok.clone(), v.clone())));
                        }
                        o_next = ov_iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if let Some(v) = ov_val {
                            return Some(Some((ok.clone(), v.clone())));
                        }
                        o_next = ov_iter.next();
                        b_next = base_iter.next();
                    }
                    std::cmp::Ordering::Greater => {
                        return Some(Some((bk.clone(), bv.clone())));
                    }
                },
            }
        }
    }

    /// Marks `(disk_tid, key_prefix)` as having ZERO on-disk entries after verifying emptiness
    /// under the shared undo lock so future misses never re-open `SlabCursor`.
    pub(crate) fn maybe_mark_dup_prefix_empty_on_disk(
        &self,
        read_version: u64,
        disk_tid: u8,
        key_prefix: &[u8],
    ) {
        if self.inner.current_version.load(Ordering::Acquire) != read_version {
            return;
        }
        let undo = self.inner.undo_log.read();
        if self.inner.current_version.load(Ordering::Acquire) != read_version {
            return;
        }
        let end = prefix_exclusive_end(key_prefix);
        if let Ok(mut it) = self
            .inner
            .store
            .scan_range(disk_tid, key_prefix, end.as_deref())
            && it.next().is_none()
        {
            self.inner
                .l0_only_dup
                .write()
                .entry((disk_tid, key_prefix.to_vec()))
                .or_default();
        }
        drop(undo);
    }

    /// Helper used by `TableSchema::FixedDup` to compute exclusive prefix bounds.
    #[allow(dead_code)]
    pub(crate) fn dup_key_bounds(
        schema: TableSchema,
        custom_prefix: &[u8],
        key: &[u8],
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        let p = schema.encode_key_prefix(custom_prefix, key);
        let end = prefix_exclusive_end(&p);
        (p, end)
    }
}

impl Database for TempoDbEnv {
    type TX = TempoDbTx;
    type TXMut = TempoDbTxMut;

    fn tx(&self) -> Result<Self::TX, DatabaseError> {
        let read_version = self.register_reader();
        Ok(TempoDbTx::new(self.clone(), read_version))
    }

    fn tx_mut(&self) -> Result<Self::TXMut, DatabaseError> {
        let permit = WriterPermit::acquire(self.inner.clone());
        let base_version = self.inner.current_version.load(Ordering::Acquire);
        Ok(TempoDbTxMut::new(self.clone(), base_version, permit))
    }

    fn path(&self) -> PathBuf {
        self.inner.path.clone()
    }

    fn oldest_reader_txnid(&self) -> Option<u64> {
        self.inner.active_readers.lock().keys().next().copied()
    }

    fn last_txnid(&self) -> Option<u64> {
        Some(self.inner.current_version.load(Ordering::Acquire))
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
