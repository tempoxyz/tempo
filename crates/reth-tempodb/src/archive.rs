//! Hybrid archive storage provider (`--storage.v3-history`) wrapping
//! `archive_engine::HybridArchiveEngine`.
//!
//! Owns a dedicated single-issuer I/O worker thread so Linux `io_uring` rings configured with
//! `IORING_SETUP_SINGLE_ISSUER` remain thread-pinned while `TempoArchiveProvider` stays
//! `Send + Sync` for sharing across execution, consensus, and RPC tasks.

use std::{
    fmt, fs,
    ops::RangeInclusive,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
};

use alloy_primitives::{Address, B256, BlockNumber, TxNumber, U256};
use archive_engine::{Address as ArchiveAddress, B256 as ArchiveB256, HybridArchiveEngine};
use archive_io::{IoEngine, PreadIo};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use archive_io::{ReadReq, UringConfig, UringIo, UringReadPool};
use parking_lot::Mutex;
use reth_codecs::Compact;
use reth_db_api::models::{AccountBeforeTx, StorageBeforeTx};
use reth_primitives_traits::Account;

pub use archive_engine::{
    AccountChangeEntry, BlockData, EngineConfig, EngineStats, HistoryConfig, HistoryInfo, Manifest,
    PrunePlan, StaticConfig, StorageChangeEntry, TxIndexMode, TxRecord,
};
pub use archive_io::IoStats;

/// File name of the dual-slot CRC32C archive superblock manifest.
pub const ARCHIVE_MANIFEST_FILENAME: &str = archive_manifest::MANIFEST_FILE;

/// Default queue depth for the coordinator I/O engine.
pub const DEFAULT_ARCHIVE_QUEUE_DEPTH: usize = 128;

/// Default aligned I/O buffer size per slot (64 KiB).
pub const DEFAULT_ARCHIVE_BUFFER_SIZE: usize = 64 * 1024;

/// Default queue depth per worker ring in `UringReadPool`.
pub const DEFAULT_READ_POOL_QD_PER_RING: usize = 64;

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Active I/O backend selected when opening a [`TempoArchiveProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveIoBackend {
    /// Linux `io_uring` with `O_DIRECT`.
    UringODirect,
    /// Linux `io_uring` with buffered I/O (filesystem rejected 512 B `O_DIRECT`).
    UringBuffered,
    /// POSIX `pread`/`pwrite` with `O_DIRECT`.
    PreadODirect,
    /// POSIX `pread`/`pwrite` with buffered I/O.
    PreadBuffered,
}

impl ArchiveIoBackend {
    /// Returns `true` if the coordinator uses Linux `io_uring`.
    #[inline]
    pub const fn is_uring(self) -> bool {
        matches!(self, Self::UringODirect | Self::UringBuffered)
    }

    /// Returns `true` if `O_DIRECT` is enabled for file transfers.
    #[inline]
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::UringODirect | Self::PreadODirect)
    }

    /// Short human-readable label for telemetry and logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UringODirect => "io_uring+O_DIRECT",
            Self::UringBuffered => "io_uring+buffered",
            Self::PreadODirect => "pread+O_DIRECT",
            Self::PreadBuffered => "pread+buffered",
        }
    }
}

/// Configuration for [`TempoArchiveProvider`].
#[derive(Debug, Clone)]
pub struct TempoArchiveConfig {
    /// Underlying `HybridArchiveEngine` configuration (epoch capacities, static frames, history).
    pub engine: EngineConfig,
    /// Prefer Linux `io_uring` when available, falling back automatically to `PreadIo`.
    pub prefer_uring: bool,
    /// Prefer `O_DIRECT` when supported by the filesystem, falling back automatically to buffered.
    pub direct_io: bool,
    /// Coordinator submission queue depth and aligned buffer slot count.
    pub queue_depth: usize,
    /// Size of each aligned DMA buffer slot in bytes (must be a multiple of 4096).
    pub buffer_size: usize,
    /// Number of persistent `UringReadPool` worker rings for batched cold lookups.
    pub read_pool_rings: usize,
    /// Queue depth per worker ring in `UringReadPool`.
    pub read_pool_qd_per_ring: usize,
}

impl Default for TempoArchiveConfig {
    fn default() -> Self {
        let rings = thread::available_parallelism().map_or(1, |n| n.get().min(16));
        Self {
            engine: EngineConfig::default(),
            prefer_uring: true,
            direct_io: true,
            queue_depth: DEFAULT_ARCHIVE_QUEUE_DEPTH,
            buffer_size: DEFAULT_ARCHIVE_BUFFER_SIZE,
            read_pool_rings: rings,
            read_pool_qd_per_ring: DEFAULT_READ_POOL_QD_PER_RING,
        }
    }
}

impl TempoArchiveConfig {
    /// Sets the inner `EngineConfig`.
    pub const fn with_engine_config(mut self, engine: EngineConfig) -> Self {
        self.engine = engine;
        self
    }

    /// Configures small epochs suitable for compact integration tests.
    pub fn with_small_epochs(mut self) -> Self {
        self.engine = EngineConfig::small_epochs();
        self
    }

    /// Controls whether Linux `io_uring` is preferred over `PreadIo`.
    pub const fn with_prefer_uring(mut self, prefer_uring: bool) -> Self {
        self.prefer_uring = prefer_uring;
        self
    }

    /// Controls whether `O_DIRECT` is preferred over buffered I/O.
    pub const fn with_direct_io(mut self, direct_io: bool) -> Self {
        self.direct_io = direct_io;
        self
    }

    /// Sets the coordinator queue depth and buffer count (clamped to `1..=256`).
    pub fn with_queue_depth(mut self, qd: usize) -> Self {
        self.queue_depth = qd.clamp(1, 256);
        self
    }

    /// Sets the per-slot DMA buffer size in bytes (rounded up to a 4 KiB page multiple).
    pub fn with_buffer_size(mut self, bytes: usize) -> Self {
        let page = archive_primitives::PAGE_SIZE;
        self.buffer_size = bytes.max(page).next_multiple_of(page);
        self
    }

    /// Sets the number of worker rings for multi-core `UringReadPool` batch reads.
    pub fn with_read_pool_rings(mut self, rings: usize) -> Self {
        self.read_pool_rings = rings.min(32);
        self
    }
}

/// Borrowed transaction inputs for appending a block into [`TempoArchiveProvider`].
#[derive(Debug)]
pub struct ArchiveTxInput<'a, T, R> {
    /// Canonical transaction hash.
    pub hash: B256,
    /// Recovered transaction sender address.
    pub sender: Address,
    /// Signed transaction envelope implementing `reth_codecs::Compact`.
    pub tx: &'a T,
    /// Execution receipt implementing `reth_codecs::Compact`.
    pub receipt: &'a R,
}

/// Borrowed block payload for appending into [`TempoArchiveProvider`].
#[derive(Debug)]
pub struct ArchiveBlockInput<'a, H, T, R> {
    /// Canonical block number.
    pub block_number: BlockNumber,
    /// Block header implementing `reth_codecs::Compact`.
    pub header: &'a H,
    /// Canonical block header hash.
    pub header_hash: B256,
    /// Optional encoded Block Access List payload.
    pub bal_bytes: Option<&'a [u8]>,
    /// Optional Block Access List hash indexed alongside `bal_bytes`.
    pub bal_hash: Option<B256>,
    /// Block transactions with receipts and recovered senders in execution order.
    pub txs: Vec<ArchiveTxInput<'a, T, R>>,
    /// Pre-block account states mutated during this block.
    pub account_changes: Vec<AccountBeforeTx>,
    /// Pre-block storage slot values mutated during this block.
    pub storage_changes: Vec<StorageBeforeTx>,
}

/// Converts an `archive_engine::HistoryInfo` into Reth's `reth_storage_api::HistoryInfo`.
#[inline]
pub const fn to_reth_history_info(info: HistoryInfo) -> reth_storage_api::HistoryInfo {
    match info {
        HistoryInfo::NotYetWritten => reth_storage_api::HistoryInfo::NotYetWritten,
        HistoryInfo::InChangeset(block) => reth_storage_api::HistoryInfo::InChangeset(block),
        HistoryInfo::InPlainState => reth_storage_api::HistoryInfo::InPlainState,
        HistoryInfo::MaybeInPlainState => reth_storage_api::HistoryInfo::MaybeInPlainState,
    }
}

/// Converts Reth's `reth_storage_api::HistoryInfo` into `archive_engine::HistoryInfo`.
#[inline]
pub const fn from_reth_history_info(info: reth_storage_api::HistoryInfo) -> HistoryInfo {
    match info {
        reth_storage_api::HistoryInfo::NotYetWritten => HistoryInfo::NotYetWritten,
        reth_storage_api::HistoryInfo::InChangeset(block) => HistoryInfo::InChangeset(block),
        reth_storage_api::HistoryInfo::InPlainState => HistoryInfo::InPlainState,
        reth_storage_api::HistoryInfo::MaybeInPlainState => HistoryInfo::MaybeInPlainState,
    }
}

/// Encodes a typed [`ArchiveBlockInput`] into raw `archive_engine::BlockData` using Reth
/// `Compact` serialization and canonical sorted/deduplicated changeset order.
pub fn encode_block_data<H, T, R>(input: &ArchiveBlockInput<'_, H, T, R>) -> BlockData
where
    H: Compact,
    T: Compact,
    R: Compact,
{
    let header_bytes = compact_encode(input.header);
    let txs = input
        .txs
        .iter()
        .map(|tx| TxRecord {
            hash: ArchiveB256(tx.hash.0),
            sender: ArchiveAddress(tx.sender.0.0),
            tx_bytes: compact_encode(tx.tx),
            receipt_bytes: compact_encode(tx.receipt),
        })
        .collect();

    // Sort stably so earlier pre-block images win on duplicate keys, then deduplicate.
    let mut acct_changes = input.account_changes.clone();
    acct_changes.sort_by_key(|c| c.address);
    acct_changes.dedup_by_key(|c| c.address);
    let account_changes = acct_changes
        .iter()
        .map(|c| AccountChangeEntry {
            address: ArchiveAddress(c.address.0.0),
            value: encode_account_before_tx_value(&c.info),
        })
        .collect();

    let mut stor_changes = input.storage_changes.clone();
    stor_changes.sort_by_key(|c| (c.address, c.key));
    stor_changes.dedup_by_key(|c| (c.address, c.key));
    let storage_changes = stor_changes
        .iter()
        .map(|c| StorageChangeEntry {
            address: ArchiveAddress(c.address.0.0),
            slot: ArchiveB256(c.key.0),
            value: compact_encode(&c.value),
        })
        .collect();

    BlockData {
        block_number: input.block_number,
        header_bytes,
        header_hash: ArchiveB256(input.header_hash.0),
        bal_bytes: input.bal_bytes.map(<[u8]>::to_vec),
        bal_hash: input.bal_hash.map(|h| ArchiveB256(h.0)),
        txs,
        account_changes,
        storage_changes,
    }
}

/// Thread-safe provider wrapping `HybridArchiveEngine` (static files + transaction hash &
/// account/storage history indices) on a dedicated single-issuer I/O worker thread.
pub struct TempoArchiveProvider {
    path: PathBuf,
    backend: ArchiveIoBackend,
    tx: Mutex<Option<mpsc::Sender<ArchiveTask>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for TempoArchiveProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempoArchiveProvider")
            .field("path", &self.path)
            .field("backend", &self.backend)
            .finish()
    }
}

impl Drop for TempoArchiveProvider {
    fn drop(&mut self) {
        // Drop the sender first so the worker exits its receive loop, then join so all
        // file descriptors and io_uring rings close before Drop returns.
        drop(self.tx.lock().take());
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

impl TempoArchiveProvider {
    /// Opens or creates a [`TempoArchiveProvider`] at `path` with default configuration.
    pub fn open(path: impl AsRef<Path>) -> eyre::Result<Self> {
        Self::open_with_config(path, TempoArchiveConfig::default())
    }

    /// Opens or creates a [`TempoArchiveProvider`] at `path` with explicit configuration.
    pub fn open_with_config(
        path: impl AsRef<Path>,
        config: TempoArchiveConfig,
    ) -> eyre::Result<Self> {
        let dir = path.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .map_err(|e| eyre::eyre!("create archive directory {}: {e}", dir.display()))?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<ArchiveTask>();
        let (init_tx, init_rx) = mpsc::sync_channel::<eyre::Result<ArchiveIoBackend>>(1);
        let worker_dir = dir.clone();

        let handle = thread::Builder::new()
            .name("tempo-archive-io".to_owned())
            .spawn(move || {
                let state = match WorkerState::open(&worker_dir, &config) {
                    Ok(state) => {
                        let backend = state.backend;
                        let _ = init_tx.send(Ok(backend));
                        state
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                let mut state = state;
                while let Ok(task) = cmd_rx.recv() {
                    task(&mut state);
                }
            })
            .map_err(|e| eyre::eyre!("spawn tempo-archive-io worker thread: {e}"))?;

        let backend = match init_rx.recv() {
            Ok(Ok(backend)) => backend,
            Ok(Err(err)) => {
                drop(cmd_tx);
                let _ = handle.join();
                return Err(err);
            }
            Err(_) => {
                drop(cmd_tx);
                let _ = handle.join();
                eyre::bail!("tempo-archive-io worker exited during initialization");
            }
        };

        Ok(Self {
            path: dir,
            backend,
            tx: Mutex::new(Some(cmd_tx)),
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Returns the root directory of this archive store.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the path of the dual-slot CRC32C manifest file (`manifest.sb`).
    #[inline]
    pub fn manifest_path(&self) -> PathBuf {
        self.path.join(ARCHIVE_MANIFEST_FILENAME)
    }

    /// Returns the active I/O backend selected at open time.
    #[inline]
    pub const fn active_io_backend(&self) -> ArchiveIoBackend {
        self.backend
    }

    /// Returns a snapshot of the committed archive manifest.
    pub fn manifest(&self) -> eyre::Result<Manifest> {
        self.exec(|state| Ok(*state.engine.manifest()))
    }

    /// Returns storage and memory statistics for the archive engine.
    pub fn stats_summary(&self) -> eyre::Result<EngineStats> {
        self.exec(|state| Ok(state.engine.stats_summary()))
    }

    /// Returns combined I/O statistics across the coordinator engine and any active read pool.
    pub fn io_stats(&self) -> eyre::Result<IoStats> {
        self.exec(|state| Ok(state.combined_io_stats()))
    }

    /// Resets I/O counters on both the coordinator engine and any active read pool.
    pub fn reset_io_stats(&self) -> eyre::Result<()> {
        self.exec(|state| {
            state.reset_io_stats();
            Ok(())
        })
    }

    /// Seals all in-memory index L0 buffers into immutable on-disk epochs and publishes a
    /// durable manifest generation.
    pub fn flush_all_indices(&self) -> eyre::Result<()> {
        self.exec(|state| {
            state
                .engine
                .flush_all_indices()
                .map_err(|e| eyre::eyre!("archive flush_all_indices failed: {e}"))
        })
    }

    /// Initializes or refreshes the multi-core `UringReadPool` for batched cold lookups.
    ///
    /// Returns `true` if a multi-ring `io_uring` pool is active, or `false` when running on a
    /// non-uring / buffered fallback where batches execute on the coordinator engine instead.
    pub fn prepare_read_pool(&self, rings: usize) -> eyre::Result<bool> {
        self.exec(move |state| state.prepare_read_pool(rings))
    }

    // =========================================================================
    // Write, Unwind, Prune, and Option B Checkpoint Coordination
    // =========================================================================

    /// Appends and durably publishes a single typed block into all 6 static segments, optional
    /// BAL storage, and all 3 indices (`TransactionHashNumbers`, `AccountsHistory`,
    /// `StoragesHistory`).
    pub fn append_block<H, T, R>(&self, block: &ArchiveBlockInput<'_, H, T, R>) -> eyre::Result<()>
    where
        H: Compact,
        T: Compact,
        R: Compact,
    {
        let encoded = encode_block_data(block);
        self.append_raw_blocks_batch(vec![encoded])
    }

    /// Appends and durably publishes a contiguous batch of typed blocks in a single manifest flip.
    pub fn append_blocks_batch<H, T, R>(
        &self,
        blocks: &[ArchiveBlockInput<'_, H, T, R>],
    ) -> eyre::Result<()>
    where
        H: Compact,
        T: Compact,
        R: Compact,
    {
        if blocks.is_empty() {
            return Ok(());
        }
        let encoded: Vec<BlockData> = blocks.iter().map(encode_block_data).collect();
        self.append_raw_blocks_batch(encoded)
    }

    /// Appends and durably publishes a contiguous batch of pre-encoded `BlockData` rows.
    pub fn append_raw_blocks_batch(&self, blocks: Vec<BlockData>) -> eyre::Result<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        self.exec(move |state| {
            state
                .engine
                .commit_blocks(&blocks)
                .map_err(|e| eyre::eyre!("archive commit_blocks failed: {e}"))
        })
    }

    /// Rewinds the archive tip back to `keep_block` (inclusive), truncating all static segments
    /// and history/tx indices above `keep_block` and clamping `evmdb_checkpoint_block`.
    pub fn unwind_to_block(&self, keep_block: BlockNumber) -> eyre::Result<()> {
        self.exec(move |state| {
            state
                .engine
                .unwind_to(keep_block)
                .map_err(|e| eyre::eyre!("archive unwind_to({keep_block}) failed: {e}"))
        })
    }

    /// Prunes static segments and history indices strictly below `floor_block`, keeping
    /// `floor_block` and above.
    pub fn prune_below_block(&self, floor_block: BlockNumber) -> eyre::Result<()> {
        self.prune_with_plan(PrunePlan {
            static_below_block: Some(floor_block),
            tx_index_below_tx: None,
            history_below_block: Some(floor_block),
        })
    }

    /// Executes an explicit [`PrunePlan`] across static segments, transaction index, and history.
    pub fn prune_with_plan(&self, plan: PrunePlan) -> eyre::Result<()> {
        self.exec(move |state| {
            state
                .engine
                .prune_to(plan)
                .map_err(|e| eyre::eyre!("archive prune_to({plan:?}) failed: {e}"))
        })
    }

    /// Records the durable evmdb state checkpoint block `C` in the archive manifest.
    ///
    /// Fails if `C` exceeds `static_tip_block` (`S >= C` invariant) or falls outside the
    /// retained static prefix.
    pub fn set_evmdb_checkpoint(&self, checkpoint_block: BlockNumber) -> eyre::Result<()> {
        self.exec(move |state| {
            state
                .engine
                .set_evmdb_checkpoint(checkpoint_block)
                .map_err(|e| {
                    eyre::eyre!("archive set_evmdb_checkpoint({checkpoint_block}) failed: {e}")
                })
        })
    }

    /// Returns the inclusive block range `(C + 1)..=S` that must be replayed from static files
    /// into evmdb after a crash, or `None` when `C == S` or no blocks exist.
    pub fn evmdb_replay_range(&self) -> eyre::Result<Option<RangeInclusive<BlockNumber>>> {
        self.exec(|state| Ok(state.engine.evmdb_replay_range()))
    }

    /// Materializes retained blocks in `range` for replay into evmdb.
    pub fn read_replay_blocks(
        &self,
        range: RangeInclusive<BlockNumber>,
    ) -> eyre::Result<Vec<BlockData>> {
        self.exec(move |state| {
            state
                .engine
                .read_replay_blocks(range)
                .map_err(|e| eyre::eyre!("archive read_replay_blocks failed: {e}"))
        })
    }

    // =========================================================================
    // Static File Segment Reads (Headers, Txs, Receipts, Senders, Changesets, BALs)
    // =========================================================================

    /// Reads and `Compact`-decodes a block header by block number.
    pub fn header_by_number<H: Compact>(
        &self,
        block_number: BlockNumber,
    ) -> eyre::Result<Option<H>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_header(block_number)
                .map_err(|e| eyre::eyre!("archive get_header({block_number}) failed: {e}"))
        })?;
        Ok(raw.map(|b| compact_decode(&b)))
    }

    /// Reads and `Compact`-decodes a batch of block headers.
    pub fn headers_batch<H: Compact>(
        &self,
        block_numbers: &[BlockNumber],
    ) -> eyre::Result<Vec<Option<H>>> {
        let ids = block_numbers.to_vec();
        let raw = self.exec(move |state| {
            state
                .engine
                .get_headers_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_headers_batch failed: {e}"))
        })?;
        Ok(raw
            .into_iter()
            .map(|opt| opt.map(|b| compact_decode(&b)))
            .collect())
    }

    /// Reads a canonical block header hash by block number.
    pub fn header_hash(&self, block_number: BlockNumber) -> eyre::Result<Option<B256>> {
        self.exec(move |state| {
            let h = state
                .engine
                .get_header_hash(block_number)
                .map_err(|e| eyre::eyre!("archive get_header_hash({block_number}) failed: {e}"))?;
            Ok(h.map(|v| B256::from(v.0)))
        })
    }

    /// Reads a batch of canonical block header hashes.
    pub fn header_hashes_batch(
        &self,
        block_numbers: &[BlockNumber],
    ) -> eyre::Result<Vec<Option<B256>>> {
        let ids = block_numbers.to_vec();
        self.exec(move |state| {
            let hashes = state
                .engine
                .get_header_hashes_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_header_hashes_batch failed: {e}"))?;
            Ok(hashes
                .into_iter()
                .map(|opt| opt.map(|v| B256::from(v.0)))
                .collect())
        })
    }

    /// Reads and `Compact`-decodes a transaction by global transaction ordinal.
    pub fn transaction_by_id<T: Compact>(&self, tx_num: TxNumber) -> eyre::Result<Option<T>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_transaction(tx_num)
                .map_err(|e| eyre::eyre!("archive get_transaction({tx_num}) failed: {e}"))
        })?;
        Ok(raw.map(|b| compact_decode(&b)))
    }

    /// Reads and `Compact`-decodes a batch of transactions by global transaction ordinal.
    pub fn transactions_batch<T: Compact>(
        &self,
        tx_nums: &[TxNumber],
    ) -> eyre::Result<Vec<Option<T>>> {
        let ids = tx_nums.to_vec();
        let raw = self.exec(move |state| {
            state
                .engine
                .get_transactions_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_transactions_batch failed: {e}"))
        })?;
        Ok(raw
            .into_iter()
            .map(|opt| opt.map(|b| compact_decode(&b)))
            .collect())
    }

    /// Reads and `Compact`-decodes a receipt by global transaction ordinal.
    pub fn receipt_by_id<R: Compact>(&self, tx_num: TxNumber) -> eyre::Result<Option<R>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_receipt(tx_num)
                .map_err(|e| eyre::eyre!("archive get_receipt({tx_num}) failed: {e}"))
        })?;
        Ok(raw.map(|b| compact_decode(&b)))
    }

    /// Reads and `Compact`-decodes a batch of receipts by global transaction ordinal.
    pub fn receipts_batch<R: Compact>(&self, tx_nums: &[TxNumber]) -> eyre::Result<Vec<Option<R>>> {
        let ids = tx_nums.to_vec();
        let raw = self.exec(move |state| {
            state
                .engine
                .get_receipts_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_receipts_batch failed: {e}"))
        })?;
        Ok(raw
            .into_iter()
            .map(|opt| opt.map(|b| compact_decode(&b)))
            .collect())
    }

    /// Reads a recovered transaction sender address by global transaction ordinal.
    pub fn transaction_sender(&self, tx_num: TxNumber) -> eyre::Result<Option<Address>> {
        self.exec(move |state| {
            let s = state
                .engine
                .get_sender(tx_num)
                .map_err(|e| eyre::eyre!("archive get_sender({tx_num}) failed: {e}"))?;
            Ok(s.map(|a| Address::from(a.0)))
        })
    }

    /// Reads a batch of recovered transaction sender addresses.
    pub fn transaction_senders_batch(
        &self,
        tx_nums: &[TxNumber],
    ) -> eyre::Result<Vec<Option<Address>>> {
        let ids = tx_nums.to_vec();
        self.exec(move |state| {
            let senders = state
                .engine
                .get_senders_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_senders_batch failed: {e}"))?;
            Ok(senders
                .into_iter()
                .map(|opt| opt.map(|a| Address::from(a.0)))
                .collect())
        })
    }

    /// Looks up a single account changeset entry at `(block_number, address)`.
    pub fn account_changeset(
        &self,
        block_number: BlockNumber,
        address: Address,
    ) -> eyre::Result<Option<AccountBeforeTx>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_account_changeset(block_number, ArchiveAddress(address.0.0))
                .map_err(|e| {
                    eyre::eyre!(
                        "archive get_account_changeset({block_number}, {address}) failed: {e}"
                    )
                })
        })?;
        Ok(raw.map(|v| decode_account_before_tx(address, &v)))
    }

    /// Looks up a batch of account changeset entries.
    pub fn account_changesets_batch(
        &self,
        queries: &[(BlockNumber, Address)],
    ) -> eyre::Result<Vec<Option<AccountBeforeTx>>> {
        let reqs: Vec<(BlockNumber, ArchiveAddress)> = queries
            .iter()
            .map(|&(bn, addr)| (bn, ArchiveAddress(addr.0.0)))
            .collect();
        let raw = self.exec(move |state| {
            state
                .engine
                .get_account_changesets_batch(&reqs)
                .map_err(|e| eyre::eyre!("archive get_account_changesets_batch failed: {e}"))
        })?;
        Ok(queries
            .iter()
            .zip(raw)
            .map(|(&(_, addr), opt)| opt.map(|v| decode_account_before_tx(addr, &v)))
            .collect())
    }

    /// Returns all account changesets recorded for `block_number`.
    pub fn block_account_changesets(
        &self,
        block_number: BlockNumber,
    ) -> eyre::Result<Option<Vec<AccountBeforeTx>>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_block_account_changesets(block_number)
                .map_err(|e| {
                    eyre::eyre!("archive get_block_account_changesets({block_number}) failed: {e}")
                })
        })?;
        Ok(raw.map(|entries| {
            entries
                .into_iter()
                .map(|e| decode_account_before_tx(Address::from(e.address.0), &e.value))
                .collect()
        }))
    }

    /// Looks up a single storage changeset entry at `(block_number, address, slot)`.
    pub fn storage_changeset(
        &self,
        block_number: BlockNumber,
        address: Address,
        slot: B256,
    ) -> eyre::Result<Option<StorageBeforeTx>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_storage_changeset(block_number, ArchiveAddress(address.0.0), ArchiveB256(slot.0))
                .map_err(|e| {
                    eyre::eyre!(
                        "archive get_storage_changeset({block_number}, {address}, {slot}) failed: {e}"
                    )
                })
        })?;
        Ok(raw.map(|v| decode_storage_before_tx(address, slot, &v)))
    }

    /// Looks up a batch of storage changeset entries.
    pub fn storage_changesets_batch(
        &self,
        queries: &[(BlockNumber, Address, B256)],
    ) -> eyre::Result<Vec<Option<StorageBeforeTx>>> {
        let reqs: Vec<(BlockNumber, ArchiveAddress, ArchiveB256)> = queries
            .iter()
            .map(|&(bn, addr, slot)| (bn, ArchiveAddress(addr.0.0), ArchiveB256(slot.0)))
            .collect();
        let raw = self.exec(move |state| {
            state
                .engine
                .get_storage_changesets_batch(&reqs)
                .map_err(|e| eyre::eyre!("archive get_storage_changesets_batch failed: {e}"))
        })?;
        Ok(queries
            .iter()
            .zip(raw)
            .map(|(&(_, addr, slot), opt)| opt.map(|v| decode_storage_before_tx(addr, slot, &v)))
            .collect())
    }

    /// Returns all storage changesets recorded for `block_number`.
    pub fn block_storage_changesets(
        &self,
        block_number: BlockNumber,
    ) -> eyre::Result<Option<Vec<StorageBeforeTx>>> {
        let raw = self.exec(move |state| {
            state
                .engine
                .get_block_storage_changesets(block_number)
                .map_err(|e| {
                    eyre::eyre!("archive get_block_storage_changesets({block_number}) failed: {e}")
                })
        })?;
        Ok(raw.map(|entries| {
            entries
                .into_iter()
                .map(|e| {
                    decode_storage_before_tx(
                        Address::from(e.address.0),
                        B256::from(e.slot.0),
                        &e.value,
                    )
                })
                .collect()
        }))
    }

    /// Reads an optional raw Block Access List payload by block number.
    pub fn bal_by_block(&self, block_number: BlockNumber) -> eyre::Result<Option<Vec<u8>>> {
        self.exec(move |state| {
            state
                .engine
                .get_bal_by_block(block_number)
                .map_err(|e| eyre::eyre!("archive get_bal_by_block({block_number}) failed: {e}"))
        })
    }

    /// Reads a batch of optional raw Block Access List payloads.
    pub fn bals_batch(&self, block_numbers: &[BlockNumber]) -> eyre::Result<Vec<Option<Vec<u8>>>> {
        let ids = block_numbers.to_vec();
        self.exec(move |state| {
            state
                .engine
                .get_bals_batch(&ids)
                .map_err(|e| eyre::eyre!("archive get_bals_batch failed: {e}"))
        })
    }

    /// Resolves a Block Access List hash to its block number.
    pub fn bal_block_by_hash(&self, bal_hash: B256) -> eyre::Result<Option<BlockNumber>> {
        self.exec(move |state| {
            state
                .engine
                .get_bal_block_by_hash(ArchiveB256(bal_hash.0))
                .map_err(|e| eyre::eyre!("archive get_bal_block_by_hash({bal_hash}) failed: {e}"))
        })
    }

    // =========================================================================
    // Index Reads (TransactionHashNumbers, AccountsHistory, StoragesHistory)
    // =========================================================================

    /// Resolves a transaction hash to its global `TxNumber`.
    pub fn tx_number_by_hash(&self, tx_hash: B256) -> eyre::Result<Option<TxNumber>> {
        self.exec(move |state| {
            state
                .engine
                .get_tx_number_by_hash(ArchiveB256(tx_hash.0))
                .map_err(|e| eyre::eyre!("archive get_tx_number_by_hash({tx_hash}) failed: {e}"))
        })
    }

    /// Resolves a batch of transaction hashes to global `TxNumber`s, automatically routing
    /// through `UringReadPool` when prepared on Linux `io_uring` + `O_DIRECT`.
    pub fn tx_numbers_by_hash_batch(
        &self,
        tx_hashes: &[B256],
    ) -> eyre::Result<Vec<Option<TxNumber>>> {
        let keys: Vec<ArchiveB256> = tx_hashes.iter().map(|h| ArchiveB256(h.0)).collect();
        self.exec(move |state| state.lookup_tx_numbers_batch(&keys))
    }

    /// Resolves a batch of transaction hashes to `(TxNumber, Tx, Receipt)` tuples in two I/O
    /// waves (hash index lookup followed by combined tx + receipt gather).
    pub fn full_tx_by_hash_batch<T, R>(
        &self,
        tx_hashes: &[B256],
    ) -> eyre::Result<Vec<Option<(TxNumber, T, R)>>>
    where
        T: Compact,
        R: Compact,
    {
        let keys: Vec<ArchiveB256> = tx_hashes.iter().map(|h| ArchiveB256(h.0)).collect();
        let raw = self.exec(move |state| state.lookup_full_tx_batch(&keys))?;
        Ok(raw
            .into_iter()
            .map(|opt| opt.map(|(id, tx, rec)| (id, compact_decode(&tx), compact_decode(&rec))))
            .collect())
    }

    /// Looks up exact account history location (`HistoryInfo`) matching Reth's historical state
    /// provider semantics.
    pub fn account_history_info(
        &self,
        address: Address,
        block_number: BlockNumber,
        lowest_available: Option<BlockNumber>,
        visible_tip: BlockNumber,
    ) -> eyre::Result<HistoryInfo> {
        self.exec(move |state| {
            state
                .engine
                .lookup_account_history(
                    ArchiveAddress(address.0.0),
                    block_number,
                    lowest_available,
                    visible_tip,
                )
                .map_err(|e| {
                    eyre::eyre!(
                        "archive lookup_account_history({address}, {block_number}) failed: {e}"
                    )
                })
        })
    }

    /// Looks up a batch of account history locations (`HistoryInfo`).
    pub fn account_history_info_batch(
        &self,
        queries: &[(Address, BlockNumber, Option<BlockNumber>, BlockNumber)],
    ) -> eyre::Result<Vec<HistoryInfo>> {
        let reqs: Vec<([u8; 20], BlockNumber, Option<BlockNumber>, BlockNumber)> = queries
            .iter()
            .map(|&(addr, bn, low, tip)| (addr.0.0, bn, low, tip))
            .collect();
        self.exec(move |state| {
            state
                .engine
                .lookup_account_history_batch(&reqs)
                .map_err(|e| eyre::eyre!("archive lookup_account_history_batch failed: {e}"))
        })
    }

    /// Looks up exact storage slot history location (`HistoryInfo`) matching Reth's historical
    /// state provider semantics.
    pub fn storage_history_info(
        &self,
        address: Address,
        slot: B256,
        block_number: BlockNumber,
        lowest_available: Option<BlockNumber>,
        visible_tip: BlockNumber,
    ) -> eyre::Result<HistoryInfo> {
        self.exec(move |state| {
            state
                .engine
                .lookup_storage_history(
                    ArchiveAddress(address.0.0),
                    ArchiveB256(slot.0),
                    block_number,
                    lowest_available,
                    visible_tip,
                )
                .map_err(|e| {
                    eyre::eyre!(
                        "archive lookup_storage_history({address}, {slot}, {block_number}) failed: {e}"
                    )
                })
        })
    }

    /// Looks up a batch of storage slot history locations (`HistoryInfo`).
    pub fn storage_history_info_batch(
        &self,
        queries: &[(Address, B256, BlockNumber, Option<BlockNumber>, BlockNumber)],
    ) -> eyre::Result<Vec<HistoryInfo>> {
        let reqs: Vec<([u8; 52], BlockNumber, Option<BlockNumber>, BlockNumber)> = queries
            .iter()
            .map(|&(addr, slot, bn, low, tip)| {
                let mut key = [0u8; 52];
                key[..20].copy_from_slice(addr.as_slice());
                key[20..].copy_from_slice(slot.as_slice());
                (key, bn, low, tip)
            })
            .collect();
        self.exec(move |state| {
            state
                .engine
                .lookup_storage_history_batch(&reqs)
                .map_err(|e| eyre::eyre!("archive lookup_storage_history_batch failed: {e}"))
        })
    }

    fn exec<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WorkerState) -> eyre::Result<R> + Send + 'static,
    ) -> eyre::Result<R> {
        let (reply_tx, reply_rx) = mpsc::sync_channel::<eyre::Result<R>>(1);
        let task: ArchiveTask = Box::new(move |state| {
            let _ = reply_tx.send(f(state));
        });
        {
            let guard = self.tx.lock();
            let sender = guard
                .as_ref()
                .ok_or_else(|| eyre::eyre!("tempo archive worker is closed"))?;
            sender
                .send(task)
                .map_err(|_| eyre::eyre!("tempo archive worker channel closed"))?;
        }
        reply_rx
            .recv()
            .map_err(|_| eyre::eyre!("tempo archive worker terminated before replying"))?
    }
}

// =============================================================================
// Single-Issuer Worker Internals
// =============================================================================

type ArchiveTask = Box<dyn FnOnce(&mut WorkerState) + Send>;

enum ActiveEngine {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    Uring(Box<HybridArchiveEngine<UringIo>>),
    Pread(Box<HybridArchiveEngine<PreadIo>>),
}

macro_rules! with_engine {
    ($self:expr, $e:ident => $body:expr) => {
        match $self {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Uring($e) => $body,
            Self::Pread($e) => $body,
        }
    };
}

impl ActiveEngine {
    fn manifest(&self) -> &Manifest {
        with_engine!(self, e => e.manifest())
    }

    fn stats_summary(&self) -> EngineStats {
        with_engine!(self, e => e.stats_summary())
    }

    fn io_stats(&self) -> IoStats {
        with_engine!(self, e => e.io().stats())
    }

    fn reset_io_stats(&mut self) {
        with_engine!(self, e => e.io_mut().reset_stats())
    }

    fn flush_all_indices(&mut self) -> archive_engine::Result<()> {
        with_engine!(self, e => e.flush_all_indices())
    }

    fn commit_blocks(&mut self, blocks: &[BlockData]) -> archive_engine::Result<()> {
        with_engine!(self, e => e.commit_blocks(blocks))
    }

    fn unwind_to(&mut self, keep_block: BlockNumber) -> archive_engine::Result<()> {
        with_engine!(self, e => e.unwind_to(keep_block))
    }

    fn prune_to(&mut self, plan: PrunePlan) -> archive_engine::Result<()> {
        with_engine!(self, e => e.prune_to(plan))
    }

    fn set_evmdb_checkpoint(
        &mut self,
        checkpoint_block: BlockNumber,
    ) -> archive_engine::Result<()> {
        with_engine!(self, e => e.set_evmdb_checkpoint(checkpoint_block))
    }

    fn evmdb_replay_range(&self) -> Option<RangeInclusive<BlockNumber>> {
        with_engine!(self, e => e.evmdb_replay_range())
    }

    fn read_replay_blocks(
        &mut self,
        range: RangeInclusive<BlockNumber>,
    ) -> archive_engine::Result<Vec<BlockData>> {
        with_engine!(self, e => e.read_replay_blocks(range))
    }

    fn get_header(&mut self, n: BlockNumber) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_header(n))
    }

    fn get_headers_batch(
        &mut self,
        ids: &[BlockNumber],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_headers_batch(ids))
    }

    fn get_header_hash(&mut self, n: BlockNumber) -> archive_engine::Result<Option<ArchiveB256>> {
        with_engine!(self, e => e.get_header_hash(n))
    }

    fn get_header_hashes_batch(
        &mut self,
        ids: &[BlockNumber],
    ) -> archive_engine::Result<Vec<Option<ArchiveB256>>> {
        with_engine!(self, e => e.get_header_hashes_batch(ids))
    }

    fn get_transaction(&mut self, n: TxNumber) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_transaction(n))
    }

    fn get_transactions_batch(
        &mut self,
        ids: &[TxNumber],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_transactions_batch(ids))
    }

    fn get_receipt(&mut self, n: TxNumber) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_receipt(n))
    }

    fn get_receipts_batch(
        &mut self,
        ids: &[TxNumber],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_receipts_batch(ids))
    }

    fn get_sender(&mut self, n: TxNumber) -> archive_engine::Result<Option<ArchiveAddress>> {
        with_engine!(self, e => e.get_sender(n))
    }

    fn get_senders_batch(
        &mut self,
        ids: &[TxNumber],
    ) -> archive_engine::Result<Vec<Option<ArchiveAddress>>> {
        with_engine!(self, e => e.get_senders_batch(ids))
    }

    fn get_account_changeset(
        &mut self,
        n: BlockNumber,
        address: ArchiveAddress,
    ) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_account_changeset(n, address))
    }

    fn get_account_changesets_batch(
        &mut self,
        queries: &[(BlockNumber, ArchiveAddress)],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_account_changesets_batch(queries))
    }

    fn get_block_account_changesets(
        &mut self,
        n: BlockNumber,
    ) -> archive_engine::Result<Option<Vec<AccountChangeEntry>>> {
        with_engine!(self, e => e.get_block_account_changesets(n))
    }

    fn get_storage_changeset(
        &mut self,
        n: BlockNumber,
        address: ArchiveAddress,
        slot: ArchiveB256,
    ) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_storage_changeset(n, address, slot))
    }

    fn get_storage_changesets_batch(
        &mut self,
        queries: &[(BlockNumber, ArchiveAddress, ArchiveB256)],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_storage_changesets_batch(queries))
    }

    fn get_block_storage_changesets(
        &mut self,
        n: BlockNumber,
    ) -> archive_engine::Result<Option<Vec<StorageChangeEntry>>> {
        with_engine!(self, e => e.get_block_storage_changesets(n))
    }

    fn get_bal_by_block(&mut self, n: BlockNumber) -> archive_engine::Result<Option<Vec<u8>>> {
        with_engine!(self, e => e.get_bal_by_block(n))
    }

    fn get_bals_batch(
        &mut self,
        ids: &[BlockNumber],
    ) -> archive_engine::Result<Vec<Option<Vec<u8>>>> {
        with_engine!(self, e => e.get_bals_batch(ids))
    }

    fn get_bal_block_by_hash(
        &mut self,
        hash: ArchiveB256,
    ) -> archive_engine::Result<Option<BlockNumber>> {
        with_engine!(self, e => e.get_bal_block_by_hash(hash))
    }

    fn get_tx_number_by_hash(
        &mut self,
        hash: ArchiveB256,
    ) -> archive_engine::Result<Option<TxNumber>> {
        with_engine!(self, e => e.get_tx_number_by_hash(hash))
    }

    fn get_tx_numbers_by_hash_batch(
        &mut self,
        keys: &[ArchiveB256],
    ) -> archive_engine::Result<Vec<Option<TxNumber>>> {
        with_engine!(self, e => e.get_tx_numbers_by_hash_batch(keys))
    }

    fn get_full_tx_by_hash_batch(
        &mut self,
        keys: &[ArchiveB256],
    ) -> archive_engine::Result<Vec<Option<archive_engine::FullTx>>> {
        with_engine!(self, e => e.get_full_tx_by_hash_batch(keys))
    }

    fn lookup_account_history(
        &mut self,
        address: ArchiveAddress,
        block: BlockNumber,
        lowest_avail: Option<BlockNumber>,
        visible_tip: BlockNumber,
    ) -> archive_engine::Result<HistoryInfo> {
        with_engine!(self, e => e.lookup_account_history(address, block, lowest_avail, visible_tip))
    }

    fn lookup_account_history_batch(
        &mut self,
        queries: &[([u8; 20], BlockNumber, Option<BlockNumber>, BlockNumber)],
    ) -> archive_engine::Result<Vec<HistoryInfo>> {
        with_engine!(self, e => e.lookup_account_history_batch(queries))
    }

    fn lookup_storage_history(
        &mut self,
        address: ArchiveAddress,
        slot: ArchiveB256,
        block: BlockNumber,
        lowest_avail: Option<BlockNumber>,
        visible_tip: BlockNumber,
    ) -> archive_engine::Result<HistoryInfo> {
        with_engine!(self, e => e.lookup_storage_history(address, slot, block, lowest_avail, visible_tip))
    }

    fn lookup_storage_history_batch(
        &mut self,
        queries: &[([u8; 52], BlockNumber, Option<BlockNumber>, BlockNumber)],
    ) -> archive_engine::Result<Vec<HistoryInfo>> {
        with_engine!(self, e => e.lookup_storage_history_batch(queries))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn tx_index(&self) -> &archive_engine::TxHashIndex {
        with_engine!(self, e => e.tx_index())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct PoolState {
    pool: UringReadPool,
    registered_files: Vec<String>,
    requests: Vec<ReadReq>,
    sectors: Vec<u8>,
    stats: IoStats,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl PoolState {
    fn new(
        root: &Path,
        rings: usize,
        qd_per_ring: usize,
        index: &archive_engine::TxHashIndex,
    ) -> archive_engine::Result<Self> {
        let pool = UringReadPool::new(
            root,
            rings,
            qd_per_ring,
            archive_primitives::PAGE_SIZE,
            true,
        )?;
        let registered_files = index.epoch_files();
        if !registered_files.is_empty() {
            pool.register_read_files(&registered_files)?;
        }
        let capacity = pool.num_rings() * qd_per_ring;
        Ok(Self {
            pool,
            registered_files,
            requests: Vec::with_capacity(capacity),
            sectors: vec![0u8; capacity * 512],
            stats: IoStats::default(),
        })
    }

    fn lookup(
        &mut self,
        index: &archive_engine::TxHashIndex,
        hashes: &[ArchiveB256],
    ) -> archive_engine::Result<Vec<Option<TxNumber>>> {
        let current_files = index.epoch_files();
        if current_files.is_empty() {
            let (answers, _) = index.plan_cold_lookups(hashes);
            return Ok(answers);
        }
        if self.registered_files != current_files {
            self.pool.register_read_files(&current_files)?;
            self.registered_files = current_files;
        }
        let (mut answers, plans) = index.plan_cold_lookups(hashes);
        if plans.is_empty() {
            return Ok(answers);
        }
        self.requests.clear();
        for plan in &plans {
            self.requests.push(ReadReq {
                file_idx: u16::try_from(plan.epoch_idx).map_err(|_| {
                    archive_engine::Error::InvalidInput("epoch file index overflow")
                })?,
                offset: plan.sector_offset,
                len: 512,
            });
        }
        let needed = plans.len() * 512;
        if self.sectors.len() < needed {
            self.sectors.resize(needed, 0);
        }
        let delta =
            self.pool
                .read_sectors_parallel(&self.requests, &mut self.sectors[..needed], 512)?;
        self.stats.reads += delta.reads;
        self.stats.read_bytes += delta.read_bytes;
        self.stats.batches += delta.batches;
        for (plan, sector) in plans.iter().zip(self.sectors[..needed].chunks_exact(512)) {
            let answer = &mut answers[plan.query_idx];
            if answer.is_none() {
                let sector_arr: &[u8; 512] = sector
                    .try_into()
                    .map_err(|_| archive_engine::Error::Corrupt("sector chunk length"))?;
                *answer = index.decode_planned_sector(plan, sector_arr)?;
            }
        }
        Ok(answers)
    }
}

struct WorkerState {
    dir: PathBuf,
    backend: ArchiveIoBackend,
    qd_per_ring: usize,
    engine: ActiveEngine,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pool: Option<PoolState>,
}

impl WorkerState {
    fn open(dir: &Path, config: &TempoArchiveConfig) -> eyre::Result<Self> {
        let qd = config.queue_depth.clamp(1, 256);
        let page = archive_primitives::PAGE_SIZE;
        let buf_size = config.buffer_size.max(page).next_multiple_of(page);
        let backend = probe_io_backend(dir, config.prefer_uring, config.direct_io, qd, buf_size)?;

        let engine = match backend {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            ArchiveIoBackend::UringODirect | ArchiveIoBackend::UringBuffered => {
                let io = UringIo::new(
                    dir,
                    UringConfig {
                        sq_entries: u32::try_from(qd)
                            .map_err(|_| eyre::eyre!("queue depth exceeds u32"))?,
                        buf_count: qd,
                        buf_size,
                        direct_io: backend.is_direct(),
                    },
                )
                .map_err(|e| eyre::eyre!("open archive UringIo at {}: {e}", dir.display()))?;
                let eng = HybridArchiveEngine::open(io, config.engine).map_err(|e| {
                    eyre::eyre!("open HybridArchiveEngine at {}: {e}", dir.display())
                })?;
                ActiveEngine::Uring(Box::new(eng))
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            ArchiveIoBackend::UringODirect | ArchiveIoBackend::UringBuffered => {
                eyre::bail!("io_uring backend is only supported on Linux x86_64");
            }
            ArchiveIoBackend::PreadODirect | ArchiveIoBackend::PreadBuffered => {
                let io = PreadIo::new(dir, qd, buf_size, backend.is_direct())
                    .map_err(|e| eyre::eyre!("open archive PreadIo at {}: {e}", dir.display()))?;
                let eng = HybridArchiveEngine::open(io, config.engine).map_err(|e| {
                    eyre::eyre!("open HybridArchiveEngine at {}: {e}", dir.display())
                })?;
                ActiveEngine::Pread(Box::new(eng))
            }
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            backend,
            qd_per_ring: config.read_pool_qd_per_ring.clamp(1, 256),
            engine,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            pool: None,
        })
    }

    fn combined_io_stats(&self) -> IoStats {
        let mut stats = self.engine.io_stats();
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(pool) = &self.pool {
            stats.reads += pool.stats.reads;
            stats.read_bytes += pool.stats.read_bytes;
            stats.batches += pool.stats.batches;
        }
        stats
    }

    fn reset_io_stats(&mut self) {
        self.engine.reset_io_stats();
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(pool) = &mut self.pool {
            pool.stats = IoStats::default();
        }
    }

    fn prepare_read_pool(&mut self, rings: usize) -> eyre::Result<bool> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if rings == 0 || self.backend != ArchiveIoBackend::UringODirect {
                self.pool = None;
                return Ok(false);
            }
            let rings = rings.min(32);
            let pool = PoolState::new(&self.dir, rings, self.qd_per_ring, self.engine.tx_index())
                .map_err(|e| eyre::eyre!("initialize UringReadPool ({rings} rings): {e}"))?;
            self.pool = Some(pool);
            Ok(true)
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = (&self.dir, self.qd_per_ring, rings);
            Ok(false)
        }
    }

    fn lookup_tx_numbers_batch(
        &mut self,
        keys: &[ArchiveB256],
    ) -> eyre::Result<Vec<Option<TxNumber>>> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(pool) = &mut self.pool {
            return pool
                .lookup(self.engine.tx_index(), keys)
                .map_err(|e| eyre::eyre!("archive UringReadPool tx lookup failed: {e}"));
        }
        self.engine
            .get_tx_numbers_by_hash_batch(keys)
            .map_err(|e| eyre::eyre!("archive get_tx_numbers_by_hash_batch failed: {e}"))
    }

    fn lookup_full_tx_batch(
        &mut self,
        keys: &[ArchiveB256],
    ) -> eyre::Result<Vec<Option<archive_engine::FullTx>>> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.pool.is_some() {
            let numbers = self.lookup_tx_numbers_batch(keys)?;
            let present_ids: Vec<TxNumber> = numbers.iter().flatten().copied().collect();
            let txs = self
                .engine
                .get_transactions_batch(&present_ids)
                .map_err(|e| eyre::eyre!("archive get_transactions_batch failed: {e}"))?;
            let receipts = self
                .engine
                .get_receipts_batch(&present_ids)
                .map_err(|e| eyre::eyre!("archive get_receipts_batch failed: {e}"))?;
            let mut rows = txs.into_iter().zip(receipts);
            let mut out = Vec::with_capacity(numbers.len());
            for id_opt in numbers {
                match id_opt {
                    Some(id) => match rows.next() {
                        Some((Some(tx), Some(receipt))) => out.push(Some((id, tx, receipt))),
                        _ => out.push(None),
                    },
                    None => out.push(None),
                }
            }
            return Ok(out);
        }
        self.engine
            .get_full_tx_by_hash_batch(keys)
            .map_err(|e| eyre::eyre!("archive get_full_tx_by_hash_batch failed: {e}"))
    }
}

fn probe_transfer(io: &mut impl IoEngine) -> archive_engine::Result<()> {
    let file = io.open_file("probe", 0)?;
    io.buf_mut(0)[..512].fill(73);
    io.write_sync(file, 0, 512, 0)?;
    io.fdatasync_sync(file)?;
    io.read_sync(file, 0, 512, 1)?;
    if io.buf(1)[..512] != [73; 512] {
        return Err(archive_engine::Error::Corrupt("archive I/O probe readback"));
    }
    io.close_file(file)
}

fn probe_io_backend(
    parent: &Path,
    prefer_uring: bool,
    direct_io: bool,
    qd: usize,
    buf_size: usize,
) -> eyre::Result<ArchiveIoBackend> {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_dir = parent.join(format!(".archive-io-probe-{}-{seq}", std::process::id()));
    fs::create_dir_all(&probe_dir)
        .map_err(|e| eyre::eyre!("create archive I/O probe dir {}: {e}", probe_dir.display()))?;

    let probe_qd = qd.clamp(2, 16);
    let probe_buf = buf_size.min(archive_primitives::PAGE_SIZE);

    let result = (|| -> eyre::Result<ArchiveIoBackend> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if prefer_uring {
            let make_uring = |direct: bool| {
                UringIo::new(
                    &probe_dir,
                    UringConfig {
                        sq_entries: u32::try_from(probe_qd).unwrap_or(16),
                        buf_count: probe_qd,
                        buf_size: probe_buf,
                        direct_io: direct,
                    },
                )
            };
            match make_uring(direct_io) {
                Ok(mut io) => match probe_transfer(&mut io) {
                    Ok(()) => {
                        return Ok(if direct_io {
                            ArchiveIoBackend::UringODirect
                        } else {
                            ArchiveIoBackend::UringBuffered
                        });
                    }
                    Err(archive_engine::Error::Io { errno: 22 | 95, .. }) if direct_io => {
                        let mut buffered = make_uring(false)
                            .map_err(|e| eyre::eyre!("probe buffered UringIo failed: {e}"))?;
                        probe_transfer(&mut buffered)
                            .map_err(|e| eyre::eyre!("probe buffered UringIo transfer: {e}"))?;
                        return Ok(ArchiveIoBackend::UringBuffered);
                    }
                    Err(e) => eyre::bail!("archive UringIo probe failed: {e}"),
                },
                Err(archive_engine::Error::Unsupported(_)) => {}
                Err(archive_engine::Error::Io {
                    errno: 1 | 13 | 22 | 38 | 95,
                    context,
                }) if context.starts_with("io_uring") => {}
                Err(e) => eyre::bail!("archive UringIo setup failed: {e}"),
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let _ = prefer_uring;

        if direct_io {
            match PreadIo::new(&probe_dir, probe_qd, probe_buf, true)
                .and_then(|mut io| probe_transfer(&mut io))
            {
                Ok(()) => return Ok(ArchiveIoBackend::PreadODirect),
                Err(
                    archive_engine::Error::Unsupported(_)
                    | archive_engine::Error::Io { errno: 22 | 95, .. },
                ) => {}
                Err(e) => eyre::bail!("archive PreadIo O_DIRECT probe failed: {e}"),
            }
        }

        let mut buffered = PreadIo::new(&probe_dir, probe_qd, probe_buf, false)
            .map_err(|e| eyre::eyre!("probe buffered PreadIo failed: {e}"))?;
        probe_transfer(&mut buffered)
            .map_err(|e| eyre::eyre!("probe buffered PreadIo transfer failed: {e}"))?;
        Ok(ArchiveIoBackend::PreadBuffered)
    })();

    let _ = fs::remove_dir_all(&probe_dir);
    result
}

// =============================================================================
// Reth Compact Codec Helpers
// =============================================================================

#[inline]
fn compact_encode<T: Compact>(value: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    value.to_compact(&mut buf);
    buf
}

#[inline]
fn compact_decode<T: Compact>(bytes: &[u8]) -> T {
    T::from_compact(bytes, bytes.len()).0
}

#[inline]
fn encode_account_before_tx_value(info: &Option<Account>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(account) = info {
        account.to_compact(&mut buf);
    }
    buf
}

#[inline]
fn decode_account_before_tx(address: Address, value: &[u8]) -> AccountBeforeTx {
    let info = (!value.is_empty()).then(|| Account::from_compact(value, value.len()).0);
    AccountBeforeTx { address, info }
}

#[inline]
fn decode_storage_before_tx(address: Address, key: B256, value: &[u8]) -> StorageBeforeTx {
    let (val, _) = U256::from_compact(value, value.len());
    StorageBeforeTx {
        address,
        key,
        value: val,
    }
}
