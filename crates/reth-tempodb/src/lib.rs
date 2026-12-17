//! `reth-tempodb`: TempoDB storage backend for reth/tempo, combining:
//! - `TempoDb`: Top-level bypass enum (`TempoDb::Mdbx(Arc<DatabaseEnv>)` | `TempoDb::Evmdb(Arc<TempoDbEnv>)`)
//!   allowing Commonware consensus, RPC, and node launcher to share one unified type across
//!   `--storage.v2` and `--storage.v3` while exposing direct zero-overhead `as_evmdb_radix()` bypass.
//! - `TempoDbEnv`: Embeds 256-partition `evmdb_radix::EvmdbRadixStore` (canonical EVM accounts,
//!   storage slots, bytecodes; zero Reth codec encoding on disk; co-located 4 KiB state+Merkle
//!   pages; 10-bit blocked Bloom + 2-level sparse fence ~1.9 B/key RAM) alongside
//!   `evmdb_disk::EvmdbDiskStore` for lightweight metadata/header/index tables.
//! - `EvmdbRadixStateView`: Zero-alloc direct bypass view implementing `evm2::evm::DatabaseRef`
//!   and Reth's `StateProvider` with batched `prefetch_state_keys(&[StateKey])` returning BOTH
//!   state values AND co-located `PageRevealHint`s, plus `SpeculativeMissView` for generic
//!   cooperative batched `io_uring` prewarm without calldata hardcoding.
//! - `TempoDbBoundedTrie` & `TempoDbParallelRoot`: Bounded-RAM CLOCK `EvmdbTrie` + 16-shard
//!   AVX-512F Keccak-256 `ParallelR3` Ethereum MPT engine (zero trie DB writes under `--storage.v3`).

mod archive;
mod async_batcher;
mod codec;
mod cursor;
mod delta;
mod env;
mod hot_cache;
mod parallel_root;
mod radix_view;
mod tempo_db;
mod tx;

pub use archive::{
    ARCHIVE_MANIFEST_FILENAME, AccountChangeEntry, ArchiveBlockInput, ArchiveIoBackend,
    ArchiveTxInput, BlockData, DEFAULT_ARCHIVE_BUFFER_SIZE, DEFAULT_ARCHIVE_QUEUE_DEPTH,
    DEFAULT_READ_POOL_QD_PER_RING, EngineConfig, EngineStats, HistoryConfig, HistoryInfo, IoStats,
    Manifest, PrunePlan, StaticConfig, StorageChangeEntry, TempoArchiveConfig,
    TempoArchiveProvider, TxIndexMode, TxRecord, encode_block_data, from_reth_history_info,
    to_reth_history_info,
};
pub use async_batcher::{
    AsyncBatcherPool, AsyncBatcherReport, AsyncEvmdbBatcher, AsyncRadixFiberDb,
};
pub use cursor::{TempoDbCursorRO, TempoDbCursorRW};
pub use env::{DEFAULT_MAX_L0_BYTES, OptionBRecoveryStatus, TempoDbConfig, TempoDbEnv};
pub use evmdb_disk::{
    ActiveIoBackend, CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle,
    SUPERBLOCK_FILENAME, SlabEntry, StoreConfig, TelemetrySnapshot,
};
pub use evmdb_radix::{
    AccountWithRoot, BulkIngestReport, CompactionReport, DiskAccountRecord, DiskStorageRecord,
    EvmdbRadixStore, EvmdbStateView, PageRevealHint, PrefetchStats, RadixConfig, RamFootprint,
    StateKey, StoreStatsSnapshot,
};
pub use evmdb_trie::{
    CoLocatedRevealCache, DiskMerkleSlabs, EvmdbTrie, EvmdbTrieConfig, EvmdbTrieStats,
    HashedStateDelta, InMemoryMerkleSlabs, MerkleSlabBackend, PrefixNibbles, SlabCheckpointMeta,
    StateDelta, SubtreeSummary,
};
pub use parallel_root::TempoDbParallelRoot;
pub use radix_view::{
    BorrowedRadixStateView, EvmdbRadixStateView, RadixPrefetchReport, RadixRamCaches, RadixViewError,
    SpeculativeMissView, TempoDbBoundedTrie, alloy_u256_to_td, radix_account_to_evm2,
    radix_account_to_reth, reth_account_to_radix, td_u256_to_alloy,
};
pub use tempo_db::{
    TempoDb, TempoDbCursorROEnum, TempoDbCursorRWEnum, TempoDbDupCursorROEnum,
    TempoDbDupCursorRWEnum, TempoDbTxEnum, TempoDbTxMutEnum,
};
pub use tx::{TempoDbTx, TempoDbTxMut};
