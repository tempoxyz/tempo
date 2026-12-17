//! `reth-tempodb`: TempoDB storage backend for reth/tempo (zero `libmdbx`), backed by
//! real on-disk `evmdb-disk::EvmdbDiskStore`.
//!
//! Architecture:
//! - `TempoDbEnv`: Implements `reth_db_api::database::Database` + `DatabaseMetrics` directly
//!   over `evmdb_disk::EvmdbDiskStore` (256-shard L0 coalescing DRAM buffer -> immutable 512 B
//!   `O_DIRECT` CRC32C slabs + 8 B/slot DRAM `FingerprintIndex` + batched `io_uring`
//!   `get_batch`/`prewarm` + Zero-WAL Option B dual-slot `evmdb.superblock`).
//! - Under `--storage.v3` (`skip_trie_writes = true`), writes to `AccountsTrie` and
//!   `StoragesTrie` are NO-OPs (zero trie DB writes).
//! - `TempoDbParallelRoot`: Persistent 16-shard AVX-512F Keccak-256 Ethereum MPT backed by
//!   `tempodb_r3::ParallelR3` + persistent `WorkerPool`.

mod bulk;
mod codec;
mod cursor;
mod delta;
mod env;
mod hot_cache;
mod parallel_root;
mod tempo_db;
mod tx;

pub use bulk::BulkSlabWriter;
pub use codec::encode_table_entry;
pub use cursor::{TempoDbCursorRO, TempoDbCursorRW};
pub use env::{DEFAULT_MAX_L0_BYTES, OptionBRecoveryStatus, TempoDbConfig, TempoDbEnv};
pub use evmdb_disk::{
    ActiveIoBackend, CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle,
    SUPERBLOCK_FILENAME, StoreConfig, TelemetrySnapshot,
};
pub use parallel_root::TempoDbParallelRoot;
pub use tempo_db::{
    TempoDb, TempoDbCursorROEnum, TempoDbCursorRWEnum, TempoDbDupCursorROEnum,
    TempoDbDupCursorRWEnum, TempoDbTxEnum, TempoDbTxMutEnum,
};
pub use tx::{TempoDbTx, TempoDbTxMut};
