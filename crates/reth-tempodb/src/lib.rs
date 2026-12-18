//! EVMDB storage for reth. Tempo's `--storage.v3` keeps the same state transition
//! and incremental Merkle Patricia trie as MDBX. It stores hashed state and
//! packed trie nodes in EVMDB, leaving static files and history indexes alone.
//!
//! Read transactions pin a consistent view of immutable slabs and the map roots
//! of unflushed writes. The packed trie paths require slab version 4. For
//! benchmarks, import a fresh copy of the MDBX snapshot rather than reusing
//! an earlier experimental EVMDB directory.
//! `TempoDbParallelRoot` is a separate root calculator used by the examples and
//! parity tests. The live node does not skip trie writes or run ParallelR3.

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
