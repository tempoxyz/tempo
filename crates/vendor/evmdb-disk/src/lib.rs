//! Physical-limit on-disk NVMe KV & slab store for evmdb (zero external crates).
//!
//! Architecture:
//! - `l0`: 256-shard multi-block coalescing DRAM memtable + EngineTree `ForkOverlayStack`.
//! - `slab`: Immutable sorted 512 B sector-aligned CRC32C data slabs + streaming `SlabCursor`.
//! - `index`: Compact 8 B/slot open-addressed DRAM `FingerprintIndex` (0 disk index reads,
//!   1.00x 512 B `O_DIRECT` NVMe read per cold lookup).
//! - `batch_io`: Per-thread batched `io_uring` `O_DIRECT` reader (up to 4096 512 B reads in
//!   one submission) with automatic `PreadIo` fallback.
//! - `superblock`: Dual-slot 4 KiB CRC32C `evmdb.superblock` with torn-write recovery.
//! - `store`: Zero-WAL Option B checkpointer (`checkpoint_block <= static_file_tip`),
//!   background non-blocking flush, leveled L1->L2 compaction with tombstone GC, and
//!   k-way streaming range/prefix iterators.

#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod batch_io;
pub mod index;
pub mod l0;
pub mod slab;
pub mod store;
pub mod superblock;

pub use batch_io::{ActiveIoBackend, BatchIoReader, MAX_IO_BATCH_SIZE};
pub use index::{FingerprintIndex, IndexSlabMeta, MAX_SEGMENT_SLABS, SlabLocation, key_hash};
pub use l0::{
    ForkId, ForkOverlayStack, L0_SHARDS, L0Entry, L0Memtable, L0RangeSource, LookupState,
};
pub use slab::{
    SLAB_HEADER_BYTES, SLAB_MAGIC, SLAB_VERSION, SectorFence, SectorLookup, SlabCursor, SlabMeta,
    WrittenSlab, lookup_in_sector, open_slab, slab_filename, slab_path, write_slab,
};
pub use store::{
    CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle, RangeIter, StoreConfig,
    TelemetrySnapshot,
};
pub use superblock::{
    DISK_SUPERBLOCK_MAGIC, DISK_SUPERBLOCK_VERSION, DiskSuperblock, MAX_SUPERBLOCK_SLABS,
    SUPERBLOCK_FILENAME, SlabDescriptor,
};
