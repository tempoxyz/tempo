//! EVMDB stores sorted rows in immutable, checksummed 4 KiB pages.
//! Imported slabs use a sparse page directory. Overlapping checkpoint
//! slabs also index individual keys for batched reads.
//!
//! A reader pins the current runs and the ordered maps of unflushed writes.
//! Compaction unlinks obsolete files only after publishing the new superblock.
//! Existing cursors can still read from their mappings.

#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod batch_io;
pub mod index;
pub mod l0;
mod packed;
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
    CheckpointReceipt, CompactionStats, EvmdbDiskStore, FlushHandle, RangeIter, ReadSnapshot,
    StoreConfig, TelemetrySnapshot,
};
pub use superblock::{
    DISK_SUPERBLOCK_MAGIC, DISK_SUPERBLOCK_VERSION, DiskSuperblock, MAX_SUPERBLOCK_SLABS,
    SUPERBLOCK_FILENAME, SlabDescriptor,
};
