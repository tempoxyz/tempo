# EVMDB disk store for Tempo

This benchmark fork is based on [evmdb-disk at 6299f86](https://github.com/gakonst/evmdb/tree/6299f86ce1a873a00dd3fd1da385c715d9cb7039/crates/evmdb-disk)
(MIT OR Apache-2.0). It uses **slab version 3**. Do not open an earlier EVMDB
image with this build. Start with a fresh directory or a copy of a v2 MDBX
snapshot. Do not run these experiments on a live validator.

## What changes

- An immutable 4 KiB page holds neighboring storage keys. When a row starts
  with the same 32 bytes as
  the first key, it stores only the suffix. An offset table lets the reader
  binary-search rows without decoding the rest of the page. Large entries
  have their own contiguous span. Pages and spans retain CRC32C checksums.
- An imported base slab has one directory entry per page or span, not a
  fingerprint and a saved hash per row. Large contracts have a two-byte
  lookup table into the directory. Overlapping checkpoint slabs still use
  per-row fingerprints for raw and batched point reads.
- A reth transaction pins a version of the ordered in-memory maps and a
  directory of immutable slabs. A writer publishes a new view after applying
  its batch. Old readers do not block the commit or need a copy of the old
  value of every updated key. Readers can retain old pages and map nodes
  across a checkpoint or compaction.
- Transaction cursors use read-only mappings. Raw point reads and batched
  prewarm can use direct I/O. The store's cold-read counter covers those
  explicit reads, not mapped page faults or device I/O. A random recipient
  does not guarantee a physical disk read.

## Compare

Build Tempo once and run the same binary with default storage and with
`--storage.v3` on separate copies of the same snapshot. The v3 node imports
hashed state and packed trie tables on first start. It still uses reth's
incremental state root, static files and history indexes. This is a storage
comparison, not a test of the standalone ParallelR3 calculator.

The node inherits the experimental branch's 1 GiB checkpoint threshold and
disabled full-store compaction. A superblock holds at most 96 slabs. This is
not a long-running storage configuration.

Run `cargo test --locked -p evmdb-disk -p reth-tempodb --tests` for page,
snapshot, compaction and root parity coverage. The auto-import fixture is
`cargo test --locked -p tempo --lib auto_migrate_v2_to_v3`.
