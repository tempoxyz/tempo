//! Direct zero-alloc bypass state view (`EvmdbRadixStateView`) over `evmdb-radix::EvmdbRadixStore`
//! and bounded-RAM CLOCK `EvmdbTrie` wrapper (`TempoDbBoundedTrie`).
//!
//! Architecture:
//! - Bypasses Reth's `Database` / `DbTx` / `DbDupCursorRO` / `Encode` / `Decompress` and duplicate
//!   `Plain*`/`Hashed*` tables completely.
//! - Directly implements BOTH `evm2::evm::DatabaseRef` and Reth's `StateProvider` suite.
//! - `prefetch_state_keys(&[StateKey])` issues batched `io_uring` 4 KiB `O_DIRECT` reads returning
//!   BOTH state values AND inline co-located `PageRevealHint`s in ONE NVMe I/O.
//! - `SpeculativeMissView` enables cooperative batched speculative prewarm that discovers arbitrary
//!   dynamic EVM storage slots (Vaults, StablecoinDEX orderbooks, Zone portals, Keychain auth, MPP,
//!   TIP-20 balances) with ZERO calldata hardcoding!

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use alloy_primitives::{
    Address, B256, Bytes, StorageKey, StorageValue, U256, keccak256,
    map::{HashMap, HashSet},
};
use rayon::prelude::*;
use evm2::{
    AccountInfo,
    bytecode::Bytecode as Evm2Bytecode,
    evm::DatabaseRef,
    interpreter::Word,
};
use evmdb_disk::EvmdbDiskStore;
use evmdb_radix::{
    AccountWithRoot, DiskAccountRecord, DiskStorageRecord, EvmdbRadixStore, EvmdbStateView as _,
    PARTITIONS, PageRevealHint, StateKey, hash_address, hash_slot,
    partition::{load_partition_state, scan_partition_l2},
};
use evmdb_trie::{
    DiskMerkleSlabs, EvmdbTrie, EvmdbTrieConfig, EvmdbTrieStats, HashedStateDelta,
    MerkleSlabBackend, SlabCheckpointMeta, SubtreeSummary,
};
use parking_lot::{Mutex, RwLock};
use reth_db_api::{
    Tables,
    cursor::DbCursorRO,
    table::Decompress,
    tables::{HashedAccounts, HashedStorages},
    transaction::DbTx,
};
use reth_primitives_traits::{Account as RethAccount, Bytecode as RethBytecode, StorageEntry};
use reth_storage_api::{
    AccountReader, BlockHashReader, BytecodeReader, HashedPostStateProvider, StateProofProvider,
    StateProvider, StateRootProvider, StorageRootProvider,
    errors::{ProviderError, ProviderResult},
};
use reth_trie::{
    AccountProof, DecodedMultiProofV2, ExecutionWitnessMode, HashedPostState, HashedStorage,
    MultiProofTargetsV2, StorageMultiProof, StorageProof, TrieInputSorted,
    bundle_state::BundleState, updates::TrieUpdates,
};
use tempodb_primitives::{
    Account as TempoPrimitivesAccount, EMPTY_CODE_HASH, EMPTY_ROOT_HASH, H256, U256 as TdU256,
    keccak::keccak256_x8,
};

/// Convert `tempodb_primitives::U256` (big-endian 32 bytes) to `alloy_primitives::U256`.
#[inline]
pub fn td_u256_to_alloy(v: TdU256) -> U256 {
    U256::from_be_bytes(v.0)
}

/// Convert `alloy_primitives::U256` to `tempodb_primitives::U256`.
#[inline]
pub fn alloy_u256_to_td(v: U256) -> TdU256 {
    TdU256(v.to_be_bytes::<32>())
}

/// Convert `evmdb_radix::AccountWithRoot` to `reth_primitives_traits::Account`.
#[inline]
pub fn radix_account_to_reth(a: &AccountWithRoot) -> RethAccount {
    let bytecode_hash = if a.code_hash == EMPTY_CODE_HASH || a.code_hash.is_zero() {
        None
    } else {
        Some(B256::from(a.code_hash.0))
    };
    RethAccount {
        nonce: a.nonce,
        balance: td_u256_to_alloy(a.balance),
        bytecode_hash,
        ..Default::default()
    }
}

/// Convert `reth_primitives_traits::Account` + storage root to `evmdb_radix::AccountWithRoot`.
#[inline]
pub fn reth_account_to_radix(a: &RethAccount, storage_root: H256) -> AccountWithRoot {
    let code_hash = a
        .bytecode_hash
        .map(|h| H256(h.0))
        .unwrap_or(EMPTY_CODE_HASH);
    AccountWithRoot {
        nonce: a.nonce,
        balance: alloy_u256_to_td(a.balance),
        code_hash,
        storage_root,
    }
}

/// Convert `evmdb_radix::AccountWithRoot` directly to `evm2::AccountInfo`.
#[inline]
pub fn radix_account_to_evm2(a: &AccountWithRoot, code: Option<Evm2Bytecode>) -> AccountInfo {
    let code_hash = if a.code_hash.is_zero() {
        B256::from(EMPTY_CODE_HASH.0)
    } else {
        B256::from(a.code_hash.0)
    };
    AccountInfo::new(td_u256_to_alloy(a.balance), a.nonce, code_hash, code)
}

/// Statistics returned by `EvmdbRadixStateView::prefetch_state_keys`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadixPrefetchReport {
    pub requested_accounts: usize,
    pub requested_storage: usize,
    pub fetched_accounts: usize,
    pub fetched_storage: usize,
    pub reveal_hints_collected: usize,
    pub bytecodes_loaded: usize,
}

/// Standalone read-only lookahead prefetch batch produced by
/// [`EvmdbRadixStateView::prefetch_cold_batch_standalone`] and merged into an
/// [`EvmdbRadixStateView`] via [`EvmdbRadixStateView::merge_prefetched_cold_batch`].
#[derive(Clone, Debug, Default)]
pub struct PrefetchedColdBatch {
    /// Prefetched plain accounts keyed by address.
    pub accounts: Vec<(Address, Option<AccountWithRoot>)>,
    /// Prefetched contract bytecodes keyed by code hash.
    pub bytecodes: Vec<(B256, RethBytecode)>,
    /// Prefetched plain storage entries partitioned across 256 lock-free shard buckets.
    pub storage_shards: Vec<Vec<((Address, B256), U256)>>,
    /// Newly computed `Address -> keccak256(Address)` hashes to merge into `addr_hash_cache`.
    pub addr_hashes: Vec<(Address, H256)>,
    /// Prefetch counters for this batch.
    pub report: RadixPrefetchReport,
}

/// Pre-hashed flat direct trie mutation batch produced by
/// [`EvmdbRadixStateView::commit_direct_diff`],
/// [`EvmdbRadixStateView::commit_bundle_state_direct_batch`], or
/// [`EvmdbRadixStateView::build_direct_trie_batch_from_bundle`] and consumed by
/// [`TempoDbBoundedTrie::apply_prehashed_direct_delta`] or
/// [`TempoDbBoundedTrie::preview_prehashed_direct_root`] with zero `HashedPostState`,
/// `HashedStateDelta`, or SipHash `std::collections::HashMap` allocations.
#[derive(Clone, Debug, Default)]
pub struct DirectHashedTrieBatch {
    /// Hashed account updates (`Some(acc)` upserts; `None` deletes the account leaf).
    pub accounts: Vec<(H256, Option<TempoPrimitivesAccount>)>,
    /// Hashed addresses of selfdestructed accounts whose storage tries must be wiped first.
    pub destroyed: Vec<H256>,
    /// Flat pre-hashed storage slot updates grouped by hashed account address (`TdU256::ZERO` deletes).
    pub storage: Vec<(H256, Vec<(H256, TdU256)>)>,
}

/// Convert `evm2::evm::AccountInfo` directly to both `AccountWithRoot` (for `EvmdbRadixStore`)
/// and `tempodb_primitives::Account` (for `EvmdbTrie`), normalizing zero/empty code hashes to
/// `EMPTY_CODE_HASH`.
#[inline]
fn evm2_account_to_radix_and_trie(
    info: &AccountInfo,
) -> (AccountWithRoot, TempoPrimitivesAccount) {
    let code_hash = if info.code_hash.is_zero() || info.code_hash.0 == EMPTY_CODE_HASH.0 {
        EMPTY_CODE_HASH
    } else {
        H256(info.code_hash.0)
    };
    let balance = alloy_u256_to_td(info.balance);
    let radix_acc = AccountWithRoot {
        nonce: info.nonce,
        balance,
        code_hash,
        storage_root: EMPTY_ROOT_HASH,
    };
    let trie_acc = TempoPrimitivesAccount {
        nonce: info.nonce,
        balance,
        storage_root: EMPTY_ROOT_HASH,
        code_hash,
    };
    (radix_acc, trie_acc)
}

/// Error returned by `EvmdbRadixStateView` when implementing `evm2::evm::DatabaseRef`.
#[derive(Debug)]
pub struct RadixViewError(pub String);

impl std::fmt::Display for RadixViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RadixViewError {}

/// Number of lock-free read-mostly plain-storage shards in [`EvmdbRadixStateView`].
pub(crate) const PLAIN_STORAGE_SHARDS: usize = 256;

/// Fast uniform shard index (`0..PLAIN_STORAGE_SHARDS`) for `(Address, B256)` storage keys.
///
/// Combines address tail bytes with slot low/high bytes so both keccak mapping slots and
/// sequential low-numbered slots across contracts distribute evenly across all 256 shards.
#[inline(always)]
fn storage_shard(addr: &Address, slot: &B256) -> usize {
    let a = addr.0.0;
    let s = slot.0;
    (a[19] ^ a[18].rotate_left(3) ^ s[31] ^ s[30].rotate_left(5) ^ s[0]) as usize
}

#[inline]
fn make_plain_storage_shards() -> Box<[HashMap<(Address, B256), U256>]> {
    (0..PLAIN_STORAGE_SHARDS)
        .map(|_| HashMap::default())
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

/// Partitions storage keys from `hints` and `extra_storage` across bounded rayon chunks into
/// 256 lazy shard buckets, returning `(worker_buckets, requested_storage)`.
fn collect_hint_storage_buckets(
    hints: &[evm2::parallel::TxAccessHint],
    extra_storage: &[evm2::StorageKey],
) -> (Vec<Vec<Vec<(Address, B256)>>>, usize) {
    if hints.is_empty() && extra_storage.is_empty() {
        return (Vec::new(), 0);
    }
    let mut requested_storage = 0usize;
    let max_chunks = rayon::current_num_threads().clamp(1, 16);
    let mut worker_buckets: Vec<Vec<Vec<(Address, B256)>>> =
        if hints.len() >= 128 && max_chunks > 1 {
            let num_chunks = max_chunks.min(hints.len().div_ceil(64)).max(1);
            let chunk_size = hints.len().div_ceil(num_chunks);
            let wbs: Vec<(Vec<Vec<(Address, B256)>>, usize)> = hints
                .par_chunks(chunk_size)
                .map(|chunk| {
                    let mut buckets: Vec<Vec<(Address, B256)>> =
                        vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                    let mut count = 0usize;
                    for hint in chunk {
                        for sk in hint.read_storage.iter().chain(hint.write_storage.iter()) {
                            let addr = sk.address();
                            let slot = B256::from(sk.key().to_be_bytes::<32>());
                            buckets[storage_shard(&addr, &slot)].push((addr, slot));
                            count += 1;
                        }
                    }
                    (buckets, count)
                })
                .collect();
            let mut out = Vec::with_capacity(wbs.len() + usize::from(!extra_storage.is_empty()));
            for (buckets, count) in wbs {
                requested_storage += count;
                out.push(buckets);
            }
            out
        } else if !hints.is_empty() {
            let mut buckets: Vec<Vec<(Address, B256)>> = vec![Vec::new(); PLAIN_STORAGE_SHARDS];
            let mut count = 0usize;
            for hint in hints {
                for sk in hint.read_storage.iter().chain(hint.write_storage.iter()) {
                    let addr = sk.address();
                    let slot = B256::from(sk.key().to_be_bytes::<32>());
                    buckets[storage_shard(&addr, &slot)].push((addr, slot));
                    count += 1;
                }
            }
            requested_storage += count;
            vec![buckets]
        } else {
            Vec::new()
        };

    if !extra_storage.is_empty() {
        requested_storage += extra_storage.len();
        if extra_storage.len() >= 1024 && max_chunks > 1 {
            let num_chunks = max_chunks.min(extra_storage.len().div_ceil(256)).max(1);
            let chunk_size = extra_storage.len().div_ceil(num_chunks);
            let extra_wbs: Vec<Vec<Vec<(Address, B256)>>> = extra_storage
                .par_chunks(chunk_size)
                .map(|chunk| {
                    let mut buckets: Vec<Vec<(Address, B256)>> =
                        vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                    for sk in chunk {
                        let addr = sk.address();
                        let slot = B256::from(sk.key().to_be_bytes::<32>());
                        buckets[storage_shard(&addr, &slot)].push((addr, slot));
                    }
                    buckets
                })
                .collect();
            worker_buckets.extend(extra_wbs);
        } else {
            if worker_buckets.is_empty() {
                worker_buckets.push(vec![Vec::new(); PLAIN_STORAGE_SHARDS]);
            }
            let target = &mut worker_buckets[0];
            for sk in extra_storage {
                let addr = sk.address();
                let slot = B256::from(sk.key().to_be_bytes::<32>());
                target[storage_shard(&addr, &slot)].push((addr, slot));
            }
        }
    }

    (worker_buckets, requested_storage)
}

/// Hash 32-byte plain storage slots using 8-wide AVX-512F / AVX2 `keccak256_x8` in chunks of 8,
/// falling back to scalar `keccak256` for the trailing remainder (`< 8` slots).
#[inline]
fn hash_slots_x8(slots: &[B256]) -> Vec<H256> {
    let mut out = Vec::with_capacity(slots.len());
    let mut chunks = slots.chunks_exact(8);
    for chunk in &mut chunks {
        let hashes = keccak256_x8([
            chunk[0].as_slice(),
            chunk[1].as_slice(),
            chunk[2].as_slice(),
            chunk[3].as_slice(),
            chunk[4].as_slice(),
            chunk[5].as_slice(),
            chunk[6].as_slice(),
            chunk[7].as_slice(),
        ]);
        out.extend_from_slice(&hashes);
    }
    for slot in chunks.remainder() {
        out.push(H256(keccak256(slot.as_slice()).0));
    }
    out
}

/// Hash 32-byte plain storage slots using 8-wide AVX-512F / AVX2 `keccak256_x8` in chunks of 8,
/// writing each hashed slot directly into `out[i].0` with zero intermediate `Vec` allocation.
#[inline]
fn hash_slots_x8_into(slots: &[B256], out: &mut [(H256, TdU256)]) {
    debug_assert_eq!(slots.len(), out.len());
    let mut slot_chunks = slots.chunks_exact(8);
    let mut out_chunks = out.chunks_exact_mut(8);
    for (sc, oc) in (&mut slot_chunks).zip(&mut out_chunks) {
        let hashes = keccak256_x8([
            sc[0].as_slice(),
            sc[1].as_slice(),
            sc[2].as_slice(),
            sc[3].as_slice(),
            sc[4].as_slice(),
            sc[5].as_slice(),
            sc[6].as_slice(),
            sc[7].as_slice(),
        ]);
        for (dst, hash) in oc.iter_mut().zip(hashes) {
            dst.0 = hash;
        }
    }
    for (slot, dst) in slot_chunks
        .remainder()
        .iter()
        .zip(out_chunks.into_remainder().iter_mut())
    {
        dst.0 = H256(keccak256(slot.as_slice()).0);
    }
}

/// Swappable in-memory state cache owned by [`EvmdbRadixStateView`] and shared temporarily
/// with [`crate::AsyncEvmdbBatcher`] during cooperative fiber prewarming.
#[derive(Clone, Debug)]
pub struct RadixRamCaches {
    pub block_hashes: HashMap<u64, B256>,
    pub prefetched_accounts: HashMap<H256, Option<AccountWithRoot>>,
    pub prefetched_storage: HashMap<(H256, H256), U256>,
    pub plain_accounts: HashMap<Address, Option<AccountWithRoot>>,
    pub plain_storage_shards: Box<[HashMap<(Address, B256), U256>]>,
    pub bytecodes: HashMap<B256, RethBytecode>,
    pub reveal_hints: Vec<(H256, PageRevealHint)>,
}

impl Default for RadixRamCaches {
    fn default() -> Self {
        Self {
            block_hashes: HashMap::default(),
            prefetched_accounts: HashMap::default(),
            prefetched_storage: HashMap::default(),
            plain_accounts: HashMap::default(),
            plain_storage_shards: make_plain_storage_shards(),
            bytecodes: HashMap::default(),
            reveal_hints: Vec::new(),
        }
    }
}

impl RadixRamCaches {
    #[inline]
    pub fn get_cached_account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let acct_opt = self.plain_accounts.get(address).copied()?;
        Some(acct_opt.map(|acct| {
            let code = if !acct.code_hash.is_zero() && acct.code_hash != EMPTY_CODE_HASH {
                let ch = B256::from(acct.code_hash.0);
                self.bytecodes.get(&ch).map(|c| c.0.clone())
            } else {
                None
            };
            radix_account_to_evm2(&acct, code)
        }))
    }

    #[inline]
    pub fn get_cached_storage(&self, address: &Address, key: &Word) -> Option<Word> {
        if self.plain_storage_shards.is_empty() {
            return None;
        }
        let slot = B256::from(key.to_be_bytes::<32>());
        let shard = storage_shard(address, &slot);
        self.plain_storage_shards[shard]
            .get(&(*address, slot))
            .copied()
    }

    #[inline]
    pub fn get_cached_code(&self, code_hash: &B256) -> Option<Evm2Bytecode> {
        if *code_hash == B256::from(EMPTY_CODE_HASH.0) || code_hash.is_zero() {
            return Some(Evm2Bytecode::default());
        }
        self.bytecodes.get(code_hash).map(|c| c.0.clone())
    }

    #[inline]
    pub fn get_cached_block_hash(&self, number: u64) -> Option<B256> {
        self.block_hashes.get(&number).copied()
    }
}

const MISS_CACHE_SHARDS: usize = 64;

#[derive(Debug, Default)]
struct MissCacheShard {
    accounts: HashMap<Address, Option<AccountWithRoot>>,
    storage: HashMap<(Address, B256), U256>,
    bytecodes: HashMap<B256, RethBytecode>,
}

#[derive(Debug)]
struct ShardedMissCache {
    shards: Box<[RwLock<MissCacheShard>]>,
    has_entries: AtomicBool,
    miss_keys: AtomicU64,
}

impl Default for ShardedMissCache {
    fn default() -> Self {
        Self {
            shards: (0..MISS_CACHE_SHARDS)
                .map(|_| RwLock::new(MissCacheShard::default()))
                .collect(),
            has_entries: AtomicBool::new(false),
            miss_keys: AtomicU64::new(0),
        }
    }
}

impl ShardedMissCache {
    #[inline]
    fn acct_shard(addr: &Address) -> usize {
        (addr.as_slice()[19] as usize) & (MISS_CACHE_SHARDS - 1)
    }

    #[inline]
    fn stor_shard(addr: &Address, slot: &B256) -> usize {
        ((addr.as_slice()[19] ^ slot.as_slice()[31] ^ slot.as_slice()[0]) as usize)
            & (MISS_CACHE_SHARDS - 1)
    }

    #[inline]
    fn code_shard(hash: &B256) -> usize {
        (hash.as_slice()[0] as usize) & (MISS_CACHE_SHARDS - 1)
    }

    fn clear(&self) {
        if self.has_entries.swap(false, Ordering::AcqRel) {
            for shard in self.shards.iter() {
                let mut g = shard.write();
                g.accounts.clear();
                g.storage.clear();
                g.bytecodes.clear();
            }
        }
    }
}

/// Zero-alloc direct bypass state view over `evmdb-radix::EvmdbRadixStore`.
///
/// Directly implements `evm2::evm::DatabaseRef` AND Reth's `StateProvider` without touching
/// `DbTx`, `DbDupCursorRO`, Reth `Encode`/`Decompress`, or duplicate `Plain*`/`Hashed*` tables.
#[derive(Clone, Debug)]
pub struct EvmdbRadixStateView {
    radix: Arc<EvmdbRadixStore>,
    meta_store: Option<Arc<EvmdbDiskStore>>,
    block_hashes: HashMap<u64, B256>,
    /// Prewarmed hashed account cache (`hashed_addr -> Option<AccountWithRoot>`).
    prefetched_accounts: HashMap<H256, Option<AccountWithRoot>>,
    /// Prewarmed hashed storage cache (`(hashed_addr, hashed_slot) -> U256`).
    prefetched_storage: HashMap<(H256, H256), U256>,
    /// Prewarmed plain-key fast lookup maps (avoids re-hashing on hot execution reads!).
    plain_accounts: HashMap<Address, Option<AccountWithRoot>>,
    /// 256-shard lock-free read-mostly plain storage cache: parallel `par_iter_mut()` inserts
    /// during prefetch/commit with ZERO locks, and lock-free/atomic-free reads during Block-STM!
    plain_storage_shards: Box<[HashMap<(Address, B256), U256>]>,
    /// Persistent `Address -> keccak256(Address)` cache avoiding repeated Keccak-256 hashing of
    /// hot contracts and sender addresses across blocks.
    addr_hash_cache: HashMap<Address, H256>,
    /// Decoded bytecode cache keyed by `code_hash`.
    bytecodes: HashMap<B256, RethBytecode>,
    /// Co-located Merkle `PageRevealHint`s captured from the EXACT SAME 4 KiB NVMe page reads!
    reveal_hints: Vec<(H256, PageRevealHint)>,
    /// Block-local 64-way sharded miss cache consulted ONLY on unpredicted misses during parallel
    /// execution (zero overhead on the 95%+ prefetched hit path; cleared on `clear_block_prefetch`).
    miss_cache: Arc<ShardedMissCache>,
}

impl EvmdbRadixStateView {
    /// Create a fresh bypass state view over `radix` with optional `EvmdbDiskStore` for
    /// historical `CanonicalHeaders` (`BLOCKHASH`) fallback.
    pub fn new(radix: Arc<EvmdbRadixStore>, meta_store: Option<Arc<EvmdbDiskStore>>) -> Self {
        Self {
            radix,
            meta_store,
            block_hashes: HashMap::default(),
            prefetched_accounts: HashMap::default(),
            prefetched_storage: HashMap::default(),
            plain_accounts: HashMap::default(),
            plain_storage_shards: make_plain_storage_shards(),
            addr_hash_cache: HashMap::default(),
            bytecodes: HashMap::default(),
            reveal_hints: Vec::new(),
            miss_cache: Arc::new(ShardedMissCache::default()),
        }
    }

    #[inline]
    fn get_plain_storage(&self, addr: &Address, slot: &B256) -> Option<U256> {
        let s = storage_shard(addr, slot);
        self.plain_storage_shards[s].get(&(*addr, *slot)).copied()
    }

    #[inline]
    fn contains_plain_storage(&self, addr: &Address, slot: &B256) -> bool {
        let s = storage_shard(addr, slot);
        self.plain_storage_shards[s].contains_key(&(*addr, *slot))
    }

    #[inline]
    fn insert_plain_storage(&mut self, addr: Address, slot: B256, val: U256) {
        let s = storage_shard(&addr, &slot);
        self.plain_storage_shards[s].insert((addr, slot), val);
    }

    #[inline]
    fn hash_address_cached(&mut self, addr: Address) -> H256 {
        *self
            .addr_hash_cache
            .entry(addr)
            .or_insert_with(|| hash_address(&tempodb_primitives::Address(addr.0.0)))
    }

    /// Number of unique unpredicted state keys that missed the Stage-1 prefetch cache and fell
    /// through to parallel per-worker `io_uring` reads since the last reset.
    #[inline]
    pub fn miss_keys(&self) -> u64 {
        self.miss_cache.miss_keys.load(Ordering::Relaxed)
    }

    /// Resets the unpredicted miss-key counter.
    #[inline]
    pub fn reset_miss_keys(&self) {
        self.miss_cache.miss_keys.store(0, Ordering::Relaxed);
    }

    /// Reference to the underlying `EvmdbRadixStore`.
    #[inline]
    pub fn radix(&self) -> &Arc<EvmdbRadixStore> {
        &self.radix
    }

    /// Register a known canonical block hash (avoids metadata disk lookup for `BLOCKHASH`).
    #[inline]
    pub fn insert_block_hash(&mut self, number: u64, hash: B256) {
        self.block_hashes.insert(number, hash);
    }

    /// Clear per-block prefetched caches & reveal hints while keeping known block hashes,
    /// bytecodes, and persistent `addr_hash_cache`.
    pub fn clear_block_prefetch(&mut self) {
        self.prefetched_accounts.clear();
        self.prefetched_storage.clear();
        self.plain_accounts.clear();
        for shard in self.plain_storage_shards.iter_mut() {
            shard.clear();
        }
        self.reveal_hints.clear();
        self.miss_cache.clear();
    }

    /// Clear EVERYTHING including bytecodes and `addr_hash_cache` (used before strictly cold-disk
    /// benchmark runs).
    pub fn clear_all_caches(&mut self) {
        self.clear_block_prefetch();
        self.bytecodes.clear();
        self.addr_hash_cache.clear();
    }

    /// Collected co-located Merkle `PageRevealHint`s returned during batched state prefetches.
    #[inline]
    pub fn reveal_hints(&self) -> &[(H256, PageRevealHint)] {
        &self.reveal_hints
    }

    /// Drain collected co-located Merkle `PageRevealHint`s.
    #[inline]
    pub fn drain_reveal_hints(&mut self) -> Vec<(H256, PageRevealHint)> {
        std::mem::take(&mut self.reveal_hints)
    }

    /// Pre-load a bytecode into the local cache.
    #[inline]
    pub fn cache_bytecode(&mut self, hash: B256, code: RethBytecode) {
        self.bytecodes.insert(hash, code);
    }

    /// Moves RAM caches out in O(1) for temporary shared access during async fiber batching.
    pub fn take_ram_caches(&mut self) -> RadixRamCaches {
        RadixRamCaches {
            block_hashes: std::mem::take(&mut self.block_hashes),
            prefetched_accounts: std::mem::take(&mut self.prefetched_accounts),
            prefetched_storage: std::mem::take(&mut self.prefetched_storage),
            plain_accounts: std::mem::take(&mut self.plain_accounts),
            plain_storage_shards: std::mem::replace(
                &mut self.plain_storage_shards,
                make_plain_storage_shards(),
            ),
            bytecodes: std::mem::take(&mut self.bytecodes),
            reveal_hints: std::mem::take(&mut self.reveal_hints),
        }
    }

    /// Restores RAM caches moved out via [`Self::take_ram_caches`] in O(1).
    pub fn restore_ram_caches(&mut self, caches: RadixRamCaches) {
        self.block_hashes = caches.block_hashes;
        self.prefetched_accounts = caches.prefetched_accounts;
        self.prefetched_storage = caches.prefetched_storage;
        self.plain_accounts = caches.plain_accounts;
        self.plain_storage_shards = if caches.plain_storage_shards.len() == PLAIN_STORAGE_SHARDS {
            caches.plain_storage_shards
        } else {
            make_plain_storage_shards()
        };
        self.bytecodes = caches.bytecodes;
        self.reveal_hints = caches.reveal_hints;
    }

    /// Internal helper: hashes `acct_plain` using persistent `addr_hash_cache` (parallel when
    /// large), fetches via ONE `get_batch_accounts_with_hints` call, populates `plain_accounts`,
    /// loads missing bytecodes, and optionally records co-located `PageRevealHint`s.
    fn fetch_missing_accounts(
        &mut self,
        acct_plain: Vec<Address>,
        collect_hints: bool,
        report: &mut RadixPrefetchReport,
    ) -> eyre::Result<()> {
        if acct_plain.is_empty() {
            return Ok(());
        }
        let acct_hashed: Vec<H256> = if acct_plain.len() >= 64 {
            let addr_cache = &self.addr_hash_cache;
            let computed: Vec<(H256, bool)> = acct_plain
                .par_iter()
                .map(|&addr| match addr_cache.get(&addr) {
                    Some(&h) => (h, false),
                    None => (hash_address(&tempodb_primitives::Address(addr.0.0)), true),
                })
                .collect();
            let mut hashes = Vec::with_capacity(computed.len());
            for (&addr, (ha, is_new)) in acct_plain.iter().zip(computed) {
                if is_new {
                    self.addr_hash_cache.insert(addr, ha);
                }
                hashes.push(ha);
            }
            hashes
        } else {
            acct_plain
                .iter()
                .map(|&addr| self.hash_address_cached(addr))
                .collect()
        };

        let fetched = self
            .radix
            .get_batch_accounts_with_hints(&acct_hashed)
            .map_err(|e| eyre::eyre!("radix get_batch_accounts_with_hints failed: {e}"))?;
        report.fetched_accounts += fetched.len();
        self.plain_accounts.reserve(fetched.len());
        for ((addr, ha), (acct_opt, hint_opt)) in
            acct_plain.into_iter().zip(acct_hashed).zip(fetched)
        {
            if let Some(ref acct) = acct_opt
                && !acct.code_hash.is_zero()
                && acct.code_hash != EMPTY_CODE_HASH
            {
                let ch = B256::from(acct.code_hash.0);
                if !self.bytecodes.contains_key(&ch)
                    && let Ok(Some(raw)) = self.radix.get_code(&acct.code_hash)
                {
                    self.bytecodes
                        .insert(ch, RethBytecode::new_raw(Bytes::from(raw)));
                    report.bytecodes_loaded += 1;
                }
            }
            self.plain_accounts.insert(addr, acct_opt);
            if collect_hints && let Some(hint) = hint_opt {
                self.reveal_hints.push((ha, hint));
                report.reveal_hints_collected += 1;
            }
        }
        Ok(())
    }

    /// Internal helper: merges worker-local 256-shard storage candidate buckets in parallel across
    /// all 256 shards, dedupes against `plain_storage_shards`, hashes slots in parallel via 8-wide
    /// AVX-512F `keccak256_x8` using persistent `addr_hash_cache`, issues ONE partition-routed
    /// multi-core `io_uring` `get_batch_storage_partitioned` call, and scatters results back into
    /// all 256 shards in parallel with ZERO locks and ZERO clones.
    fn prefetch_storage_buckets_parallel(
        &mut self,
        worker_buckets: Vec<Vec<Vec<(Address, B256)>>>,
        dedupe_within_shard: bool,
        collect_hints: bool,
        report: &mut RadixPrefetchReport,
    ) -> eyre::Result<()> {
        let addr_cache = &self.addr_hash_cache;
        let per_shard: Vec<(
            Vec<(Address, B256)>,
            Vec<(H256, H256)>,
            HashMap<Address, H256>,
        )> = self
            .plain_storage_shards
            .par_iter()
            .enumerate()
            .map(|(s, shard_map)| {
                let total: usize = worker_buckets.iter().map(|wb| wb[s].len()).sum();
                if total == 0 {
                    return (Vec::new(), Vec::new(), HashMap::default());
                }
                let shard_has_entries = !shard_map.is_empty();
                let mut seen: HashSet<(Address, B256)> = if dedupe_within_shard {
                    HashSet::with_capacity_and_hasher(total, Default::default())
                } else {
                    HashSet::default()
                };
                let mut plain = Vec::with_capacity(total);
                let mut slots_to_hash = Vec::with_capacity(total);
                let mut hashed_addrs = Vec::with_capacity(total);
                let mut local_addr_hashes: HashMap<Address, H256> = HashMap::default();
                for wb in &worker_buckets {
                    for &(addr, slot) in &wb[s] {
                        if shard_has_entries && shard_map.contains_key(&(addr, slot)) {
                            continue;
                        }
                        if dedupe_within_shard && !seen.insert((addr, slot)) {
                            continue;
                        }
                        let ha = match addr_cache.get(&addr) {
                            Some(&h) => h,
                            None => *local_addr_hashes.entry(addr).or_insert_with(|| {
                                hash_address(&tempodb_primitives::Address(addr.0.0))
                            }),
                        };
                        plain.push((addr, slot));
                        slots_to_hash.push(slot);
                        hashed_addrs.push(ha);
                    }
                }
                if plain.is_empty() {
                    return (Vec::new(), Vec::new(), local_addr_hashes);
                }
                let hashed_slots = hash_slots_x8(&slots_to_hash);
                let hashed: Vec<(H256, H256)> =
                    hashed_addrs.into_iter().zip(hashed_slots).collect();
                (plain, hashed, local_addr_hashes)
            })
            .collect();

        let mut shard_plain: Vec<Vec<(Address, B256)>> =
            Vec::with_capacity(PLAIN_STORAGE_SHARDS);
        let mut shard_ranges: [(usize, usize); PLAIN_STORAGE_SHARDS] =
            [(0, 0); PLAIN_STORAGE_SHARDS];
        let mut total_missing = 0usize;
        for (s, (_, hashed, local_addrs)) in per_shard.iter().enumerate() {
            if !local_addrs.is_empty() {
                self.addr_hash_cache
                    .extend(local_addrs.iter().map(|(&a, &h)| (a, h)));
            }
            let len = hashed.len();
            shard_ranges[s] = (total_missing, total_missing + len);
            total_missing += len;
        }
        if total_missing == 0 {
            return Ok(());
        }

        let mut hashed_keys: Vec<(H256, H256)> = Vec::with_capacity(total_missing);
        for (plain, hashed, _) in per_shard {
            shard_plain.push(plain);
            hashed_keys.extend_from_slice(&hashed);
        }

        let (values, hints) = self
            .radix
            .get_batch_storage_partitioned(&hashed_keys, collect_hints)
            .map_err(|e| eyre::eyre!("radix get_batch_storage_partitioned failed: {e}"))?;
        if values.len() != total_missing {
            return Err(eyre::eyre!(
                "radix get_batch_storage_partitioned returned {} results for {} keys",
                values.len(),
                total_missing
            ));
        }
        report.fetched_storage += values.len();

        // Scatter fetched values across all 256 plain-storage shards in parallel with ZERO locks.
        let values_slice = values.as_slice();
        self.plain_storage_shards
            .par_iter_mut()
            .zip(shard_plain.into_par_iter())
            .enumerate()
            .for_each(|(s, (shard_map, plain_keys))| {
                if plain_keys.is_empty() {
                    return;
                }
                let (start, end) = shard_ranges[s];
                let fetched_slice = &values_slice[start..end];
                shard_map.reserve(plain_keys.len());
                for (plain_key, &val_opt) in plain_keys.into_iter().zip(fetched_slice.iter()) {
                    let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
                    shard_map.insert(plain_key, val);
                }
            });

        if !hints.is_empty() {
            report.reveal_hints_collected += hints.len();
            if self.reveal_hints.is_empty() {
                self.reveal_hints = hints;
            } else {
                self.reveal_hints.extend(hints);
            }
        }
        Ok(())
    }

    /// High-performance parallel prefetch directly from augmented [`evm2::parallel::TxAccessHint`]s
    /// plus extra block-level accounts/storage, WITHOUT requiring a globally-sorted `PrefetchPlan`.
    ///
    /// - Step 1 (accounts): collects unique missing accounts from `hints` + `extra_accounts`,
    ///   hashes via persistent `addr_hash_cache`, issues ONE `get_batch_accounts_with_hints`
    ///   call, populates `plain_accounts`, and loads any missing bytecodes.
    /// - Step 2 (storage, 100% parallel across cores): partitions candidate storage keys into 256
    ///   shard buckets across bounded rayon chunks, dedupes against `plain_storage_shards` and
    ///   hashes in parallel via 8-wide `keccak256_x8`, issues ONE partition-routed multi-core
    ///   `io_uring` `get_batch_storage_partitioned` call (collecting deduplicated page reveal
    ///   hints), and scatters results back into `plain_storage_shards` in parallel with ZERO locks.
    pub fn prefetch_hints_parallel(
        &mut self,
        hints: &[evm2::parallel::TxAccessHint],
        extra_accounts: &[Address],
        extra_storage: &[evm2::StorageKey],
    ) -> eyre::Result<RadixPrefetchReport> {
        self.prefetch_hints_parallel_inner(hints, extra_accounts, extra_storage, true)
    }

    /// Same as [`Self::prefetch_hints_parallel`], but passes `collect_hints = false` to
    /// `get_batch_storage_partitioned` so `extract_reveal_hint` is skipped completely when
    /// `EvmdbTrie` is already warm.
    pub fn prefetch_hints_parallel_no_hints(
        &mut self,
        hints: &[evm2::parallel::TxAccessHint],
        extra_accounts: &[Address],
        extra_storage: &[evm2::StorageKey],
    ) -> eyre::Result<RadixPrefetchReport> {
        self.prefetch_hints_parallel_inner(hints, extra_accounts, extra_storage, false)
    }

    fn prefetch_hints_parallel_inner(
        &mut self,
        hints: &[evm2::parallel::TxAccessHint],
        extra_accounts: &[Address],
        extra_storage: &[evm2::StorageKey],
        collect_hints: bool,
    ) -> eyre::Result<RadixPrefetchReport> {
        let mut report = RadixPrefetchReport::default();

        // Step 1: Collect unique missing accounts from hints + extra_accounts.
        let mut seen_accts: HashSet<Address> = HashSet::default();
        let mut acct_plain: Vec<Address> = Vec::new();
        for hint in hints {
            report.requested_accounts += hint.read_accounts.len() + hint.write_accounts.len();
            for &addr in hint.read_accounts.iter().chain(hint.write_accounts.iter()) {
                if !self.plain_accounts.contains_key(&addr) && seen_accts.insert(addr) {
                    acct_plain.push(addr);
                }
            }
        }
        report.requested_accounts += extra_accounts.len();
        for &addr in extra_accounts {
            if !self.plain_accounts.contains_key(&addr) && seen_accts.insert(addr) {
                acct_plain.push(addr);
            }
        }
        self.fetch_missing_accounts(acct_plain, collect_hints, &mut report)?;

        // Step 2: Partition storage keys across bounded rayon chunks (<= 16) into 256 lazy shard
        // buckets (empty inner Vecs never allocate until pushed), dedupe & hash per shard via
        // 8-wide keccak256_x8, fetch via ONE partitioned io_uring call, and scatter-insert.
        let (worker_buckets, requested_storage) =
            collect_hint_storage_buckets(hints, extra_storage);
        report.requested_storage += requested_storage;
        if requested_storage > 0 {
            self.prefetch_storage_buckets_parallel(
                worker_buckets,
                true,
                collect_hints,
                &mut report,
            )?;
        }

        Ok(report)
    }

    /// Snapshots currently cached account addresses (`plain_accounts` keys) and known
    /// `Address -> keccak256(Address)` hashes (`addr_hash_cache`) for lock-free background
    /// Stage-0 lookahead prefetching via [`Self::prefetch_cold_batch_standalone`].
    pub fn snapshot_known_accounts_and_hashes(&self) -> (HashSet<Address>, HashMap<Address, H256>) {
        let mut skip_accounts =
            HashSet::with_capacity_and_hasher(self.plain_accounts.len(), Default::default());
        skip_accounts.extend(self.plain_accounts.keys().copied());
        (skip_accounts, self.addr_hash_cache.clone())
    }

    /// Lock-free, 100% read-only lookahead prefetch against `&EvmdbRadixStore` suitable for
    /// running on a background Stage-0 thread concurrently with Block N execution.
    ///
    /// - Accounts: collects unique accounts from `hints` and `extra_accounts` not present in
    ///   `skip_accounts`, hashes via `known_addr_hashes` (falling back to `hash_address`),
    ///   fetches via `get_batch_accounts_with_hints`, and loads any non-empty bytecodes via
    ///   `get_code`.
    /// - Storage: partitions storage keys from `hints` and `extra_storage` across rayon workers
    ///   into 256 shard buckets via `storage_shard`, dedupes and hashes slots per shard in
    ///   parallel via 8-wide `keccak256_x8`, fetches via `get_batch_storage_partitioned` with
    ///   `collect_hints = false`, and packs results into 256 shard `Vec`s.
    pub fn prefetch_cold_batch_standalone(
        radix: &EvmdbRadixStore,
        hints: &[evm2::parallel::TxAccessHint],
        extra_accounts: &[Address],
        extra_storage: &[evm2::StorageKey],
        skip_accounts: &HashSet<Address>,
        known_addr_hashes: &HashMap<Address, H256>,
    ) -> eyre::Result<PrefetchedColdBatch> {
        let mut report = RadixPrefetchReport::default();
        let mut accounts_out: Vec<(Address, Option<AccountWithRoot>)> = Vec::new();
        let mut bytecodes_out: Vec<(B256, RethBytecode)> = Vec::new();
        let mut new_addr_hashes_map: HashMap<Address, H256> = HashMap::default();

        // Step 1: Collect unique accounts from hints + extra_accounts not in skip_accounts.
        let mut seen_accts: HashSet<Address> = HashSet::default();
        let mut acct_plain: Vec<Address> = Vec::new();
        for hint in hints {
            report.requested_accounts += hint.read_accounts.len() + hint.write_accounts.len();
            for &addr in hint.read_accounts.iter().chain(hint.write_accounts.iter()) {
                if !skip_accounts.contains(&addr) && seen_accts.insert(addr) {
                    acct_plain.push(addr);
                }
            }
        }
        report.requested_accounts += extra_accounts.len();
        for &addr in extra_accounts {
            if !skip_accounts.contains(&addr) && seen_accts.insert(addr) {
                acct_plain.push(addr);
            }
        }

        if !acct_plain.is_empty() {
            let acct_hashed: Vec<H256> = if acct_plain.len() >= 64 {
                let computed: Vec<(H256, bool)> = acct_plain
                    .par_iter()
                    .map(|&addr| match known_addr_hashes.get(&addr) {
                        Some(&h) => (h, false),
                        None => (hash_address(&tempodb_primitives::Address(addr.0.0)), true),
                    })
                    .collect();
                let mut hashes = Vec::with_capacity(computed.len());
                for (&addr, (ha, is_new)) in acct_plain.iter().zip(computed) {
                    if is_new {
                        new_addr_hashes_map.insert(addr, ha);
                    }
                    hashes.push(ha);
                }
                hashes
            } else {
                acct_plain
                    .iter()
                    .map(|&addr| match known_addr_hashes.get(&addr) {
                        Some(&h) => h,
                        None => {
                            let h = hash_address(&tempodb_primitives::Address(addr.0.0));
                            new_addr_hashes_map.insert(addr, h);
                            h
                        }
                    })
                    .collect()
            };

            let fetched = radix
                .get_batch_accounts_with_hints(&acct_hashed)
                .map_err(|e| eyre::eyre!("radix get_batch_accounts_with_hints failed: {e}"))?;
            if fetched.len() != acct_plain.len() {
                return Err(eyre::eyre!(
                    "radix get_batch_accounts_with_hints returned {} results for {} keys",
                    fetched.len(),
                    acct_plain.len()
                ));
            }
            report.fetched_accounts += fetched.len();
            accounts_out.reserve(fetched.len());

            let mut seen_code_hashes: HashSet<B256> = HashSet::default();
            for (addr, (acct_opt, _hint_opt)) in acct_plain.into_iter().zip(fetched) {
                if let Some(ref acct) = acct_opt
                    && !acct.code_hash.is_zero()
                    && acct.code_hash != EMPTY_CODE_HASH
                {
                    let ch = B256::from(acct.code_hash.0);
                    if seen_code_hashes.insert(ch)
                        && let Ok(Some(raw)) = radix.get_code(&acct.code_hash)
                    {
                        bytecodes_out.push((ch, RethBytecode::new_raw(Bytes::from(raw))));
                        report.bytecodes_loaded += 1;
                    }
                }
                accounts_out.push((addr, acct_opt));
            }
        }

        // Step 2: Partition storage keys across rayon workers into 256 shard buckets, dedupe &
        // hash slots per shard in parallel via 8-wide keccak256_x8, fetch via ONE partitioned
        // io_uring call (collect_hints = false), and pack into 256 shard Vecs.
        let mut storage_shards: Vec<Vec<((Address, B256), U256)>> =
            vec![Vec::new(); PLAIN_STORAGE_SHARDS];
        let (worker_buckets, requested_storage) =
            collect_hint_storage_buckets(hints, extra_storage);
        report.requested_storage += requested_storage;

        if requested_storage > 0 {
            let new_addr_hashes_ref = &new_addr_hashes_map;
            let per_shard: Vec<(
                Vec<(Address, B256)>,
                Vec<(H256, H256)>,
                HashMap<Address, H256>,
            )> = (0..PLAIN_STORAGE_SHARDS)
                .into_par_iter()
                .map(|s| {
                    let total: usize = worker_buckets.iter().map(|wb| wb[s].len()).sum();
                    if total == 0 {
                        return (Vec::new(), Vec::new(), HashMap::default());
                    }
                    let mut seen: HashSet<(Address, B256)> =
                        HashSet::with_capacity_and_hasher(total, Default::default());
                    let mut plain = Vec::with_capacity(total);
                    let mut slots_to_hash = Vec::with_capacity(total);
                    let mut hashed_addrs = Vec::with_capacity(total);
                    let mut local_addr_hashes: HashMap<Address, H256> = HashMap::default();
                    for wb in &worker_buckets {
                        for &(addr, slot) in &wb[s] {
                            if !seen.insert((addr, slot)) {
                                continue;
                            }
                            let ha = if let Some(&h) = known_addr_hashes.get(&addr) {
                                h
                            } else if let Some(&h) = new_addr_hashes_ref.get(&addr) {
                                h
                            } else {
                                *local_addr_hashes.entry(addr).or_insert_with(|| {
                                    hash_address(&tempodb_primitives::Address(addr.0.0))
                                })
                            };
                            plain.push((addr, slot));
                            slots_to_hash.push(slot);
                            hashed_addrs.push(ha);
                        }
                    }
                    if plain.is_empty() {
                        return (Vec::new(), Vec::new(), local_addr_hashes);
                    }
                    let hashed_slots = hash_slots_x8(&slots_to_hash);
                    let hashed: Vec<(H256, H256)> =
                        hashed_addrs.into_iter().zip(hashed_slots).collect();
                    (plain, hashed, local_addr_hashes)
                })
                .collect();

            let mut shard_plain: Vec<Vec<(Address, B256)>> =
                Vec::with_capacity(PLAIN_STORAGE_SHARDS);
            let mut shard_ranges: [(usize, usize); PLAIN_STORAGE_SHARDS] =
                [(0, 0); PLAIN_STORAGE_SHARDS];
            let mut total_missing = 0usize;
            for (s, (_, hashed, local_addrs)) in per_shard.iter().enumerate() {
                if !local_addrs.is_empty() {
                    new_addr_hashes_map.extend(local_addrs.iter().map(|(&a, &h)| (a, h)));
                }
                let len = hashed.len();
                shard_ranges[s] = (total_missing, total_missing + len);
                total_missing += len;
            }

            if total_missing > 0 {
                let mut hashed_keys: Vec<(H256, H256)> = Vec::with_capacity(total_missing);
                for (plain, hashed, _) in per_shard {
                    shard_plain.push(plain);
                    hashed_keys.extend_from_slice(&hashed);
                }

                let (values, _hints) = radix
                    .get_batch_storage_partitioned(&hashed_keys, false)
                    .map_err(|e| eyre::eyre!("radix get_batch_storage_partitioned failed: {e}"))?;
                if values.len() != total_missing {
                    return Err(eyre::eyre!(
                        "radix get_batch_storage_partitioned returned {} results for {total_missing} keys",
                        values.len()
                    ));
                }
                report.fetched_storage += values.len();

                let values_slice = values.as_slice();
                storage_shards = shard_plain
                    .into_par_iter()
                    .enumerate()
                    .map(|(s, plain_keys)| {
                        if plain_keys.is_empty() {
                            return Vec::new();
                        }
                        let (start, end) = shard_ranges[s];
                        let fetched_slice = &values_slice[start..end];
                        plain_keys
                            .into_iter()
                            .zip(fetched_slice.iter())
                            .map(|(plain_key, &val_opt)| {
                                let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
                                (plain_key, val)
                            })
                            .collect()
                    })
                    .collect();
            }
        }

        let addr_hashes: Vec<(Address, H256)> = new_addr_hashes_map.into_iter().collect();
        Ok(PrefetchedColdBatch {
            accounts: accounts_out,
            bytecodes: bytecodes_out,
            storage_shards,
            addr_hashes,
            report,
        })
    }

    /// Merges a standalone [`PrefetchedColdBatch`] into this state view without overwriting any
    /// already-cached accounts, bytecodes, address hashes, or storage slots.
    ///
    /// Uses `entry(k).or_insert(v)` across `plain_accounts`, `bytecodes`, `addr_hash_cache`,
    /// and all 256 `plain_storage_shards` in parallel so state modified by concurrent or prior
    /// blocks (committed via [`Self::commit_bundle_state_parallel`]) is never clobbered by stale
    /// lookahead values.
    pub fn merge_prefetched_cold_batch(
        &mut self,
        batch: PrefetchedColdBatch,
    ) -> RadixPrefetchReport {
        if !batch.accounts.is_empty() {
            self.plain_accounts.reserve(batch.accounts.len());
            for (addr, acct_opt) in batch.accounts {
                self.plain_accounts.entry(addr).or_insert(acct_opt);
            }
        }
        for (ch, code) in batch.bytecodes {
            self.bytecodes.entry(ch).or_insert(code);
        }
        if !batch.addr_hashes.is_empty() {
            self.addr_hash_cache.reserve(batch.addr_hashes.len());
            for (addr, ha) in batch.addr_hashes {
                self.addr_hash_cache.entry(addr).or_insert(ha);
            }
        }
        if batch.storage_shards.len() == PLAIN_STORAGE_SHARDS {
            self.plain_storage_shards
                .par_iter_mut()
                .zip(batch.storage_shards.into_par_iter())
                .for_each(|(shard_map, entries)| {
                    if entries.is_empty() {
                        return;
                    }
                    if shard_map.is_empty() {
                        shard_map.reserve(entries.len());
                    }
                    for (k, v) in entries {
                        shard_map.entry(k).or_insert(v);
                    }
                });
        } else {
            for entries in batch.storage_shards {
                for ((addr, slot), v) in entries {
                    let s = storage_shard(&addr, &slot);
                    self.plain_storage_shards[s]
                        .entry((addr, slot))
                        .or_insert(v);
                }
            }
        }
        batch.report
    }

    /// Prefetches a unified [`evm2::parallel::PrefetchPlan`] (accounts + storage slots) using
    /// parallel Keccak hashing, ONE multi-core `io_uring` `get_batch_*` call per kind, and
    /// 256-shard lock-free parallel insertion into `plain_storage_shards`.
    pub fn prefetch_evm2_plan(
        &mut self,
        plan: &evm2::parallel::PrefetchPlan,
    ) -> eyre::Result<RadixPrefetchReport> {
        let mut report = RadixPrefetchReport {
            requested_accounts: plan.accounts.len(),
            requested_storage: plan.storage.len(),
            ..Default::default()
        };

        let mut acct_plain: Vec<Address> = Vec::with_capacity(plan.accounts.len());
        for &addr in &plan.accounts {
            if !self.plain_accounts.contains_key(&addr) {
                acct_plain.push(addr);
            }
        }
        self.fetch_missing_accounts(acct_plain, true, &mut report)?;

        if !plan.storage.is_empty() {
            if plan.storage.len() >= 256 {
                let max_chunks = rayon::current_num_threads().clamp(1, 16);
                let worker_buckets: Vec<Vec<Vec<(Address, B256)>>> = if max_chunks > 1 {
                    let num_chunks = max_chunks.min(plan.storage.len().div_ceil(128)).max(1);
                    let chunk_size = plan.storage.len().div_ceil(num_chunks);
                    plan.storage
                        .par_chunks(chunk_size)
                        .map(|chunk| {
                            let mut buckets: Vec<Vec<(Address, B256)>> =
                                vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                            for sk in chunk {
                                let addr = sk.address();
                                let slot = B256::from(sk.key().to_be_bytes::<32>());
                                buckets[storage_shard(&addr, &slot)].push((addr, slot));
                            }
                            buckets
                        })
                        .collect()
                } else {
                    let mut buckets: Vec<Vec<(Address, B256)>> =
                        vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                    for sk in &plan.storage {
                        let addr = sk.address();
                        let slot = B256::from(sk.key().to_be_bytes::<32>());
                        buckets[storage_shard(&addr, &slot)].push((addr, slot));
                    }
                    vec![buckets]
                };
                self.prefetch_storage_buckets_parallel(worker_buckets, false, true, &mut report)?;
            } else {
                let mut stor_plain: Vec<(Address, B256)> = Vec::with_capacity(plan.storage.len());
                let mut hashed_keys: Vec<(H256, H256)> = Vec::with_capacity(plan.storage.len());
                for sk in &plan.storage {
                    let addr = sk.address();
                    let slot = B256::from(sk.key().to_be_bytes::<32>());
                    if !self.contains_plain_storage(&addr, &slot) {
                        let ha = self.hash_address_cached(addr);
                        let hs = hash_slot(&H256(slot.0));
                        stor_plain.push((addr, slot));
                        hashed_keys.push((ha, hs));
                    }
                }
                if !hashed_keys.is_empty() {
                    let fetched = self
                        .radix
                        .get_batch_storage_with_hints(&hashed_keys)
                        .map_err(|e| {
                            eyre::eyre!("radix get_batch_storage_with_hints failed: {e}")
                        })?;
                    report.fetched_storage = fetched.len();
                    for (((addr, slot), (ha, _)), (val_opt, hint_opt)) in
                        stor_plain.into_iter().zip(hashed_keys).zip(fetched)
                    {
                        let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
                        self.insert_plain_storage(addr, slot, val);
                        if let Some(hint) = hint_opt {
                            self.reveal_hints.push((ha, hint));
                            report.reveal_hints_collected += 1;
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    /// Batched `io_uring` `O_DIRECT` prefetch of arbitrary `StateKey`s (accounts and/or storage),
    /// populating BOTH the RAM state view AND co-located Merkle `PageRevealHint`s in 1 NVMe I/O!
    pub fn prefetch_state_keys(&mut self, keys: &[StateKey]) -> eyre::Result<RadixPrefetchReport> {
        let mut report = RadixPrefetchReport::default();
        if keys.is_empty() {
            return Ok(report);
        }

        let mut acct_plain_to_fetch: Vec<(Option<Address>, H256)> = Vec::new();
        let mut acct_seen: HashSet<H256> = HashSet::default();
        let mut stor_to_fetch: Vec<(Option<(Address, B256)>, H256, H256)> = Vec::new();
        let mut stor_seen: HashSet<(H256, H256)> = HashSet::default();

        let mut unhashed_stor: Vec<(Address, B256, tempodb_primitives::Address, H256)> = Vec::new();
        for &key in keys {
            match key {
                StateKey::Account(td_addr) => {
                    report.requested_accounts += 1;
                    let addr = Address::from(td_addr.0);
                    if self.plain_accounts.contains_key(&addr) {
                        continue;
                    }
                    let ha = self.hash_address_cached(addr);
                    if let Some(hit) = self.prefetched_accounts.get(&ha).copied() {
                        self.plain_accounts.insert(addr, hit);
                        continue;
                    }
                    if acct_seen.insert(ha) {
                        acct_plain_to_fetch.push((Some(addr), ha));
                    }
                }
                StateKey::AccountHashed(ha) => {
                    report.requested_accounts += 1;
                    if self.prefetched_accounts.contains_key(&ha) {
                        continue;
                    }
                    if acct_seen.insert(ha) {
                        acct_plain_to_fetch.push((None, ha));
                    }
                }
                StateKey::Storage { addr: td_addr, slot: td_slot } => {
                    report.requested_storage += 1;
                    let addr = Address::from(td_addr.0);
                    let slot = B256::from(td_slot.0);
                    if self.contains_plain_storage(&addr, &slot) {
                        continue;
                    }
                    unhashed_stor.push((addr, slot, td_addr, td_slot));
                }
                StateKey::StorageHashed { hashed_addr, hashed_slot } => {
                    report.requested_storage += 1;
                    if self.prefetched_storage.contains_key(&(hashed_addr, hashed_slot)) {
                        continue;
                    }
                    if stor_seen.insert((hashed_addr, hashed_slot)) {
                        stor_to_fetch.push((None, hashed_addr, hashed_slot));
                    }
                }
            }
        }

        // Hash storage keys in parallel across cores when batch is large (eliminates 1-core Keccak bottleneck).
        if unhashed_stor.len() >= 256 {
            for &(addr, _, td_addr, _) in &unhashed_stor {
                self.addr_hash_cache
                    .entry(addr)
                    .or_insert_with(|| hash_address(&td_addr));
            }
            let addr_hash_cache = &self.addr_hash_cache;
            let hashed: Vec<(Address, B256, H256, H256)> = unhashed_stor
                .into_par_iter()
                .map(|(addr, slot, _, td_slot)| {
                    let ha = addr_hash_cache[&addr];
                    let hs = hash_slot(&td_slot);
                    (addr, slot, ha, hs)
                })
                .collect();
            for (addr, slot, ha, hs) in hashed {
                if let Some(&val) = self.prefetched_storage.get(&(ha, hs)) {
                    self.insert_plain_storage(addr, slot, val);
                    continue;
                }
                if stor_seen.insert((ha, hs)) {
                    stor_to_fetch.push((Some((addr, slot)), ha, hs));
                }
            }
        } else {
            for (addr, slot, _, td_slot) in unhashed_stor {
                let ha = self.hash_address_cached(addr);
                let hs = hash_slot(&td_slot);
                if let Some(&val) = self.prefetched_storage.get(&(ha, hs)) {
                    self.insert_plain_storage(addr, slot, val);
                    continue;
                }
                if stor_seen.insert((ha, hs)) {
                    stor_to_fetch.push((Some((addr, slot)), ha, hs));
                }
            }
        }

        // 1. Batched io_uring O_DIRECT accounts fetch + inline PageRevealHints.
        if !acct_plain_to_fetch.is_empty() {
            let hashed_keys: Vec<H256> = acct_plain_to_fetch.iter().map(|&(_, h)| h).collect();
            let fetched = self
                .radix
                .get_batch_accounts_with_hints(&hashed_keys)
                .map_err(|e| eyre::eyre!("radix get_batch_accounts_with_hints failed: {e}"))?;
            report.fetched_accounts = fetched.len();

            for ((plain_opt, ha), (acct_opt, hint_opt)) in
                acct_plain_to_fetch.into_iter().zip(fetched.into_iter())
            {
                if let Some(ref acct) = acct_opt
                    && !acct.code_hash.is_zero()
                    && acct.code_hash != EMPTY_CODE_HASH
                {
                    let ch = B256::from(acct.code_hash.0);
                    if !self.bytecodes.contains_key(&ch)
                        && let Ok(Some(raw)) = self.radix.get_code(&acct.code_hash)
                    {
                        self.bytecodes
                            .insert(ch, RethBytecode::new_raw(Bytes::from(raw)));
                        report.bytecodes_loaded += 1;
                    }
                }
                self.prefetched_accounts.insert(ha, acct_opt);
                if let Some(addr) = plain_opt {
                    self.plain_accounts.insert(addr, acct_opt);
                }
                if let Some(hint) = hint_opt {
                    self.reveal_hints.push((ha, hint));
                    report.reveal_hints_collected += 1;
                }
            }
        }

        // 2. Batched io_uring O_DIRECT storage fetch + inline PageRevealHints.
        if !stor_to_fetch.is_empty() {
            let hashed_keys: Vec<(H256, H256)> =
                stor_to_fetch.iter().map(|&(_, ha, hs)| (ha, hs)).collect();
            let fetched = self
                .radix
                .get_batch_storage_with_hints(&hashed_keys)
                .map_err(|e| eyre::eyre!("radix get_batch_storage_with_hints failed: {e}"))?;
            report.fetched_storage = fetched.len();

            for ((plain_opt, ha, hs), (val_opt, hint_opt)) in
                stor_to_fetch.into_iter().zip(fetched.into_iter())
            {
                let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
                self.prefetched_storage.insert((ha, hs), val);
                if let Some((addr, slot)) = plain_opt {
                    self.insert_plain_storage(addr, slot, val);
                }
                if let Some(hint) = hint_opt {
                    self.reveal_hints.push((ha, hint));
                    report.reveal_hints_collected += 1;
                }
            }
        }

        Ok(report)
    }

    /// Convenience batched prefetch for plain `Address` and `(Address, B256)` slices using
    /// AVX-512F x8 `keccak256_x8` hashing before firing ONE batched `io_uring` read per kind.
    pub fn prefetch_plain_batch(
        &mut self,
        addrs: &[Address],
        slots: &[(Address, B256)],
    ) -> eyre::Result<RadixPrefetchReport> {
        let mut keys = Vec::with_capacity(addrs.len() + slots.len());
        for &a in addrs {
            keys.push(StateKey::Account(tempodb_primitives::Address(a.0.0)));
        }
        for &(a, s) in slots {
            keys.push(StateKey::Storage {
                addr: tempodb_primitives::Address(a.0.0),
                slot: H256(s.0),
            });
        }
        self.prefetch_state_keys(&keys)
    }

    /// Returns a miss-collecting read-only view for cooperative batched speculative prewarm.
    ///
    /// Serves all already-prefetched state from RAM in O(1), and records any cold uncached
    /// account/storage access into `misses` WITHOUT doing any blocking disk I/O!
    pub fn speculative_miss_view<'a>(&'a self) -> SpeculativeMissView<'a> {
        SpeculativeMissView {
            view: self,
            misses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Directly commit an executed block's `BundleState` into `EvmdbRadixStore` (zero Reth codec
    /// encoding, single unified hashed state, zero duplicate `Plain*`/`Hashed*` writes!) and
    /// return the canonical EIP-161 `HashedPostState` ready for `EvmdbTrie` / `ParallelR3`.
    pub fn commit_bundle_state(
        &self,
        bundle: &BundleState,
    ) -> eyre::Result<HashedPostState> {
        // 1. Persist any newly deployed bytecodes into the content-addressed bytecode slab.
        for (_hash, code) in &bundle.contracts {
            let raw = code.original_bytes();
            if !raw.is_empty() {
                self.radix
                    .put_code(raw.as_ref())
                    .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
            }
        }
        for acc in bundle.state.values() {
            if let Some(ref info) = acc.info
                && let Some(ref code) = info.code
            {
                let unchanged_and_cached = self.bytecodes.contains_key(&info.code_hash)
                    && acc
                        .original_info
                        .as_ref()
                        .is_some_and(|orig| orig.code_hash == info.code_hash);
                if unchanged_and_cached {
                    continue;
                }
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    self.radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                }
            }
        }

        // 2. Parallel Keccak256 HashedPostState construction + parallel 256-partition L0 writes
        //    across ALL accounts AND within large accounts (100% bit-exact with
        //    HashedPostState::from_bundle_state::<KeccakKeyHasher>!).
        let entries: Vec<_> = bundle.state().iter().collect();
        let radix = &self.radix;
        let addr_cache = &self.addr_hash_cache;

        let per_account: Vec<(B256, Option<RethAccount>, Option<HashedStorage>)> = entries
            .par_iter()
            .map(|&(&address, account)| {
                let td_ha = match addr_cache.get(&address) {
                    Some(&h) => h,
                    None => H256(keccak256(address.as_slice()).0),
                };
                let b_ha = B256::from(td_ha.0);
                let hashed_account: Option<RethAccount> = account.info.as_ref().map(Into::into);
                let radix_acc = hashed_account
                    .as_ref()
                    .map(|a| reth_account_to_radix(a, EMPTY_ROOT_HASH));
                radix
                    .put_account_hashed(td_ha, radix_acc)
                    .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;

                let slot_count = account.storage.len();
                let hashed_storage = if slot_count == 0 {
                    None
                } else if slot_count >= 128 {
                    let mut plain_keys = Vec::with_capacity(slot_count);
                    let mut values = Vec::with_capacity(slot_count);
                    for (&slot, val) in &account.storage {
                        plain_keys.push(B256::from(slot));
                        values.push(val.present_value);
                    }
                    let hashed_chunks: Vec<Vec<H256>> = plain_keys
                        .par_chunks(128)
                        .zip(values.par_chunks(128))
                        .map(|(slot_chunk, val_chunk)| {
                            let hashed_chunk = hash_slots_x8(slot_chunk);
                            for (&hs, &val) in hashed_chunk.iter().zip(val_chunk.iter()) {
                                radix
                                    .put_storage_hashed(td_ha, hs, alloy_u256_to_td(val))
                                    .map_err(|e| {
                                        eyre::eyre!("radix put_storage_hashed failed: {e}")
                                    })?;
                            }
                            Ok(hashed_chunk)
                        })
                        .collect::<eyre::Result<Vec<_>>>()?;
                    let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                        slot_count,
                        Default::default(),
                    );
                    for (hs, &val) in hashed_chunks.into_iter().flatten().zip(values.iter()) {
                        hs_map.insert(B256::from(hs.0), val);
                    }
                    let mut hs = HashedStorage::default();
                    hs.storage = hs_map;
                    Some(hs)
                } else {
                    let mut plain_keys = Vec::with_capacity(slot_count);
                    let mut values = Vec::with_capacity(slot_count);
                    for (&slot, val) in &account.storage {
                        plain_keys.push(B256::from(slot));
                        values.push(val.present_value);
                    }
                    let hashed_slots = hash_slots_x8(&plain_keys);
                    let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                        slot_count,
                        Default::default(),
                    );
                    for (hs, &present) in hashed_slots.into_iter().zip(values.iter()) {
                        radix
                            .put_storage_hashed(td_ha, hs, alloy_u256_to_td(present))
                            .map_err(|e| {
                                eyre::eyre!("radix put_storage_hashed failed: {e}")
                            })?;
                        hs_map.insert(B256::from(hs.0), present);
                    }
                    let mut hs = HashedStorage::default();
                    hs.storage = hs_map;
                    Some(hs)
                };

                Ok((b_ha, hashed_account, hashed_storage))
            })
            .collect::<eyre::Result<Vec<_>>>()?;

        let mut post_state = HashedPostState::with_capacity(per_account.len());
        for (b_ha, hashed_account, hashed_storage) in per_account {
            post_state.accounts.insert(b_ha, hashed_account);
            if let Some(hs) = hashed_storage {
                post_state.storages.insert(b_ha, hs);
            }
        }

        Ok(post_state)
    }

    /// Fully parallel commit of an executed block's `BundleState` into `EvmdbRadixStore` with
    /// optional warm-cache write-through into `plain_accounts` and `plain_storage_shards`.
    ///
    /// - Persists any newly deployed bytecodes first (and caches them in `self.bytecodes`).
    /// - Processes ALL accounts in parallel via rayon (AND splits large accounts' storage slots
    ///   across rayon workers too), reusing `addr_hash_cache` and writing directly to
    ///   `self.radix.put_account_hashed` and `self.radix.put_storage_hashed` in parallel.
    /// - Builds canonical EIP-161 `HashedPostState` 100% bit-exact with `commit_bundle_state`.
    /// - When `update_plain_cache` is `true`: updates `self.plain_accounts` with modified accounts,
    ///   updates `self.plain_storage_shards` in parallel with all modified storage slots (purging
    ///   any destroyed accounts' stale slots), clears `prefetched_*` if non-empty, and clears
    ///   `self.miss_cache` so hot accounts/slots stay warm across blocks without wiping the cache!
    pub fn commit_bundle_state_parallel(
        &mut self,
        bundle: &BundleState,
        update_plain_cache: bool,
    ) -> eyre::Result<HashedPostState> {
        // 1. Persist any newly deployed bytecodes into the content-addressed bytecode slab.
        for (&hash, code) in &bundle.contracts {
            let raw = code.original_bytes();
            if !raw.is_empty() {
                self.radix
                    .put_code(raw.as_ref())
                    .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                self.bytecodes
                    .entry(hash)
                    .or_insert_with(|| RethBytecode::new_raw(raw.clone()));
            }
        }
        for acc in bundle.state.values() {
            if let Some(ref info) = acc.info
                && let Some(ref code) = info.code
            {
                let unchanged_and_cached = self.bytecodes.contains_key(&info.code_hash)
                    && acc
                        .original_info
                        .as_ref()
                        .is_some_and(|orig| orig.code_hash == info.code_hash);
                if unchanged_and_cached {
                    continue;
                }
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    self.radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                    self.bytecodes
                        .entry(info.code_hash)
                        .or_insert_with(|| RethBytecode::new_raw(raw.clone()));
                }
            }
        }

        // 2. Process ALL accounts in parallel (and split large accounts' slots across rayon too!).
        let entries: Vec<_> = bundle.state().iter().collect();
        let radix = &self.radix;
        let addr_cache = &self.addr_hash_cache;

        struct AccountCommitOut {
            address: Address,
            b_ha: B256,
            is_new_addr_hash: bool,
            was_destroyed: bool,
            hashed_account: Option<RethAccount>,
            radix_acc: Option<AccountWithRoot>,
            hashed_storage: Option<HashedStorage>,
            plain_slots: Vec<(B256, U256)>,
        }

        let per_account: Vec<AccountCommitOut> = entries
            .par_iter()
            .map(|&(&address, account)| {
                let (td_ha, is_new_addr_hash) = match addr_cache.get(&address) {
                    Some(&h) => (h, false),
                    None => (H256(keccak256(address.as_slice()).0), true),
                };
                let b_ha = B256::from(td_ha.0);
                let hashed_account: Option<RethAccount> = account.info.as_ref().map(Into::into);
                let radix_acc = hashed_account
                    .as_ref()
                    .map(|a| reth_account_to_radix(a, EMPTY_ROOT_HASH));
                radix
                    .put_account_hashed(td_ha, radix_acc)
                    .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;

                let slot_count = account.storage.len();
                let (hashed_storage, plain_slots) = if slot_count == 0 {
                    (None, Vec::new())
                } else if slot_count >= 128 {
                    let mut plain_keys = Vec::with_capacity(slot_count);
                    let mut values = Vec::with_capacity(slot_count);
                    for (&slot, val) in &account.storage {
                        plain_keys.push(B256::from(slot));
                        values.push(val.present_value);
                    }
                    let hashed_chunks: Vec<Vec<H256>> = plain_keys
                        .par_chunks(128)
                        .zip(values.par_chunks(128))
                        .map(|(slot_chunk, val_chunk)| {
                            let hashed_chunk = hash_slots_x8(slot_chunk);
                            for (&hs, &val) in hashed_chunk.iter().zip(val_chunk.iter()) {
                                radix
                                    .put_storage_hashed(td_ha, hs, alloy_u256_to_td(val))
                                    .map_err(|e| {
                                        eyre::eyre!("radix put_storage_hashed failed: {e}")
                                    })?;
                            }
                            Ok(hashed_chunk)
                        })
                        .collect::<eyre::Result<Vec<_>>>()?;
                    let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                        slot_count,
                        Default::default(),
                    );
                    for (hs, &val) in hashed_chunks.into_iter().flatten().zip(values.iter()) {
                        hs_map.insert(B256::from(hs.0), val);
                    }
                    let plain = if update_plain_cache {
                        plain_keys.into_iter().zip(values).collect()
                    } else {
                        Vec::new()
                    };
                    let mut hs = HashedStorage::default();
                    hs.storage = hs_map;
                    (Some(hs), plain)
                } else {
                    let mut plain_keys = Vec::with_capacity(slot_count);
                    let mut values = Vec::with_capacity(slot_count);
                    for (&slot, val) in &account.storage {
                        plain_keys.push(B256::from(slot));
                        values.push(val.present_value);
                    }
                    let hashed_slots = hash_slots_x8(&plain_keys);
                    let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                        slot_count,
                        Default::default(),
                    );
                    for (hs, &present) in hashed_slots.into_iter().zip(values.iter()) {
                        radix
                            .put_storage_hashed(td_ha, hs, alloy_u256_to_td(present))
                            .map_err(|e| {
                                eyre::eyre!("radix put_storage_hashed failed: {e}")
                            })?;
                        hs_map.insert(B256::from(hs.0), present);
                    }
                    let plain = if update_plain_cache {
                        plain_keys.into_iter().zip(values).collect()
                    } else {
                        Vec::new()
                    };
                    let mut hs = HashedStorage::default();
                    hs.storage = hs_map;
                    (Some(hs), plain)
                };

                Ok(AccountCommitOut {
                    address,
                    b_ha,
                    is_new_addr_hash,
                    was_destroyed: account.was_destroyed(),
                    hashed_account,
                    radix_acc,
                    hashed_storage,
                    plain_slots,
                })
            })
            .collect::<eyre::Result<Vec<_>>>()?;

        // 3. Assemble HashedPostState, update addr_hash_cache, and collect plain cache updates.
        let mut post_state = HashedPostState::with_capacity(per_account.len());
        let mut destroyed_addrs: HashSet<Address> = HashSet::default();
        let mut plain_storage_groups: Vec<(Address, Vec<(B256, U256)>)> = Vec::new();
        let mut total_plain_slots = 0usize;

        if update_plain_cache {
            self.plain_accounts.reserve(per_account.len());
        }
        for out in per_account {
            if out.is_new_addr_hash {
                self.addr_hash_cache.insert(out.address, H256(out.b_ha.0));
            }
            post_state.accounts.insert(out.b_ha, out.hashed_account);
            if let Some(hs) = out.hashed_storage {
                post_state.storages.insert(out.b_ha, hs);
            }
            if update_plain_cache {
                self.plain_accounts.insert(out.address, out.radix_acc);
                if out.was_destroyed {
                    destroyed_addrs.insert(out.address);
                }
                if !out.plain_slots.is_empty() {
                    total_plain_slots += out.plain_slots.len();
                    plain_storage_groups.push((out.address, out.plain_slots));
                }
            }
        }

        // 4. Write-through modified storage slots into 256-shard plain_storage_shards in parallel!
        if update_plain_cache {
            if !self.prefetched_accounts.is_empty() {
                self.prefetched_accounts.clear();
            }
            if !self.prefetched_storage.is_empty() {
                self.prefetched_storage.clear();
            }
            if total_plain_slots >= 256 || !destroyed_addrs.is_empty() {
                let mut work_slices: Vec<(Address, &[(B256, U256)])> = Vec::new();
                for (addr, slots) in &plain_storage_groups {
                    if slots.len() > 512 {
                        for chunk in slots.chunks(512) {
                            work_slices.push((*addr, chunk));
                        }
                    } else {
                        work_slices.push((*addr, slots.as_slice()));
                    }
                }
                let max_chunks = rayon::current_num_threads().clamp(1, 16);
                let worker_buckets: Vec<Vec<Vec<(Address, B256, U256)>>> =
                    if work_slices.len() >= 2 && max_chunks > 1 {
                        let num_chunks = max_chunks.min(work_slices.len()).max(1);
                        let chunk_size = work_slices.len().div_ceil(num_chunks);
                        work_slices
                            .par_chunks(chunk_size)
                            .map(|ws| {
                                let mut buckets: Vec<Vec<(Address, B256, U256)>> =
                                    vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                                for &(addr, slice) in ws {
                                    for &(slot, val) in slice {
                                        buckets[storage_shard(&addr, &slot)]
                                            .push((addr, slot, val));
                                    }
                                }
                                buckets
                            })
                            .collect()
                    } else if !work_slices.is_empty() {
                        let mut buckets: Vec<Vec<(Address, B256, U256)>> =
                            vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                        for (addr, slice) in work_slices {
                            for &(slot, val) in slice {
                                buckets[storage_shard(&addr, &slot)].push((addr, slot, val));
                            }
                        }
                        vec![buckets]
                    } else {
                        Vec::new()
                    };

                let has_destroyed = !destroyed_addrs.is_empty();
                self.plain_storage_shards
                    .par_iter_mut()
                    .enumerate()
                    .for_each(|(s, shard_map)| {
                        if has_destroyed && !shard_map.is_empty() {
                            shard_map.retain(|(addr, _), _| !destroyed_addrs.contains(addr));
                        }
                        let add_count: usize =
                            worker_buckets.iter().map(|wb| wb[s].len()).sum();
                        if add_count > 0 {
                            shard_map.reserve(add_count);
                            for wb in &worker_buckets {
                                for &(addr, slot, val) in &wb[s] {
                                    shard_map.insert((addr, slot), val);
                                }
                            }
                        }
                    });
            } else {
                for (addr, slots) in plain_storage_groups {
                    for (slot, val) in slots {
                        self.insert_plain_storage(addr, slot, val);
                    }
                }
            }
            self.miss_cache.clear();
        }

        Ok(post_state)
    }

    /// Direct 256-shard commit of pre-partitioned execution diffs into `EvmdbRadixStore` with
    /// optional warm-cache write-through and ZERO `BundleState` / `HashedPostState` /
    /// `HashedStateDelta` overhead.
    ///
    /// - Step 1: Persists any `new_bytecodes` not already present in `self.bytecodes`.
    /// - Step 2: Populates `self.addr_hash_cache`, converts `AccountInfo` directly to
    ///   `AccountWithRoot` and `tempodb_primitives::Account`, writes accounts via
    ///   `self.radix.put_account_hashed`, updates `self.plain_accounts` when `update_plain_cache`,
    ///   and records `was_destroyed` accounts.
    /// - Step 3: Executes ONE fused 256-shard parallel pass over `self.plain_storage_shards` zipped
    ///   with `storage_shards` (partitioned with `storage_shard`), purging destroyed accounts' stale
    ///   slots, updating `self.plain_storage_shards` when `update_plain_cache`, 8-wide SIMD-hashing
    ///   storage slots via `hash_slots_x8`, writing to `self.radix.put_storage_hashed`, and
    ///   assembling the flat pre-sized [`DirectHashedTrieBatch`] storage vectors (zero SipHash).
    pub fn commit_direct_diff(
        &mut self,
        accounts: &[(Address, Option<evm2::evm::AccountInfo>, bool)],
        new_bytecodes: &[(B256, Bytes)],
        storage_shards: Vec<Vec<(Address, B256, U256)>>,
        update_plain_cache: bool,
    ) -> eyre::Result<DirectHashedTrieBatch> {
        // 1. Persist any newly deployed bytecodes not already cached in `self.bytecodes`.
        for (code_hash, raw) in new_bytecodes {
            if raw.is_empty() || self.bytecodes.contains_key(code_hash) {
                continue;
            }
            self.radix
                .put_code(raw.as_ref())
                .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
            self.bytecodes
                .insert(*code_hash, RethBytecode::new_raw(raw.clone()));
        }
        for (_, info_opt, _) in accounts {
            if let Some(info) = info_opt
                && let Some(ref code) = info.code
                && !info.code_hash.is_zero()
                && info.code_hash.0 != EMPTY_CODE_HASH.0
                && !self.bytecodes.contains_key(&info.code_hash)
            {
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    self.radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                    self.bytecodes
                        .insert(info.code_hash, RethBytecode::new_raw(raw));
                }
            }
        }

        // 2. Populate `addr_hash_cache` for missing addresses in `accounts`, convert accounts
        //    directly to `AccountWithRoot` & `TempoPrimitivesAccount`, persist via
        //    `radix.put_account_hashed`, update `plain_accounts`, and track destroyed accounts.
        let mut missing_addrs: Vec<Address> = Vec::new();
        for (addr, _, _) in accounts {
            if !self.addr_hash_cache.contains_key(addr) {
                missing_addrs.push(*addr);
            }
        }
        if !missing_addrs.is_empty() {
            if missing_addrs.len() >= 64 {
                let hashed: Vec<(Address, H256)> = missing_addrs
                    .par_iter()
                    .map(|&addr| (addr, H256(keccak256(addr.as_slice()).0)))
                    .collect();
                self.addr_hash_cache.reserve(hashed.len());
                for (addr, ha) in hashed {
                    self.addr_hash_cache.insert(addr, ha);
                }
            } else {
                self.addr_hash_cache.reserve(missing_addrs.len());
                for addr in missing_addrs {
                    self.addr_hash_cache
                        .entry(addr)
                        .or_insert_with(|| H256(keccak256(addr.as_slice()).0));
                }
            }
        }

        let mut hashed_accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> =
            Vec::with_capacity(accounts.len());
        let mut destroyed: Vec<H256> = Vec::new();
        let mut destroyed_addrs: HashSet<Address> = HashSet::default();

        if update_plain_cache && !accounts.is_empty() {
            self.plain_accounts.reserve(accounts.len());
        }

        if accounts.len() >= 64 {
            let radix = &self.radix;
            let addr_cache = &self.addr_hash_cache;
            let per_account: Vec<(
                Address,
                H256,
                Option<AccountWithRoot>,
                Option<TempoPrimitivesAccount>,
                bool,
            )> = accounts
                .par_iter()
                .map(|(addr, info_opt, was_destroyed)| {
                    let ha = addr_cache
                        .get(addr)
                        .copied()
                        .unwrap_or_else(|| H256(keccak256(addr.as_slice()).0));
                    let (radix_acc, trie_acc) = match info_opt {
                        Some(info) => {
                            let (r, t) = evm2_account_to_radix_and_trie(info);
                            (Some(r), Some(t))
                        }
                        None => (None, None),
                    };
                    radix
                        .put_account_hashed(ha, radix_acc)
                        .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;
                    Ok((*addr, ha, radix_acc, trie_acc, *was_destroyed))
                })
                .collect::<eyre::Result<Vec<_>>>()?;

            for (addr, ha, radix_acc, trie_acc, was_destroyed) in per_account {
                hashed_accounts.push((ha, trie_acc));
                if was_destroyed {
                    destroyed.push(ha);
                    if update_plain_cache {
                        destroyed_addrs.insert(addr);
                    }
                }
                if update_plain_cache {
                    self.plain_accounts.insert(addr, radix_acc);
                }
            }
        } else {
            for (addr, info_opt, was_destroyed) in accounts {
                let ha = self
                    .addr_hash_cache
                    .get(addr)
                    .copied()
                    .unwrap_or_else(|| H256(keccak256(addr.as_slice()).0));
                let (radix_acc, trie_acc) = match info_opt {
                    Some(info) => {
                        let (r, t) = evm2_account_to_radix_and_trie(info);
                        (Some(r), Some(t))
                    }
                    None => (None, None),
                };
                self.radix
                    .put_account_hashed(ha, radix_acc)
                    .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;
                hashed_accounts.push((ha, trie_acc));
                if *was_destroyed {
                    destroyed.push(ha);
                    if update_plain_cache {
                        destroyed_addrs.insert(*addr);
                    }
                }
                if update_plain_cache {
                    self.plain_accounts.insert(*addr, radix_acc);
                }
            }
        }

        // Clear stale hashed prefetch caches before updating plain storage shards.
        if !self.prefetched_accounts.is_empty() {
            self.prefetched_accounts.clear();
        }
        if !self.prefetched_storage.is_empty() {
            self.prefetched_storage.clear();
        }

        // 3. ONE fused 256-shard parallel pass over `plain_storage_shards` zipped with
        //    `storage_shards` (purging destroyed accounts, updating plain cache, 8-wide SIMD
        //    hashing slots, persisting to radix, and collecting hashed trie entries).
        let storage_shards =
            if storage_shards.is_empty() || storage_shards.len() == PLAIN_STORAGE_SHARDS {
                storage_shards
            } else {
                let mut rebucketed: Vec<Vec<(Address, B256, U256)>> =
                    vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                for shard in storage_shards {
                    for (addr, slot, val) in shard {
                        rebucketed[storage_shard(&addr, &slot)].push((addr, slot, val));
                    }
                }
                rebucketed
            };

        let storage: Vec<(H256, Vec<(H256, TdU256)>)> = if storage_shards.is_empty() {
            if update_plain_cache && !destroyed_addrs.is_empty() {
                self.plain_storage_shards
                    .par_iter_mut()
                    .for_each(|shard_map| {
                        if !shard_map.is_empty() {
                            shard_map.retain(|(addr, _), _| !destroyed_addrs.contains(addr));
                        }
                    });
            }
            Vec::new()
        } else {
                struct ShardCommitOut {
                    entries: Vec<(H256, H256, TdU256)>,
                    new_addr_hashes: Vec<(Address, H256)>,
                    acct_counts: Vec<(H256, usize)>,
                }

                let has_destroyed = update_plain_cache && !destroyed_addrs.is_empty();
                let radix = &self.radix;
                let addr_cache = &self.addr_hash_cache;

                let shard_outs: Vec<ShardCommitOut> = self
                    .plain_storage_shards
                    .par_iter_mut()
                    .zip(storage_shards.into_par_iter())
                    .map(|(shard_map, entries)| {
                        if has_destroyed && !shard_map.is_empty() {
                            shard_map.retain(|(addr, _), _| !destroyed_addrs.contains(addr));
                        }
                        if entries.is_empty() {
                            return Ok(ShardCommitOut {
                                entries: Vec::new(),
                                new_addr_hashes: Vec::new(),
                                acct_counts: Vec::new(),
                            });
                        }

                        if update_plain_cache {
                            shard_map.reserve(entries.len());
                            for &(addr, slot, val) in &entries {
                                shard_map.insert((addr, slot), val);
                            }
                        }

                        let slots: Vec<B256> =
                            entries.iter().map(|&(_, slot, _)| slot).collect();
                        let hashed_slots = hash_slots_x8(&slots);

                        let mut out_entries: Vec<(H256, H256, TdU256)> =
                            Vec::with_capacity(entries.len());
                        let mut local_new_addrs: HashMap<Address, H256> = HashMap::default();
                        let mut last_addr: Option<(Address, H256)> = None;

                        let mut first_ha: Option<(H256, usize)> = None;
                        let mut multi_counts: HashMap<H256, usize> = HashMap::default();

                        for ((addr, _slot, val), hs) in
                            entries.into_iter().zip(hashed_slots.into_iter())
                        {
                            let ha = if let Some((la, lha)) = last_addr
                                && la == addr
                            {
                                lha
                            } else {
                                let h = if let Some(&cached) = addr_cache.get(&addr) {
                                    cached
                                } else if let Some(&local) = local_new_addrs.get(&addr) {
                                    local
                                } else {
                                    let computed = H256(keccak256(addr.as_slice()).0);
                                    local_new_addrs.insert(addr, computed);
                                    computed
                                };
                                last_addr = Some((addr, h));
                                h
                            };

                            let td_val = alloy_u256_to_td(val);
                            radix
                                .put_storage_hashed(ha, hs, td_val)
                                .map_err(|e| {
                                    eyre::eyre!("radix put_storage_hashed failed: {e}")
                                })?;
                            out_entries.push((ha, hs, td_val));

                            if multi_counts.is_empty() {
                                match first_ha {
                                    None => first_ha = Some((ha, 1)),
                                    Some((fha, ref mut cnt)) if fha == ha => *cnt += 1,
                                    Some((fha, cnt)) => {
                                        multi_counts.insert(fha, cnt);
                                        multi_counts.insert(ha, 1);
                                    }
                                }
                            } else {
                                *multi_counts.entry(ha).or_insert(0) += 1;
                            }
                        }

                        let acct_counts = if !multi_counts.is_empty() {
                            multi_counts.into_iter().collect()
                        } else if let Some(pair) = first_ha {
                            vec![pair]
                        } else {
                            Vec::new()
                        };
                        let new_addr_hashes = if local_new_addrs.is_empty() {
                            Vec::new()
                        } else {
                            local_new_addrs.into_iter().collect()
                        };

                        Ok(ShardCommitOut {
                            entries: out_entries,
                            new_addr_hashes,
                            acct_counts,
                        })
                    })
                    .collect::<eyre::Result<Vec<_>>>()?;

                let mut total_counts: HashMap<H256, usize> = HashMap::default();
                let mut total_slots = 0usize;
                for out in &shard_outs {
                    total_slots += out.entries.len();
                    for &(addr, ha) in &out.new_addr_hashes {
                        self.addr_hash_cache.entry(addr).or_insert(ha);
                    }
                    for &(ha, cnt) in &out.acct_counts {
                        *total_counts.entry(ha).or_insert(0) += cnt;
                    }
                }

                if total_slots == 0 {
                    Vec::new()
                } else if total_counts.len() == 1 {
                    let (&only_ha, &only_cnt) = total_counts.iter().next().expect("len == 1");
                    let mut slots = Vec::with_capacity(only_cnt);
                    for out in shard_outs {
                        slots.extend(
                            out.entries
                                .into_iter()
                                .map(|(_ha, hs, td_val)| (hs, td_val)),
                        );
                    }
                    vec![(only_ha, slots)]
                } else {
                    let num_accts = total_counts.len();
                    let mut acct_idx: HashMap<H256, usize> =
                        HashMap::with_capacity_and_hasher(num_accts, Default::default());
                    let mut grouped: Vec<(H256, Vec<(H256, TdU256)>)> =
                        Vec::with_capacity(num_accts);
                    for (ha, cnt) in total_counts {
                        acct_idx.insert(ha, grouped.len());
                        grouped.push((ha, Vec::with_capacity(cnt)));
                    }
                    let mut last_idx: Option<(H256, usize)> = None;
                    for out in shard_outs {
                        for (ha, hs, td_val) in out.entries {
                            let idx = if let Some((lha, lidx)) = last_idx
                                && lha == ha
                            {
                                lidx
                            } else {
                                let i = acct_idx[&ha];
                                last_idx = Some((ha, i));
                                i
                            };
                            grouped[idx].1.push((hs, td_val));
                        }
                    }
                    grouped
                }
            };

        self.miss_cache.clear();

        Ok(DirectHashedTrieBatch {
            accounts: hashed_accounts,
            destroyed,
            storage,
        })
    }

    /// Read-only conversion of a Reth `BundleState` (e.g. from `TempoPayloadBuilder`) directly
    /// into a flat [`DirectHashedTrieBatch`] using `self.addr_hash_cache` and 8-wide SIMD
    /// `hash_slots_x8_into` (parallelized with `rayon` across large account sets and large
    /// contract storage maps), with zero `HashedPostState`, zero `std::collections::HashMap`,
    /// and zero mutations to `self.radix` or local caches.
    pub fn build_direct_trie_batch_from_bundle(
        &self,
        bundle: &BundleState,
    ) -> DirectHashedTrieBatch {
        if bundle.state.is_empty() {
            return DirectHashedTrieBatch::default();
        }

        let addr_cache = &self.addr_hash_cache;

        let hash_account = |address: &Address,
                            account: &reth_trie::bundle_state::BundleAccount|
         -> (
            H256,
            Option<TempoPrimitivesAccount>,
            bool,
            Vec<(H256, TdU256)>,
        ) {
            let td_ha = addr_cache
                .get(address)
                .copied()
                .unwrap_or_else(|| H256(keccak256(address.as_slice()).0));
            let trie_acc = account
                .info
                .as_ref()
                .map(|info| evm2_account_to_radix_and_trie(info).1);
            let was_destroyed = account.was_destroyed();

            let slot_count = account.storage.len();
            let slots = if slot_count == 0 {
                Vec::new()
            } else {
                let mut plain_keys = Vec::with_capacity(slot_count);
                let mut out = Vec::with_capacity(slot_count);
                for (&slot, val) in &account.storage {
                    plain_keys.push(B256::from(slot));
                    out.push((H256::ZERO, alloy_u256_to_td(val.present_value)));
                }
                if slot_count >= 128 {
                    plain_keys
                        .par_chunks(128)
                        .zip(out.par_chunks_mut(128))
                        .for_each(|(slot_chunk, out_chunk)| {
                            hash_slots_x8_into(slot_chunk, out_chunk);
                        });
                } else {
                    hash_slots_x8_into(&plain_keys, &mut out);
                }
                out
            };

            (td_ha, trie_acc, was_destroyed, slots)
        };

        let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> =
            Vec::with_capacity(bundle.state.len());
        let mut destroyed: Vec<H256> = Vec::new();
        let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();

        if bundle.state.len() >= 32 {
            let entries: Vec<_> = bundle.state.iter().collect();
            let per_account: Vec<_> = entries
                .par_iter()
                .map(|&(address, account)| hash_account(address, account))
                .collect();
            for (td_ha, trie_acc, was_destroyed, slots) in per_account {
                accounts.push((td_ha, trie_acc));
                if was_destroyed {
                    destroyed.push(td_ha);
                }
                if !slots.is_empty() {
                    storage.push((td_ha, slots));
                }
            }
        } else {
            for (address, account) in &bundle.state {
                let (td_ha, trie_acc, was_destroyed, slots) = hash_account(address, account);
                accounts.push((td_ha, trie_acc));
                if was_destroyed {
                    destroyed.push(td_ha);
                }
                if !slots.is_empty() {
                    storage.push((td_ha, slots));
                }
            }
        }

        DirectHashedTrieBatch {
            accounts,
            destroyed,
            storage,
        }
    }

    /// Persist a Reth `BundleState` directly into `EvmdbRadixStore` (bytecodes, accounts, and
    /// 8-wide SIMD-hashed storage slots), optionally write-through into `plain_accounts` and
    /// `plain_storage_shards`, and return a flat [`DirectHashedTrieBatch`] with zero
    /// `HashedPostState` or `std::collections::HashMap` overhead (used when syncing
    /// `on_inserted_executed_block` in live `EngineTree`).
    pub fn commit_bundle_state_direct_batch(
        &mut self,
        bundle: &BundleState,
        update_plain_cache: bool,
    ) -> eyre::Result<DirectHashedTrieBatch> {
        // 1. Persist any newly deployed bytecodes into the content-addressed bytecode slab.
        for (&hash, code) in &bundle.contracts {
            let raw = code.original_bytes();
            if !raw.is_empty() {
                self.radix
                    .put_code(raw.as_ref())
                    .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                self.bytecodes
                    .entry(hash)
                    .or_insert_with(|| RethBytecode::new_raw(raw.clone()));
            }
        }
        for acc in bundle.state.values() {
            if let Some(ref info) = acc.info
                && let Some(ref code) = info.code
            {
                let unchanged_and_cached = self.bytecodes.contains_key(&info.code_hash)
                    && acc
                        .original_info
                        .as_ref()
                        .is_some_and(|orig| orig.code_hash == info.code_hash);
                if unchanged_and_cached {
                    continue;
                }
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    self.radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                    self.bytecodes
                        .entry(info.code_hash)
                        .or_insert_with(|| RethBytecode::new_raw(raw.clone()));
                }
            }
        }

        if !self.prefetched_accounts.is_empty() {
            self.prefetched_accounts.clear();
        }
        if !self.prefetched_storage.is_empty() {
            self.prefetched_storage.clear();
        }

        if bundle.state.is_empty() {
            self.miss_cache.clear();
            return Ok(DirectHashedTrieBatch::default());
        }

        // 2. Process accounts and storage slots (parallelized across accounts and large slot sets),
        //    persisting directly to `self.radix` and building flat trie slot vectors.
        struct DirectBundleAccountOut {
            address: Address,
            td_ha: H256,
            is_new_addr_hash: bool,
            was_destroyed: bool,
            radix_acc: Option<AccountWithRoot>,
            trie_acc: Option<TempoPrimitivesAccount>,
            trie_slots: Vec<(H256, TdU256)>,
            plain_slots: Vec<(B256, U256)>,
        }

        let radix = &self.radix;
        let addr_cache = &self.addr_hash_cache;

        let commit_one = |address: &Address,
                          account: &reth_trie::bundle_state::BundleAccount|
         -> eyre::Result<DirectBundleAccountOut> {
            let (td_ha, is_new_addr_hash) = match addr_cache.get(address) {
                Some(&h) => (h, false),
                None => (H256(keccak256(address.as_slice()).0), true),
            };
            let (radix_acc, trie_acc) = match account.info.as_ref() {
                Some(info) => {
                    let (r, t) = evm2_account_to_radix_and_trie(info);
                    (Some(r), Some(t))
                }
                None => (None, None),
            };
            radix
                .put_account_hashed(td_ha, radix_acc)
                .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;

            let slot_count = account.storage.len();
            let (trie_slots, plain_slots) = if slot_count == 0 {
                (Vec::new(), Vec::new())
            } else {
                let mut plain_keys = Vec::with_capacity(slot_count);
                let mut out = Vec::with_capacity(slot_count);
                let mut plain = if update_plain_cache {
                    Vec::with_capacity(slot_count)
                } else {
                    Vec::new()
                };
                for (&slot, val) in &account.storage {
                    let slot_b256 = B256::from(slot);
                    plain_keys.push(slot_b256);
                    out.push((H256::ZERO, alloy_u256_to_td(val.present_value)));
                    if update_plain_cache {
                        plain.push((slot_b256, val.present_value));
                    }
                }
                if slot_count >= 128 {
                    plain_keys
                        .par_chunks(128)
                        .zip(out.par_chunks_mut(128))
                        .try_for_each(|(slot_chunk, out_chunk)| -> eyre::Result<()> {
                            hash_slots_x8_into(slot_chunk, out_chunk);
                            for &(hs, td_val) in out_chunk.iter() {
                                radix
                                    .put_storage_hashed(td_ha, hs, td_val)
                                    .map_err(|e| {
                                        eyre::eyre!("radix put_storage_hashed failed: {e}")
                                    })?;
                            }
                            Ok(())
                        })?;
                } else {
                    hash_slots_x8_into(&plain_keys, &mut out);
                    for &(hs, td_val) in &out {
                        radix
                            .put_storage_hashed(td_ha, hs, td_val)
                            .map_err(|e| eyre::eyre!("radix put_storage_hashed failed: {e}"))?;
                    }
                }
                (out, plain)
            };

            Ok(DirectBundleAccountOut {
                address: *address,
                td_ha,
                is_new_addr_hash,
                was_destroyed: account.was_destroyed(),
                radix_acc,
                trie_acc,
                trie_slots,
                plain_slots,
            })
        };

        let per_account: Vec<DirectBundleAccountOut> = if bundle.state.len() >= 16 {
            let entries: Vec<_> = bundle.state.iter().collect();
            entries
                .par_iter()
                .map(|&(address, account)| commit_one(address, account))
                .collect::<eyre::Result<Vec<_>>>()?
        } else {
            let mut out = Vec::with_capacity(bundle.state.len());
            for (address, account) in &bundle.state {
                out.push(commit_one(address, account)?);
            }
            out
        };

        // 3. Assemble flat DirectHashedTrieBatch, update addr_hash_cache, and collect plain cache updates.
        let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> =
            Vec::with_capacity(per_account.len());
        let mut destroyed: Vec<H256> = Vec::new();
        let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();
        let mut destroyed_addrs: HashSet<Address> = HashSet::default();
        let mut plain_storage_groups: Vec<(Address, Vec<(B256, U256)>)> = Vec::new();
        let mut total_plain_slots = 0usize;

        if update_plain_cache {
            self.plain_accounts.reserve(per_account.len());
        }
        for out in per_account {
            if out.is_new_addr_hash {
                self.addr_hash_cache.insert(out.address, out.td_ha);
            }
            accounts.push((out.td_ha, out.trie_acc));
            if out.was_destroyed {
                destroyed.push(out.td_ha);
            }
            if !out.trie_slots.is_empty() {
                storage.push((out.td_ha, out.trie_slots));
            }
            if update_plain_cache {
                self.plain_accounts.insert(out.address, out.radix_acc);
                if out.was_destroyed {
                    destroyed_addrs.insert(out.address);
                }
                if !out.plain_slots.is_empty() {
                    total_plain_slots += out.plain_slots.len();
                    plain_storage_groups.push((out.address, out.plain_slots));
                }
            }
        }

        // 4. Write-through modified storage slots into 256-shard plain_storage_shards in parallel.
        if update_plain_cache {
            if total_plain_slots >= 256 || !destroyed_addrs.is_empty() {
                let mut work_slices: Vec<(Address, &[(B256, U256)])> = Vec::new();
                for (addr, slots) in &plain_storage_groups {
                    if slots.len() > 512 {
                        for chunk in slots.chunks(512) {
                            work_slices.push((*addr, chunk));
                        }
                    } else {
                        work_slices.push((*addr, slots.as_slice()));
                    }
                }
                let max_chunks = rayon::current_num_threads().clamp(1, 16);
                let worker_buckets: Vec<Vec<Vec<(Address, B256, U256)>>> =
                    if work_slices.len() >= 2 && max_chunks > 1 {
                        let num_chunks = max_chunks.min(work_slices.len()).max(1);
                        let chunk_size = work_slices.len().div_ceil(num_chunks);
                        work_slices
                            .par_chunks(chunk_size)
                            .map(|ws| {
                                let mut buckets: Vec<Vec<(Address, B256, U256)>> =
                                    vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                                for &(addr, slice) in ws {
                                    for &(slot, val) in slice {
                                        buckets[storage_shard(&addr, &slot)]
                                            .push((addr, slot, val));
                                    }
                                }
                                buckets
                            })
                            .collect()
                    } else if !work_slices.is_empty() {
                        let mut buckets: Vec<Vec<(Address, B256, U256)>> =
                            vec![Vec::new(); PLAIN_STORAGE_SHARDS];
                        for (addr, slice) in work_slices {
                            for &(slot, val) in slice {
                                buckets[storage_shard(&addr, &slot)].push((addr, slot, val));
                            }
                        }
                        vec![buckets]
                    } else {
                        Vec::new()
                    };

                let has_destroyed = !destroyed_addrs.is_empty();
                self.plain_storage_shards
                    .par_iter_mut()
                    .enumerate()
                    .for_each(|(s, shard_map)| {
                        if has_destroyed && !shard_map.is_empty() {
                            shard_map.retain(|(addr, _), _| !destroyed_addrs.contains(addr));
                        }
                        let add_count: usize =
                            worker_buckets.iter().map(|wb| wb[s].len()).sum();
                        if add_count > 0 {
                            shard_map.reserve(add_count);
                            for wb in &worker_buckets {
                                for &(addr, slot, val) in &wb[s] {
                                    shard_map.insert((addr, slot), val);
                                }
                            }
                        }
                    });
            } else {
                for (addr, slots) in plain_storage_groups {
                    for (slot, val) in slots {
                        self.insert_plain_storage(addr, slot, val);
                    }
                }
            }
        }

        self.miss_cache.clear();

        Ok(DirectHashedTrieBatch {
            accounts,
            destroyed,
            storage,
        })
    }

    /// Bootstrap a fresh [`TempoDbBoundedTrie`] directly from all canonical hashed accounts and
    /// storage slots persisted in this view's [`EvmdbRadixStore`] (scanning all 256 flushed L2
    /// radix partitions in parallel, or falling back to `HashedAccounts` / `HashedStorages` in
    /// `meta_store` when radix L2 partitions have not yet been flushed, e.g. right after genesis),
    /// returning the verified Ethereum MPT `state_root`.
    pub fn bootstrap_trie_from_radix<B: MerkleSlabBackend>(
        &self,
        trie: &mut TempoDbBoundedTrie<B>,
    ) -> eyre::Result<B256> {
        let sb = self.radix.superblock();
        let has_radix_l2 = sb.partition_gens.iter().any(|&g| g > 0);

        if has_radix_l2 {
            let dir = &self.radix.config().dir;
            let per_part: Vec<(Vec<DiskAccountRecord>, Vec<DiskStorageRecord>)> = (0..PARTITIONS)
                .into_par_iter()
                .filter(|&p| sb.partition_gens[p] > 0)
                .map(|p| {
                    let part_id = u8::try_from(p).expect("partition index < 256");
                    let generation = sb.partition_gens[p];
                    let ps = load_partition_state(dir, part_id, generation, 0).map_err(|e| {
                        eyre::eyre!(
                            "radix load_partition_state(part={part_id}, gen={generation}): {e}"
                        )
                    })?;
                    match ps.file {
                        Some(ref file) => scan_partition_l2(
                            file,
                            part_id,
                            ps.acct_page_count,
                            ps.stor_page_count,
                            usize::try_from(ps.acct_key_count).unwrap_or(0),
                            usize::try_from(ps.stor_key_count).unwrap_or(0),
                        )
                        .map_err(|e| {
                            eyre::eyre!(
                                "radix scan_partition_l2(part={part_id}, gen={generation}): {e}"
                            )
                        }),
                        None => Ok((Vec::new(), Vec::new())),
                    }
                })
                .collect::<eyre::Result<Vec<_>>>()?;

            let total_accts: usize = per_part.iter().map(|(a, _)| a.len()).sum();
            let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> =
                Vec::with_capacity(total_accts);
            let mut acct_idx: HashMap<H256, usize> = HashMap::default();
            let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();

            for (accts, stors) in per_part {
                for rec in accts {
                    if let Some(acct) = rec.to_account() {
                        accounts.push((
                            rec.key(),
                            Some(TempoPrimitivesAccount {
                                nonce: acct.nonce,
                                balance: acct.balance,
                                storage_root: EMPTY_ROOT_HASH,
                                code_hash: acct.code_hash,
                            }),
                        ));
                    }
                }
                for rec in stors {
                    if let Some(val) = rec.to_value() {
                        let ha = H256(rec.hashed_addr);
                        let hs = H256(rec.hashed_slot);
                        if let Some(&idx) = acct_idx.get(&ha) {
                            storage[idx].1.push((hs, val));
                        } else {
                            let idx = storage.len();
                            acct_idx.insert(ha, idx);
                            storage.push((ha, vec![(hs, val)]));
                        }
                    }
                }
            }

            if accounts.is_empty() && storage.is_empty() {
                return trie.state_root();
            }
            return trie.apply_prehashed_direct_delta(
                sb.checkpoint_block,
                DirectHashedTrieBatch {
                    accounts,
                    destroyed: Vec::new(),
                    storage,
                },
            );
        }

        if let Some(ref meta) = self.meta_store {
            let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> = Vec::new();
            let mut acct_idx: HashMap<H256, usize> = HashMap::default();
            let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();

            let acct_iter = meta
                .scan_table(Tables::HashedAccounts as u8)
                .map_err(|e| eyre::eyre!("meta scan HashedAccounts failed: {e}"))?;
            for item in acct_iter {
                let (dk, dv) =
                    item.map_err(|e| eyre::eyre!("meta HashedAccounts iter failed: {e}"))?;
                if dk.len() != 32 {
                    continue;
                }
                let mut ha = [0u8; 32];
                ha.copy_from_slice(&dk);
                let acct = RethAccount::decompress(&dv)
                    .map_err(|e| eyre::eyre!("decompress HashedAccounts failed: {e}"))?;
                accounts.push((
                    H256(ha),
                    Some(TempoPrimitivesAccount {
                        nonce: acct.nonce,
                        balance: alloy_u256_to_td(acct.balance),
                        storage_root: EMPTY_ROOT_HASH,
                        code_hash: acct
                            .bytecode_hash
                            .map(|h| H256(h.0))
                            .unwrap_or(EMPTY_CODE_HASH),
                    }),
                ));
            }

            let stor_iter = meta
                .scan_table(Tables::HashedStorages as u8)
                .map_err(|e| eyre::eyre!("meta scan HashedStorages failed: {e}"))?;
            let mut full_val = Vec::with_capacity(64);
            for item in stor_iter {
                let (dk, dv) =
                    item.map_err(|e| eyre::eyre!("meta HashedStorages iter failed: {e}"))?;
                if dk.len() != 64 {
                    continue;
                }
                let mut ha = [0u8; 32];
                let mut hs = [0u8; 32];
                ha.copy_from_slice(&dk[..32]);
                hs.copy_from_slice(&dk[32..64]);
                full_val.clear();
                full_val.extend_from_slice(&hs);
                full_val.extend_from_slice(&dv);
                let entry = StorageEntry::decompress(&full_val)
                    .map_err(|e| eyre::eyre!("decompress HashedStorages failed: {e}"))?;
                if !entry.value.is_zero() {
                    let td_ha = H256(ha);
                    let td_hs = H256(hs);
                    let td_val = alloy_u256_to_td(entry.value);
                    if let Some(&idx) = acct_idx.get(&td_ha) {
                        storage[idx].1.push((td_hs, td_val));
                    } else {
                        let idx = storage.len();
                        acct_idx.insert(td_ha, idx);
                        storage.push((td_ha, vec![(td_hs, td_val)]));
                    }
                }
            }

            if !accounts.is_empty() || !storage.is_empty() {
                return trie.apply_prehashed_direct_delta(
                    meta.checkpoint_block(),
                    DirectHashedTrieBatch {
                        accounts,
                        destroyed: Vec::new(),
                        storage,
                    },
                );
            }
        }

        trie.state_root()
    }

    #[inline]
    fn get_account_internal(&self, address: &Address) -> Result<Option<AccountWithRoot>, String> {
        if let Some(&hit) = self.plain_accounts.get(address) {
            return Ok(hit);
        }
        let sidx = ShardedMissCache::acct_shard(address);
        if self.miss_cache.has_entries.load(Ordering::Acquire)
            && let Some(&hit) = self.miss_cache.shards[sidx].read().accounts.get(address)
        {
            return Ok(hit);
        }
        let ha = self
            .addr_hash_cache
            .get(address)
            .copied()
            .unwrap_or_else(|| H256(keccak256(address.as_slice()).0));
        if let Some(&hit) = self.prefetched_accounts.get(&ha) {
            return Ok(hit);
        }
        self.miss_cache.miss_keys.fetch_add(1, Ordering::Relaxed);
        let (acct, _hint) = self
            .radix
            .get_account_hashed_with_hint(&ha)
            .map_err(|e| format!("radix get_account_hashed failed: {e}"))?;
        {
            let mut g = self.miss_cache.shards[sidx].write();
            g.accounts.insert(*address, acct);
            self.miss_cache.has_entries.store(true, Ordering::Release);
        }
        Ok(acct)
    }

    #[inline]
    fn get_storage_internal(&self, address: Address, slot: B256) -> Result<U256, String> {
        if let Some(hit) = self.get_plain_storage(&address, &slot) {
            return Ok(hit);
        }
        let sidx = ShardedMissCache::stor_shard(&address, &slot);
        if self.miss_cache.has_entries.load(Ordering::Acquire)
            && let Some(&hit) = self.miss_cache.shards[sidx]
                .read()
                .storage
                .get(&(address, slot))
        {
            return Ok(hit);
        }
        let ha = self
            .addr_hash_cache
            .get(&address)
            .copied()
            .unwrap_or_else(|| H256(keccak256(address.as_slice()).0));
        let hs = H256(keccak256(slot.as_slice()).0);
        if let Some(&hit) = self.prefetched_storage.get(&(ha, hs)) {
            return Ok(hit);
        }
        self.miss_cache.miss_keys.fetch_add(1, Ordering::Relaxed);
        let (val_opt, _hint) = self
            .radix
            .get_storage_hashed_with_hint(&ha, &hs)
            .map_err(|e| format!("radix get_storage_hashed failed: {e}"))?;
        let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
        {
            let mut g = self.miss_cache.shards[sidx].write();
            g.storage.insert((address, slot), val);
            self.miss_cache.has_entries.store(true, Ordering::Release);
        }
        Ok(val)
    }

    #[inline]
    fn get_bytecode_internal(&self, code_hash: &B256) -> Result<Option<RethBytecode>, String> {
        if let Some(hit) = self.bytecodes.get(code_hash) {
            return Ok(Some(hit.clone()));
        }
        if *code_hash == B256::from(EMPTY_CODE_HASH.0) || code_hash.is_zero() {
            return Ok(None);
        }
        let sidx = ShardedMissCache::code_shard(code_hash);
        if self.miss_cache.has_entries.load(Ordering::Acquire)
            && let Some(hit) = self.miss_cache.shards[sidx].read().bytecodes.get(code_hash)
        {
            return Ok(Some(hit.clone()));
        }
        let raw = self
            .radix
            .get_code(&H256(code_hash.0))
            .map_err(|e| format!("radix get_code failed: {e}"))?;
        let decoded = raw.map(|b| RethBytecode::new_raw(Bytes::from(b)));
        if let Some(ref bc) = decoded {
            let mut g = self.miss_cache.shards[sidx].write();
            g.bytecodes.insert(*code_hash, bc.clone());
            self.miss_cache.has_entries.store(true, Ordering::Release);
        }
        Ok(decoded)
    }

    #[inline]
    fn get_block_hash_internal(&self, number: u64) -> Result<Option<B256>, String> {
        if let Some(&h) = self.block_hashes.get(&number) {
            return Ok(Some(h));
        }
        if let Some(ref meta) = self.meta_store {
            let tid = Tables::CanonicalHeaders as u8;
            let key = number.to_be_bytes();
            if let Some(raw) = meta
                .get(tid, &key)
                .map_err(|e| format!("meta CanonicalHeaders get failed: {e}"))?
            {
                let h = B256::decompress(&raw)
                    .map_err(|e| format!("decompress CanonicalHeaders failed: {e}"))?;
                return Ok(Some(h));
            }
        }
        Ok(None)
    }
}

// ============================================================================
// Direct evm2::evm::DatabaseRef implementation (ZERO Reth wrappers!)
// ============================================================================

impl DatabaseRef for EvmdbRadixStateView {
    type Error = RadixViewError;

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        let Some(acct) = self.get_account_internal(address).map_err(RadixViewError)? else {
            return Ok(None);
        };
        let code = if !acct.code_hash.is_zero() && acct.code_hash != EMPTY_CODE_HASH {
            let ch = B256::from(acct.code_hash.0);
            self.bytecodes.get(&ch).map(|c| c.0.clone())
        } else {
            None
        };
        Ok(Some(radix_account_to_evm2(&acct, code)))
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        let code = self
            .get_bytecode_internal(code_hash)
            .map_err(RadixViewError)?;
        Ok(code.map(|c| c.0).unwrap_or_default())
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        let slot = B256::from(key.to_be_bytes::<32>());
        self.get_storage_internal(*address, slot)
            .map_err(RadixViewError)
    }

    #[inline]
    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        let bn: u64 = (*number).try_into().unwrap_or(u64::MAX);
        Ok(self
            .get_block_hash_internal(bn)
            .map_err(RadixViewError)?
            .unwrap_or(B256::ZERO))
    }
}

// ============================================================================
// Direct Reth StateProvider implementation (ZERO DbTx / DbDupCursorRO!)
// ============================================================================

impl BlockHashReader for EvmdbRadixStateView {
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        self.get_block_hash_internal(number)
            .map_err(|e| ProviderError::Database(reth_db_api::DatabaseError::Other(e)))
    }

    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        let mut out = Vec::with_capacity(end.saturating_sub(start) as usize);
        for n in start..end {
            if let Some(h) = self.block_hash(n)? {
                out.push(h);
            }
        }
        Ok(out)
    }
}

impl AccountReader for EvmdbRadixStateView {
    #[inline]
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<RethAccount>> {
        let acct = self
            .get_account_internal(address)
            .map_err(|e| ProviderError::Database(reth_db_api::DatabaseError::Other(e)))?;
        Ok(acct.as_ref().map(radix_account_to_reth))
    }
}

impl BytecodeReader for EvmdbRadixStateView {
    #[inline]
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<RethBytecode>> {
        self.get_bytecode_internal(code_hash)
            .map_err(|e| ProviderError::Database(reth_db_api::DatabaseError::Other(e)))
    }
}

impl StateRootProvider for EvmdbRadixStateView {
    fn state_root(&self, _hashed_state: HashedPostState) -> ProviderResult<B256> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn state_root_with_updates(
        &self,
        _hashed_state: HashedPostState,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn state_root_from_nodes_with_updates(
        &self,
        _input: TrieInputSorted,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl StorageRootProvider for EvmdbRadixStateView {
    fn storage_root(&self, _address: Address, _hashed_storage: HashedStorage) -> ProviderResult<B256> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn storage_proof(
        &self,
        _address: Address,
        _slot: B256,
        _hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageProof> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn storage_multiproof(
        &self,
        _address: Address,
        _slots: &[B256],
        _hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageMultiProof> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl StateProofProvider for EvmdbRadixStateView {
    fn proof(&self, _address: Address, _slots: &[B256]) -> ProviderResult<AccountProof> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn multiproof_v2(
        &self,
        _targets: MultiProofTargetsV2,
        _requires_masks: bool,
    ) -> ProviderResult<DecodedMultiProofV2> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn witness(
        &self,
        _target: HashedPostState,
        _mode: ExecutionWitnessMode,
    ) -> ProviderResult<Vec<Bytes>> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl HashedPostStateProvider for EvmdbRadixStateView {
    fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
        Ok(HashedPostState::from_bundle_state::<reth_trie::KeccakKeyHasher>(
            bundle_state.state(),
        ))
    }
}

impl StateProvider for EvmdbRadixStateView {
    #[inline]
    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        let val = self
            .get_storage_internal(account, storage_key)
            .map_err(|e| ProviderError::Database(reth_db_api::DatabaseError::Other(e)))?;
        if val.is_zero() {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }
}

/// Zero-clone borrowed handle to `EvmdbRadixStateView` implementing Reth's `StateProvider`
/// and `evm2::evm::DatabaseRef` without copying prefetched RAM maps on every block.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedRadixStateView<'a>(pub &'a EvmdbRadixStateView);

impl DatabaseRef for BorrowedRadixStateView<'_> {
    type Error = RadixViewError;

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.0.get_account(address)
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        self.0.get_code_by_hash(code_hash)
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        self.0.get_storage(address, key)
    }

    #[inline]
    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        self.0.get_block_hash(number)
    }
}

impl BlockHashReader for BorrowedRadixStateView<'_> {
    #[inline]
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        self.0.block_hash(number)
    }

    #[inline]
    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        self.0.canonical_hashes_range(start, end)
    }
}

impl AccountReader for BorrowedRadixStateView<'_> {
    #[inline]
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<RethAccount>> {
        self.0.basic_account(address)
    }
}

impl BytecodeReader for BorrowedRadixStateView<'_> {
    #[inline]
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<RethBytecode>> {
        self.0.bytecode_by_hash(code_hash)
    }
}

impl StateRootProvider for BorrowedRadixStateView<'_> {
    fn state_root(&self, hashed_state: HashedPostState) -> ProviderResult<B256> {
        self.0.state_root(hashed_state)
    }

    fn state_root_with_updates(
        &self,
        hashed_state: HashedPostState,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.0.state_root_with_updates(hashed_state)
    }

    fn state_root_from_nodes_with_updates(
        &self,
        input: TrieInputSorted,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.0.state_root_from_nodes_with_updates(input)
    }
}

impl StorageRootProvider for BorrowedRadixStateView<'_> {
    fn storage_root(&self, address: Address, hashed_storage: HashedStorage) -> ProviderResult<B256> {
        self.0.storage_root(address, hashed_storage)
    }

    fn storage_proof(
        &self,
        address: Address,
        slot: B256,
        hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageProof> {
        self.0.storage_proof(address, slot, hashed_storage)
    }

    fn storage_multiproof(
        &self,
        address: Address,
        slots: &[B256],
        hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageMultiProof> {
        self.0.storage_multiproof(address, slots, hashed_storage)
    }
}

impl StateProofProvider for BorrowedRadixStateView<'_> {
    fn proof(&self, address: Address, slots: &[B256]) -> ProviderResult<AccountProof> {
        self.0.proof(address, slots)
    }

    fn multiproof_v2(
        &self,
        targets: MultiProofTargetsV2,
        requires_masks: bool,
    ) -> ProviderResult<DecodedMultiProofV2> {
        self.0.multiproof_v2(targets, requires_masks)
    }

    fn witness(
        &self,
        target: HashedPostState,
        mode: ExecutionWitnessMode,
    ) -> ProviderResult<Vec<Bytes>> {
        self.0.witness(target, mode)
    }
}

impl HashedPostStateProvider for BorrowedRadixStateView<'_> {
    fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
        self.0.hashed_post_state(bundle_state)
    }
}

impl StateProvider for BorrowedRadixStateView<'_> {
    #[inline]
    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        self.0.storage(account, storage_key)
    }
}

// ============================================================================
// Cooperative Batched Speculative Miss-Collecting View (ZERO calldata hardcoding!)
// ============================================================================

/// Read-only speculative state view that serves already-prefetched accounts/slots from RAM
/// and records every cold uncached access into `misses` WITHOUT issuing any disk I/O.
///
/// Used by cooperative wave-based speculative prewarm to discover arbitrary dynamic EVM storage
/// slots (Vaults, StablecoinDEX orderbooks/ticks, Zone portals, Keychain auth, MPP channels,
/// TIP-20 balances) purely by running the real EVM bytecode/precompiles, then fetching all
/// discovered keys in ONE batched `io_uring` `prefetch_state_keys` call per wave!
#[derive(Clone, Debug)]
pub struct SpeculativeMissView<'a> {
    view: &'a EvmdbRadixStateView,
    misses: Arc<Mutex<Vec<StateKey>>>,
}

impl<'a> SpeculativeMissView<'a> {
    /// Drain all cold uncached `StateKey`s recorded during this speculative wave.
    pub fn take_misses(&self) -> Vec<StateKey> {
        std::mem::take(&mut *self.misses.lock())
    }

    /// Number of cold uncached misses recorded so far.
    pub fn miss_count(&self) -> usize {
        self.misses.lock().len()
    }
}

impl BlockHashReader for SpeculativeMissView<'_> {
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        self.view.block_hash(number)
    }

    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        self.view.canonical_hashes_range(start, end)
    }
}

impl AccountReader for SpeculativeMissView<'_> {
    #[inline]
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<RethAccount>> {
        if let Some(hit) = self.view.plain_accounts.get(address) {
            return Ok(hit.as_ref().map(radix_account_to_reth));
        }
        let ha = H256(keccak256(address.as_slice()).0);
        if let Some(hit) = self.view.prefetched_accounts.get(&ha) {
            return Ok(hit.as_ref().map(radix_account_to_reth));
        }
        self.misses
            .lock()
            .push(StateKey::Account(tempodb_primitives::Address(address.0.0)));
        Ok(None)
    }
}

impl BytecodeReader for SpeculativeMissView<'_> {
    #[inline]
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<RethBytecode>> {
        self.view.bytecode_by_hash(code_hash)
    }
}

impl StateRootProvider for SpeculativeMissView<'_> {
    fn state_root(&self, _hashed_state: HashedPostState) -> ProviderResult<B256> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn state_root_with_updates(
        &self,
        _hashed_state: HashedPostState,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn state_root_from_nodes_with_updates(
        &self,
        _input: TrieInputSorted,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl StorageRootProvider for SpeculativeMissView<'_> {
    fn storage_root(&self, _address: Address, _hashed_storage: HashedStorage) -> ProviderResult<B256> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn storage_proof(
        &self,
        _address: Address,
        _slot: B256,
        _hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageProof> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn storage_multiproof(
        &self,
        _address: Address,
        _slots: &[B256],
        _hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageMultiProof> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl StateProofProvider for SpeculativeMissView<'_> {
    fn proof(&self, _address: Address, _slots: &[B256]) -> ProviderResult<AccountProof> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn multiproof_v2(
        &self,
        _targets: MultiProofTargetsV2,
        _requires_masks: bool,
    ) -> ProviderResult<DecodedMultiProofV2> {
        Err(ProviderError::UnsupportedProvider)
    }

    fn witness(
        &self,
        _target: HashedPostState,
        _mode: ExecutionWitnessMode,
    ) -> ProviderResult<Vec<Bytes>> {
        Err(ProviderError::UnsupportedProvider)
    }
}

impl HashedPostStateProvider for SpeculativeMissView<'_> {
    fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
        self.view.hashed_post_state(bundle_state)
    }
}

impl StateProvider for SpeculativeMissView<'_> {
    #[inline]
    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        if let Some(hit) = self.view.get_plain_storage(&account, &storage_key) {
            return Ok(if hit.is_zero() { None } else { Some(hit) });
        }
        let ha = H256(keccak256(account.as_slice()).0);
        let hs = H256(keccak256(storage_key.as_slice()).0);
        if let Some(&hit) = self.view.prefetched_storage.get(&(ha, hs)) {
            return Ok(if hit.is_zero() { None } else { Some(hit) });
        }
        self.misses.lock().push(StateKey::Storage {
            addr: tempodb_primitives::Address(account.0.0),
            slot: H256(storage_key.0),
        });
        Ok(None)
    }
}

// ============================================================================
// Bounded-RAM CLOCK EvmdbTrie Wrapper with Co-Located Reveal Hint Support
// ============================================================================

/// Bounded-RAM CLOCK `EvmdbTrie` adapter accepting Reth `HashedPostState` deltas and
/// co-located Merkle reveal hints from `EvmdbRadixStateView`.
#[derive(Debug)]
pub struct TempoDbBoundedTrie<B: MerkleSlabBackend = DiskMerkleSlabs> {
    inner: EvmdbTrie<B>,
}

impl TempoDbBoundedTrie<DiskMerkleSlabs> {
    /// Open or create an on-disk bounded-RAM CLOCK `EvmdbTrie` at `dir`.
    pub fn open_dir(dir: impl AsRef<Path>, config: EvmdbTrieConfig) -> eyre::Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let backend = DiskMerkleSlabs::open(dir)
            .map_err(|e| eyre::eyre!("open DiskMerkleSlabs at {}: {e}", dir.display()))?;
        let inner = EvmdbTrie::new(config, backend)
            .map_err(|e| eyre::eyre!("init EvmdbTrie: {e}"))?;
        Ok(Self { inner })
    }

    /// Cold-reopen an existing checkpointed `EvmdbTrie` from `dir`.
    pub fn reopen_dir(
        dir: impl AsRef<Path>,
        config: EvmdbTrieConfig,
    ) -> eyre::Result<(Self, SlabCheckpointMeta)> {
        let (inner, meta) = EvmdbTrie::reopen_from_dir(dir.as_ref(), config)
            .map_err(|e| eyre::eyre!("reopen EvmdbTrie: {e}"))?;
        Ok((Self { inner }, meta))
    }
}

impl<B: MerkleSlabBackend> TempoDbBoundedTrie<B> {
    /// Wrap an existing `EvmdbTrie<B>`.
    pub fn new(inner: EvmdbTrie<B>) -> Self {
        Self { inner }
    }

    #[inline]
    pub fn inner(&self) -> &EvmdbTrie<B> {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut EvmdbTrie<B> {
        &mut self.inner
    }

    /// Pre-populate co-located Merkle reveal hints (zero extra NVMe I/O on cold MPT reveal!).
    #[inline]
    pub fn prepopulate_reveal_hints(&mut self, hints: &[(H256, Vec<SubtreeSummary>)]) {
        self.inner.prepopulate_reveal_hints(hints);
    }

    /// Apply a Reth `HashedPostState` atomically to the bounded-RAM CLOCK `EvmdbTrie` and return
    /// the bit-exact Ethereum MPT `state_root`.
    pub fn apply_hashed_post_state(
        &mut self,
        block_num: u64,
        post_state: &HashedPostState,
    ) -> eyre::Result<B256> {
        let mut delta = HashedStateDelta::new();
        for (&ha, hs) in &post_state.storages {
            let td_ha = H256(ha.0);
            for (&slot, &val) in &hs.storage {
                delta.put_slot(td_ha, H256(slot.0), alloy_u256_to_td(val));
            }
        }
        for (&ha, acct_opt) in &post_state.accounts {
            let td_ha = H256(ha.0);
            match acct_opt {
                Some(acct) => {
                    let td_acct = TempoPrimitivesAccount {
                        nonce: acct.nonce,
                        balance: alloy_u256_to_td(acct.balance),
                        storage_root: EMPTY_ROOT_HASH,
                        code_hash: acct
                            .bytecode_hash
                            .map(|h| H256(h.0))
                            .unwrap_or(EMPTY_CODE_HASH),
                    };
                    delta.put_account(td_ha, td_acct);
                }
                None => {
                    delta.delete_account(td_ha);
                }
            }
        }
        let root = self
            .inner
            .apply_hashed_delta(block_num, &delta)
            .map_err(|e| eyre::eyre!("EvmdbTrie::apply_hashed_delta failed: {e}"))?;
        Ok(B256::from(root.0))
    }

    /// Apply a pre-hashed flat [`DirectHashedTrieBatch`] atomically to the bounded-RAM CLOCK
    /// `EvmdbTrie` with zero intermediate `HashedPostState`, `HashedStateDelta`, or SipHash
    /// map copies and return the bit-exact Ethereum MPT `state_root`.
    pub fn apply_prehashed_direct_delta(
        &mut self,
        block_num: u64,
        batch: DirectHashedTrieBatch,
    ) -> eyre::Result<B256> {
        let root = self
            .inner
            .apply_prehashed_flat_delta(
                block_num,
                &batch.accounts,
                &batch.destroyed,
                batch.storage,
            )
            .map_err(|e| eyre::eyre!("EvmdbTrie::apply_prehashed_flat_delta failed: {e}"))?;
        Ok(B256::from(root.0))
    }

    /// Speculatively compute the exact post-block Ethereum MPT `state_root` for a pre-hashed flat
    /// [`DirectHashedTrieBatch`] without mutating committed trie state (used by
    /// `TempoPayloadBuilder` and live `EngineTree` preview paths).
    pub fn preview_prehashed_direct_root(
        &mut self,
        block_num: u64,
        batch: DirectHashedTrieBatch,
    ) -> eyre::Result<B256> {
        let root = self
            .inner
            .preview_prehashed_flat_root(
                block_num,
                &batch.accounts,
                &batch.destroyed,
                batch.storage,
            )
            .map_err(|e| eyre::eyre!("EvmdbTrie::preview_prehashed_flat_root failed: {e}"))?;
        Ok(B256::from(root.0))
    }

    /// Compute (or return the cached) current Ethereum MPT `state_root` of this bounded trie.
    pub fn state_root(&mut self) -> eyre::Result<B256> {
        let root = self
            .inner
            .state_root()
            .map_err(|e| eyre::eyre!("EvmdbTrie::state_root failed: {e}"))?;
        Ok(B256::from(root.0))
    }

    /// Bootstrap this bounded trie from `HashedAccounts` and `HashedStorages` in a committed
    /// Reth `DbTx` (e.g. right after genesis init), returning the verified Ethereum MPT
    /// `state_root`.
    pub fn bootstrap_from_db_tx<TX: DbTx>(&mut self, tx: &TX, block_num: u64) -> eyre::Result<B256> {
        let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> = Vec::new();
        {
            let mut cursor = tx.cursor_read::<HashedAccounts>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, acct) = entry?;
                accounts.push((
                    H256(hashed_addr.0),
                    Some(TempoPrimitivesAccount {
                        nonce: acct.nonce,
                        balance: alloy_u256_to_td(acct.balance),
                        storage_root: EMPTY_ROOT_HASH,
                        code_hash: acct
                            .bytecode_hash
                            .map(|h| H256(h.0))
                            .unwrap_or(EMPTY_CODE_HASH),
                    }),
                ));
            }
        }

        let mut acct_idx: HashMap<H256, usize> = HashMap::default();
        let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();
        {
            let mut cursor = tx.cursor_read::<HashedStorages>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, slot) = entry?;
                if !slot.value.is_zero() {
                    let td_ha = H256(hashed_addr.0);
                    let td_hs = H256(slot.key.0);
                    let td_val = alloy_u256_to_td(slot.value);
                    if let Some(&idx) = acct_idx.get(&td_ha) {
                        storage[idx].1.push((td_hs, td_val));
                    } else {
                        let idx = storage.len();
                        acct_idx.insert(td_ha, idx);
                        storage.push((td_ha, vec![(td_hs, td_val)]));
                    }
                }
            }
        }

        if accounts.is_empty() && storage.is_empty() {
            return self.state_root();
        }
        self.apply_prehashed_direct_delta(
            block_num,
            DirectHashedTrieBatch {
                accounts,
                destroyed: Vec::new(),
                storage,
            },
        )
    }

    /// Bootstrap BOTH `EvmdbRadixStore` (accounts, storage, bytecodes) and this bounded `EvmdbTrie`
    /// from an existing read-only Reth `DbTx` (e.g. genesis state written through `TempoDbTxMut`)
    /// and return the resulting MPT `state_root`.
    pub fn bootstrap_radix_and_trie_from_db_tx<TX: DbTx>(
        &mut self,
        radix: &EvmdbRadixStore,
        tx: &TX,
        block_num: u64,
    ) -> eyre::Result<B256> {
        {
            let mut cursor = tx.cursor_read::<reth_db_api::tables::Bytecodes>()?;
            for entry in cursor.walk(None)? {
                let (_code_hash, bytecode) = entry?;
                let raw = bytecode.original_bytes();
                if !raw.is_empty() {
                    radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix bootstrap put_code failed: {e}"))?;
                }
            }
        }

        let mut accounts: Vec<(H256, Option<TempoPrimitivesAccount>)> = Vec::new();
        {
            let mut cursor = tx.cursor_read::<HashedAccounts>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, acct) = entry?;
                let td_ha = H256(hashed_addr.0);
                let radix_acc = reth_account_to_radix(&acct, EMPTY_ROOT_HASH);
                radix
                    .put_account_hashed(td_ha, Some(radix_acc))
                    .map_err(|e| eyre::eyre!("radix bootstrap put_account_hashed failed: {e}"))?;
                accounts.push((
                    td_ha,
                    Some(TempoPrimitivesAccount {
                        nonce: acct.nonce,
                        balance: alloy_u256_to_td(acct.balance),
                        storage_root: EMPTY_ROOT_HASH,
                        code_hash: acct
                            .bytecode_hash
                            .map(|h| H256(h.0))
                            .unwrap_or(EMPTY_CODE_HASH),
                    }),
                ));
            }
        }

        let mut acct_idx: HashMap<H256, usize> = HashMap::default();
        let mut storage: Vec<(H256, Vec<(H256, TdU256)>)> = Vec::new();
        {
            let mut cursor = tx.cursor_read::<HashedStorages>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, slot) = entry?;
                if !slot.value.is_zero() {
                    let td_ha = H256(hashed_addr.0);
                    let td_hs = H256(slot.key.0);
                    let td_val = alloy_u256_to_td(slot.value);
                    radix
                        .put_storage_hashed(td_ha, td_hs, td_val)
                        .map_err(|e| eyre::eyre!("radix bootstrap put_storage_hashed failed: {e}"))?;
                    if let Some(&idx) = acct_idx.get(&td_ha) {
                        storage[idx].1.push((td_hs, td_val));
                    } else {
                        let idx = storage.len();
                        acct_idx.insert(td_ha, idx);
                        storage.push((td_ha, vec![(td_hs, td_val)]));
                    }
                }
            }
        }

        if accounts.is_empty() && storage.is_empty() {
            return self.state_root();
        }
        self.apply_prehashed_direct_delta(
            block_num,
            DirectHashedTrieBatch {
                accounts,
                destroyed: Vec::new(),
                storage,
            },
        )
    }

    /// Enforce strict RAM budget via CLOCK eviction of cold subtrees & reveal hints.
    pub fn enforce_ram_budget(&mut self, block_num: u64) -> eyre::Result<u64> {
        self.inner
            .enforce_ram_budget(block_num)
            .map_err(|e| eyre::eyre!("EvmdbTrie::enforce_ram_budget failed: {e}"))
    }

    /// Checkpoint resident dirty trie subtrees to immutable Merkle slabs on disk.
    pub fn checkpoint_to_slabs(
        &mut self,
        block_num: u64,
        block_hash: B256,
    ) -> eyre::Result<SlabCheckpointMeta> {
        self.inner
            .checkpoint_to_slabs(block_num, H256(block_hash.0))
            .map_err(|e| eyre::eyre!("EvmdbTrie::checkpoint_to_slabs failed: {e}"))
    }

    #[inline]
    pub fn stats(&self) -> EvmdbTrieStats {
        self.inner.stats()
    }

    #[inline]
    pub fn resident_ram_bytes(&self) -> usize {
        self.inner.resident_ram_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TempoDb, TempoDbConfig, TempoDbEnv};
    use reth_db_api::{
        database::Database,
        tables::CanonicalHeaders,
        transaction::DbTxMut,
    };
    use tempfile::TempDir;

    #[test]
    fn tempo_db_bypass_enum_and_radix_state_view_with_hints_and_bounded_trie() {
        let dir = TempDir::new().unwrap();
        let cfg = TempoDbConfig::default()
            .with_o_direct(false)
            .with_radix_prefer_uring(false)
            .with_radix_page_cache_pages(0);
        let env = Arc::new(TempoDbEnv::open_with_config(dir.path(), cfg).unwrap());
        let db = TempoDb::evmdb(env.clone());

        assert!(db.is_evmdb());
        assert!(db.as_mdbx().is_none());
        let radix = db.as_evmdb_radix().expect("TempoDb::Evmdb must expose radix fast-path");

        // 1. Metadata table via Reth Database trait on TempoDb enum.
        let b1_hash = B256::repeat_byte(0x11);
        {
            let tx = db.tx_mut().unwrap();
            tx.put::<CanonicalHeaders>(1, b1_hash).unwrap();
            tx.commit().unwrap();
        }
        {
            let tx = db.tx().unwrap();
            assert_eq!(tx.get::<CanonicalHeaders>(1).unwrap(), Some(b1_hash));
        }

        // 2. Bulk ingest canonical state directly into EvmdbRadixStore (256-partition L2).
        let addr = Address::repeat_byte(0xAA);
        let slot = B256::from(U256::from(7));
        let val = U256::from(0xDEAD_BEEFu64);
        let ha = H256(keccak256(addr.as_slice()).0);
        let hs = H256(keccak256(slot.as_slice()).0);
        let code_bytes = vec![0x60u8, 0x00, 0x60, 0x00, 0xF3];
        let code_hash = radix.put_code(&code_bytes).unwrap();

        let acct = AccountWithRoot {
            nonce: 42,
            balance: alloy_u256_to_td(U256::from(1_000_000u64)),
            code_hash,
            storage_root: EMPTY_ROOT_HASH,
        };
        radix
            .bulk_ingest_accounts_and_storage(
                vec![DiskAccountRecord::present(ha, acct)],
                vec![DiskStorageRecord::new(ha, hs, alloy_u256_to_td(val))],
                1,
                H256(b1_hash.0),
                EMPTY_ROOT_HASH,
                1,
            )
            .unwrap();
        env.mark_radix_populated();

        // 3. SpeculativeMissView discovers cold keys without disk I/O, then prefetch_state_keys
        //    fetches BOTH state values AND co-located PageRevealHints!
        let mut view = db.state_view().expect("state_view");
        let miss_view = view.speculative_miss_view();
        assert_eq!(AccountReader::basic_account(&miss_view, &addr).unwrap(), None);
        assert_eq!(StateProvider::storage(&miss_view, addr, slot).unwrap(), None);
        let misses = miss_view.take_misses();
        assert_eq!(misses.len(), 2);

        let report = view.prefetch_state_keys(&misses).unwrap();
        assert_eq!(report.fetched_accounts, 1);
        assert_eq!(report.fetched_storage, 1);
        assert!(report.reveal_hints_collected >= 2, "expected co-located PageRevealHints");
        assert_eq!(report.bytecodes_loaded, 1);

        // 4. Direct evm2::evm::DatabaseRef + Reth StateProvider reads hit prefetched RAM view!
        let evm_acc = DatabaseRef::get_account(&view, &addr).unwrap().unwrap();
        assert_eq!(evm_acc.nonce, 42);
        assert_eq!(evm_acc.balance, U256::from(1_000_000u64));
        assert_eq!(
            DatabaseRef::get_storage(&view, &addr, &U256::from(7)).unwrap(),
            val
        );
        assert_eq!(
            DatabaseRef::get_block_hash(&view, &U256::from(1)).unwrap(),
            b1_hash
        );
        assert_eq!(
            StateProvider::storage(&view, addr, slot).unwrap(),
            Some(val)
        );
        assert_eq!(
            AccountReader::basic_account(&view, &addr).unwrap().unwrap().nonce,
            42
        );

        // 5. Bounded-RAM CLOCK EvmdbTrie checkpoint + cold reopen preserves bit-exact state_root!
        let mut post = HashedPostState::default();
        post.accounts.insert(
            B256::from(ha.0),
            Some(radix_account_to_reth(&acct)),
        );
        let mut hs_map = HashedStorage::default();
        hs_map.storage.insert(B256::from(hs.0), val);
        post.storages.insert(B256::from(ha.0), hs_map);

        let trie_cfg = EvmdbTrieConfig {
            max_ram_bytes: 64 * 1024 * 1024,
            worker_threads: 2,
            nodes_per_shard: 256,
            large_storage_threshold: 256,
        };
        let mut trie = TempoDbBoundedTrie::open_dir(env.trie_dir(), trie_cfg).unwrap();
        let root1 = trie.apply_hashed_post_state(1, &post).unwrap();
        assert_ne!(root1, B256::ZERO);
        trie.checkpoint_to_slabs(1, b1_hash).unwrap();
        drop(trie);

        let (_reopened, meta) = TempoDbBoundedTrie::reopen_dir(env.trie_dir(), trie_cfg).unwrap();
        assert_eq!(B256::from(meta.state_root.0), root1);
        assert_eq!(meta.block_num, 1);

        // Extra check: StateKey::AccountHashed & StorageHashed paths work cleanly too.
        view.clear_block_prefetch();
        let r2 = view
            .prefetch_state_keys(&[
                StateKey::AccountHashed(ha),
                StateKey::StorageHashed {
                    hashed_addr: ha,
                    hashed_slot: hs,
                },
            ])
            .unwrap();
        assert_eq!(r2.fetched_accounts, 1);
        assert_eq!(r2.fetched_storage, 1);
    }

    #[test]
    fn prefetch_hints_parallel_and_evm2_plan_with_256_shards() {
        let dir = TempDir::new().unwrap();
        let cfg = TempoDbConfig::default()
            .with_o_direct(false)
            .with_radix_prefer_uring(false)
            .with_radix_page_cache_pages(0);
        let env = Arc::new(TempoDbEnv::open_with_config(dir.path(), cfg).unwrap());
        let db = TempoDb::evmdb(env.clone());
        let radix = db.as_evmdb_radix().unwrap();

        let code_bytes = vec![0x60u8, 0x2A, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3];
        let code_hash = radix.put_code(&code_bytes).unwrap();

        let mut acct_records = Vec::new();
        let mut stor_records = Vec::new();
        let mut addrs = Vec::new();
        let mut slots = Vec::new();

        for i in 0u32..300 {
            let mut raw = [0u8; 20];
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(raw);
            let ha = H256(keccak256(addr.as_slice()).0);
            let acct = AccountWithRoot {
                nonce: i as u64 + 1,
                balance: alloy_u256_to_td(U256::from(10_000u64 + i as u64)),
                code_hash: if i % 50 == 0 { code_hash } else { EMPTY_CODE_HASH },
                storage_root: EMPTY_ROOT_HASH,
            };
            acct_records.push(DiskAccountRecord::present(ha, acct));
            addrs.push(addr);

            // Two storage slots per account (one sequential, one hashed mapping slot) -> 600 slots.
            let s0 = B256::from(U256::from(i));
            let s1 = keccak256(s0);
            for (k, slot) in [s0, s1].into_iter().enumerate() {
                let hs = H256(keccak256(slot.as_slice()).0);
                let val = U256::from((i as u64 + 1) * 1000 + k as u64);
                stor_records.push(DiskStorageRecord::new(ha, hs, alloy_u256_to_td(val)));
                slots.push((addr, slot, val));
            }
        }

        radix
            .bulk_ingest_accounts_and_storage(
                acct_records,
                stor_records,
                1,
                H256::ZERO,
                EMPTY_ROOT_HASH,
                1,
            )
            .unwrap();
        env.mark_radix_populated();

        // Build 200 TxAccessHints with intentional overlap/duplicates + extra_accounts/extra_storage.
        let mut hints = Vec::with_capacity(200);
        for t in 0..200 {
            let a0 = addrs[t];
            let a1 = addrs[(t + 1) % 250];
            let (sa0, sl0, _) = slots[t * 2];
            let (sa1, sl1, _) = slots[t * 2 + 1];
            let (sa2, sl2, _) = slots[((t + 1) % 250) * 2];
            hints.push(evm2::parallel::TxAccessHint {
                read_accounts: vec![a0, addrs[0]],
                write_accounts: vec![a1],
                read_storage: vec![
                    evm2::StorageKey::new(sa0, U256::from_be_bytes(sl0.0)),
                    evm2::StorageKey::new(sa2, U256::from_be_bytes(sl2.0)),
                ],
                write_storage: vec![evm2::StorageKey::new(sa1, U256::from_be_bytes(sl1.0))],
                ..Default::default()
            });
        }
        let extra_accounts: Vec<Address> = addrs[201..300].to_vec();
        let extra_storage: Vec<evm2::StorageKey> = slots[400..600]
            .iter()
            .map(|&(a, s, _)| evm2::StorageKey::new(a, U256::from_be_bytes(s.0)))
            .collect();

        let mut view = db.state_view().unwrap();
        view.reset_miss_keys();
        // Verify hash_slots_x8 matches scalar keccak256 across chunk & remainder sizes.
        for len in [0usize, 1, 7, 8, 9, 16, 23] {
            let sample: Vec<B256> = (0..len).map(|i| B256::from(U256::from(i))).collect();
            let got = hash_slots_x8(&sample);
            let expected: Vec<H256> = sample
                .iter()
                .map(|s| H256(keccak256(s.as_slice()).0))
                .collect();
            assert_eq!(got, expected);
        }

        let rep = view
            .prefetch_hints_parallel(&hints, &extra_accounts, &extra_storage)
            .unwrap();
        assert_eq!(rep.fetched_accounts, 300);
        assert_eq!(rep.fetched_storage, 600);
        assert_eq!(rep.bytecodes_loaded, 1);
        // 300 account hints + 1 deduplicated reveal hint per unique 4 KiB cold storage page.
        assert!(rep.reveal_hints_collected > 300);

        // Every account & slot must hit RAM with 0 miss_keys!
        for (i, &addr) in addrs.iter().enumerate() {
            let info = DatabaseRef::get_account(&view, &addr).unwrap().unwrap();
            assert_eq!(info.nonce, i as u64 + 1);
            assert_eq!(info.balance, U256::from(10_000u64 + i as u64));
        }
        for &(addr, slot, expected) in &slots {
            let got = DatabaseRef::get_storage(&view, &addr, &U256::from_be_bytes(slot.0)).unwrap();
            assert_eq!(got, expected);
            assert_eq!(StateProvider::storage(&view, addr, slot).unwrap(), Some(expected));
        }
        assert_eq!(view.miss_keys(), 0);

        // Second call with identical hints must skip all already-cached keys (0 fetches!).
        let rep_warm = view
            .prefetch_hints_parallel(&hints, &extra_accounts, &extra_storage)
            .unwrap();
        assert_eq!(rep_warm.fetched_accounts, 0);
        assert_eq!(rep_warm.fetched_storage, 0);

        // O(1) take_ram_caches / restore_ram_caches preserves 256-shard storage lookups.
        let caches = view.take_ram_caches();
        for &(addr, slot, expected) in &slots[..10] {
            assert_eq!(
                caches.get_cached_storage(&addr, &U256::from_be_bytes(slot.0)),
                Some(expected)
            );
        }
        view.restore_ram_caches(caches);

        // Test prefetch_hints_parallel_no_hints skips reveal hint collection completely.
        view.clear_block_prefetch();
        view.reset_miss_keys();
        let rep_no_hints = view
            .prefetch_hints_parallel_no_hints(&hints, &extra_accounts, &extra_storage)
            .unwrap();
        assert_eq!(rep_no_hints.fetched_accounts, 300);
        assert_eq!(rep_no_hints.fetched_storage, 600);
        assert_eq!(rep_no_hints.reveal_hints_collected, 0);
        assert!(view.reveal_hints().is_empty());
        for &(addr, slot, expected) in &slots {
            assert_eq!(
                DatabaseRef::get_storage(&view, &addr, &U256::from_be_bytes(slot.0)).unwrap(),
                expected
            );
        }
        assert_eq!(view.miss_keys(), 0);

        // Clear block prefetch (addr_hash_cache stays warm!) and test upgraded prefetch_evm2_plan.
        view.clear_block_prefetch();
        assert_eq!(view.addr_hash_cache.len(), 300);
        let mut plan = evm2::parallel::PrefetchPlan {
            accounts: addrs.clone(),
            storage: slots
                .iter()
                .map(|&(a, s, _)| evm2::StorageKey::new(a, U256::from_be_bytes(s.0)))
                .collect(),
        };
        plan.accounts.sort_unstable();
        plan.storage.sort_unstable();
        let rep_plan = view.prefetch_evm2_plan(&plan).unwrap();
        assert_eq!(rep_plan.fetched_accounts, 300);
        assert_eq!(rep_plan.fetched_storage, 600);
        for &(addr, slot, expected) in &slots {
            assert_eq!(
                DatabaseRef::get_storage(&view, &addr, &U256::from_be_bytes(slot.0)).unwrap(),
                expected
            );
        }
        assert_eq!(view.miss_keys(), 0);
    }

    #[test]
    fn commit_bundle_state_parallel_bit_exact_and_warm_cache() {
        use reth_trie::bundle_state::{
            AccountStatus, BundleAccount, StorageSlot, StorageWithOriginalValues,
        };

        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let cfg = TempoDbConfig::default()
            .with_o_direct(false)
            .with_radix_prefer_uring(false)
            .with_radix_page_cache_pages(0);
        let env1 = Arc::new(TempoDbEnv::open_with_config(dir1.path(), cfg.clone()).unwrap());
        let env2 = Arc::new(TempoDbEnv::open_with_config(dir2.path(), cfg).unwrap());
        let db1 = TempoDb::evmdb(env1);
        let db2 = TempoDb::evmdb(env2);

        let view1 = db1.state_view().unwrap();
        let mut view2 = db2.state_view().unwrap();

        // Seed a warm unmodified account+slot and a soon-to-be-destroyed account+slot in view2.
        let keep_addr = Address::repeat_byte(0xFE);
        let keep_slot = B256::from(U256::from(999));
        let keep_val = U256::from(0xCAFEu64);
        view2.plain_accounts.insert(
            keep_addr,
            Some(AccountWithRoot {
                nonce: 7,
                balance: alloy_u256_to_td(U256::from(777)),
                code_hash: EMPTY_CODE_HASH,
                storage_root: EMPTY_ROOT_HASH,
            }),
        );
        view2.insert_plain_storage(keep_addr, keep_slot, keep_val);

        let doomed_addr = Address::repeat_byte(0xDD);
        let doomed_old_slot = B256::from(U256::from(42));
        view2.insert_plain_storage(doomed_addr, doomed_old_slot, U256::from(12345));

        // Build a rich BundleState: 50 EOAs + 20 small contracts + 1 large contract (300 slots)
        // + 1 newly deployed contract + 1 destroyed account.
        let mut bundle = BundleState::default();

        // Newly deployed contract
        let deployed_raw = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
        let deployed_code = Evm2Bytecode::new_raw(deployed_raw.clone());
        let deployed_hash = deployed_code.hash_slow();
        bundle.contracts.insert(deployed_hash, deployed_code.clone());

        for i in 0u32..50 {
            let mut raw = [0u8; 20];
            raw[0] = 0x10;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(raw);
            let info = AccountInfo::new(
                U256::from(1000 + i as u64),
                i as u64 + 1,
                B256::from(EMPTY_CODE_HASH.0),
                None,
            );
            bundle.state.insert(
                addr,
                BundleAccount::new(
                    None,
                    Some(info),
                    StorageWithOriginalValues::default(),
                    AccountStatus::Changed,
                ),
            );
        }

        // 20 small contracts (< 128 slots)
        for c in 0u32..20 {
            let mut raw = [0u8; 20];
            raw[0] = 0x20;
            raw[16..20].copy_from_slice(&c.to_be_bytes());
            let addr = Address::from(raw);
            let mut storage = StorageWithOriginalValues::default();
            for s in 0u64..5 {
                storage.insert(
                    U256::from(s),
                    StorageSlot::new_changed(U256::ZERO, U256::from(c as u64 * 100 + s + 1)),
                );
            }
            let info = AccountInfo::new(
                U256::from(500),
                1,
                deployed_hash,
                Some(deployed_code.clone()),
            );
            bundle.state.insert(
                addr,
                BundleAccount::new(None, Some(info), storage, AccountStatus::Changed),
            );
        }

        // 1 large contract (>= 128 slots -> 300 slots, including slots zeroed out)
        let large_addr = Address::repeat_byte(0x77);
        let mut large_storage = StorageWithOriginalValues::default();
        for s in 0u64..300 {
            let present = if s % 25 == 0 {
                U256::ZERO
            } else {
                U256::from(s * 17 + 3)
            };
            large_storage.insert(
                U256::from(s),
                StorageSlot::new_changed(U256::from(1), present),
            );
        }
        bundle.state.insert(
            large_addr,
            BundleAccount::new(
                None,
                Some(AccountInfo::new(
                    U256::from(999),
                    3,
                    deployed_hash,
                    Some(deployed_code),
                )),
                large_storage,
                AccountStatus::Changed,
            ),
        );

        // 1 destroyed account
        bundle.state.insert(
            doomed_addr,
            BundleAccount::new(
                Some(AccountInfo::new(
                    U256::from(50),
                    1,
                    B256::from(EMPTY_CODE_HASH.0),
                    None,
                )),
                None,
                StorageWithOriginalValues::default(),
                AccountStatus::Destroyed,
            ),
        );

        let expected =
            HashedPostState::from_bundle_state::<reth_trie::KeccakKeyHasher>(bundle.state());
        let post1 = view1.commit_bundle_state(&bundle).unwrap();
        let post2 = view2.commit_bundle_state_parallel(&bundle, true).unwrap();

        assert_eq!(post1, expected);
        assert_eq!(post2, expected);

        // Verify warm cache on view2 without any re-prefetch!
        view2.reset_miss_keys();
        // Unmodified warm key still cached!
        assert_eq!(
            DatabaseRef::get_storage(&view2, &keep_addr, &U256::from(999)).unwrap(),
            keep_val
        );
        assert_eq!(
            DatabaseRef::get_account(&view2, &keep_addr).unwrap().unwrap().nonce,
            7
        );
        // Large contract's 300 slots all updated in plain_storage_shards!
        for s in 0u64..300 {
            let expected_val = if s % 25 == 0 {
                U256::ZERO
            } else {
                U256::from(s * 17 + 3)
            };
            assert_eq!(
                DatabaseRef::get_storage(&view2, &large_addr, &U256::from(s)).unwrap(),
                expected_val
            );
        }
        // Destroyed account's account entry is None and old cached storage slot was purged!
        assert!(DatabaseRef::get_account(&view2, &doomed_addr).unwrap().is_none());
        assert_eq!(
            DatabaseRef::get_storage(&view2, &doomed_addr, &U256::from(42)).unwrap(),
            U256::ZERO
        );
        // Deployed bytecode is immediately cached!
        assert_eq!(
            DatabaseRef::get_code_by_hash(&view2, &deployed_hash)
                .unwrap()
                .original_bytes(),
            deployed_raw
        );
    }

    #[test]
    fn prefetch_cold_batch_standalone_and_merge_preserves_modified_state() {
        fn assert_send<T: Send>() {}
        assert_send::<PrefetchedColdBatch>();

        let dir = TempDir::new().unwrap();
        let cfg = TempoDbConfig::default()
            .with_o_direct(false)
            .with_radix_prefer_uring(false)
            .with_radix_page_cache_pages(0);
        let env = Arc::new(TempoDbEnv::open_with_config(dir.path(), cfg).unwrap());
        let db = TempoDb::evmdb(env.clone());
        let radix = Arc::clone(db.as_evmdb_radix().unwrap());

        let code_bytes = vec![0x60u8, 0x42, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3];
        let code_hash = radix.put_code(&code_bytes).unwrap();

        let mut acct_records = Vec::new();
        let mut stor_records = Vec::new();
        let mut addrs = Vec::new();
        let mut slots = Vec::new();

        for i in 0u32..120 {
            let mut raw = [0u8; 20];
            raw[0] = 0x55;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(raw);
            let ha = H256(keccak256(addr.as_slice()).0);
            let acct = AccountWithRoot {
                nonce: u64::from(i) + 1,
                balance: alloy_u256_to_td(U256::from(50_000u64 + u64::from(i))),
                code_hash: if i % 30 == 0 {
                    code_hash
                } else {
                    EMPTY_CODE_HASH
                },
                storage_root: EMPTY_ROOT_HASH,
            };
            acct_records.push(DiskAccountRecord::present(ha, acct));
            addrs.push(addr);

            let s0 = B256::from(U256::from(i));
            let s1 = keccak256(s0);
            for (k, slot) in [s0, s1].into_iter().enumerate() {
                let hs = H256(keccak256(slot.as_slice()).0);
                let val = U256::from((u64::from(i) + 1) * 1_000 + k as u64);
                stor_records.push(DiskStorageRecord::new(ha, hs, alloy_u256_to_td(val)));
                slots.push((addr, slot, val));
            }
        }

        radix
            .bulk_ingest_accounts_and_storage(
                acct_records,
                stor_records,
                1,
                H256::ZERO,
                EMPTY_ROOT_HASH,
                1,
            )
            .unwrap();
        env.mark_radix_populated();

        // Build 140 TxAccessHints with duplicates/overlap + extra_accounts/extra_storage so both
        // parallel hint chunking (>= 128) and parallel account hashing (>= 64) are exercised.
        let mut hints = Vec::with_capacity(140);
        for t in 0..140usize {
            let a0 = addrs[t % 100];
            let a1 = addrs[(t + 1) % 100];
            let (sa0, sl0, _) = slots[(t % 100) * 2];
            let (sa1, sl1, _) = slots[(t % 100) * 2 + 1];
            let (sa2, sl2, _) = slots[((t + 1) % 100) * 2];
            hints.push(evm2::parallel::TxAccessHint {
                read_accounts: vec![a0, addrs[0]],
                write_accounts: vec![a1],
                read_storage: vec![
                    evm2::StorageKey::new(sa0, U256::from_be_bytes(sl0.0)),
                    evm2::StorageKey::new(sa2, U256::from_be_bytes(sl2.0)),
                ],
                write_storage: vec![evm2::StorageKey::new(sa1, U256::from_be_bytes(sl1.0))],
                ..Default::default()
            });
        }
        let extra_accounts: Vec<Address> = addrs[100..120].to_vec();
        let extra_storage: Vec<evm2::StorageKey> = slots[200..240]
            .iter()
            .map(|&(a, s, _)| evm2::StorageKey::new(a, U256::from_be_bytes(s.0)))
            .collect();

        let mut view = db.state_view().unwrap();

        // Pre-seed an already-cached modified account & slot before snapshotting.
        let pre_mod_acct = AccountWithRoot {
            nonce: 9_999,
            balance: alloy_u256_to_td(U256::from(999_999u64)),
            code_hash,
            storage_root: EMPTY_ROOT_HASH,
        };
        let pre_mod_val = U256::from(0xBEEF_CAFEu64);
        view.plain_accounts.insert(addrs[0], Some(pre_mod_acct));
        view.hash_address_cached(addrs[0]);
        view.insert_plain_storage(slots[0].0, slots[0].1, pre_mod_val);

        let (skip_accounts, known_addr_hashes) = view.snapshot_known_accounts_and_hashes();
        assert!(skip_accounts.contains(&addrs[0]));
        assert!(known_addr_hashes.contains_key(&addrs[0]));

        // Run Stage-0 standalone lookahead prefetch on a background thread (Send + &EvmdbRadixStore).
        let handle = std::thread::spawn(move || {
            EvmdbRadixStateView::prefetch_cold_batch_standalone(
                &radix,
                &hints,
                &extra_accounts,
                &extra_storage,
                &skip_accounts,
                &known_addr_hashes,
            )
        });

        // Simulate Block N committing modified state AFTER snapshot & concurrently with lookahead:
        // addrs[1] and slots[2] are fetched from stale disk by the background thread, so merge
        // MUST preserve these newer cached values!
        let concurrent_mod_acct = AccountWithRoot {
            nonce: 7_777,
            balance: alloy_u256_to_td(U256::from(777_777u64)),
            code_hash: EMPTY_CODE_HASH,
            storage_root: EMPTY_ROOT_HASH,
        };
        let concurrent_mod_val = U256::from(0xDEAD_BEEF_1234u64);
        view.plain_accounts
            .insert(addrs[1], Some(concurrent_mod_acct));
        view.insert_plain_storage(slots[2].0, slots[2].1, concurrent_mod_val);

        let batch = handle.join().unwrap().unwrap();
        assert_eq!(batch.storage_shards.len(), PLAIN_STORAGE_SHARDS);
        assert_eq!(batch.report.fetched_accounts, 119);
        assert_eq!(batch.report.fetched_storage, 240);
        assert_eq!(batch.report.bytecodes_loaded, 1);
        assert_eq!(batch.report.reveal_hints_collected, 0);

        view.reset_miss_keys();
        let merged_report = view.merge_prefetched_cold_batch(batch);
        assert_eq!(merged_report.fetched_accounts, 119);
        assert_eq!(merged_report.fetched_storage, 240);
        assert_eq!(merged_report.bytecodes_loaded, 1);

        // Verify ALL 120 accounts hit RAM with 0 misses and modified accounts were NOT clobbered!
        for (i, &addr) in addrs.iter().enumerate() {
            let info = DatabaseRef::get_account(&view, &addr).unwrap().unwrap();
            if i == 0 {
                assert_eq!(info.nonce, 9_999);
                assert_eq!(info.balance, U256::from(999_999u64));
            } else if i == 1 {
                assert_eq!(info.nonce, 7_777);
                assert_eq!(info.balance, U256::from(777_777u64));
            } else {
                assert_eq!(info.nonce, i as u64 + 1);
                assert_eq!(info.balance, U256::from(50_000u64 + i as u64));
            }
        }

        // Verify ALL 240 storage slots hit RAM with 0 misses and modified slots were NOT clobbered!
        for (idx, &(addr, slot, disk_val)) in slots.iter().enumerate() {
            let expected = if idx == 0 {
                pre_mod_val
            } else if idx == 2 {
                concurrent_mod_val
            } else {
                disk_val
            };
            let got = DatabaseRef::get_storage(&view, &addr, &U256::from_be_bytes(slot.0)).unwrap();
            assert_eq!(got, expected);
            assert_eq!(
                StateProvider::storage(&view, addr, slot).unwrap(),
                Some(expected)
            );
        }

        // Verify bytecode & addr_hash_cache populated with 0 misses!
        assert_eq!(
            DatabaseRef::get_code_by_hash(&view, &B256::from(code_hash.0))
                .unwrap()
                .original_bytes()
                .as_ref(),
            code_bytes.as_slice()
        );
        assert_eq!(view.addr_hash_cache.len(), 120);
        assert_eq!(view.miss_keys(), 0);
    }

    #[test]
    fn commit_direct_diff_matches_bundle_state_parallel_bit_for_bit() {
        use reth_trie::bundle_state::{
            AccountStatus, BundleAccount, StorageSlot, StorageWithOriginalValues,
        };

        fn assert_send<T: Send>() {}
        assert_send::<DirectHashedTrieBatch>();

        let dir_bundle = TempDir::new().unwrap();
        let dir_direct = TempDir::new().unwrap();
        let cfg = TempoDbConfig::default()
            .with_o_direct(false)
            .with_radix_prefer_uring(false)
            .with_radix_page_cache_pages(0);
        let env_bundle =
            Arc::new(TempoDbEnv::open_with_config(dir_bundle.path(), cfg.clone()).unwrap());
        let env_direct = Arc::new(TempoDbEnv::open_with_config(dir_direct.path(), cfg).unwrap());
        let db_bundle = TempoDb::evmdb(env_bundle.clone());
        let db_direct = TempoDb::evmdb(env_direct.clone());

        let mut view_bundle = db_bundle.state_view().unwrap();
        let mut view_direct = db_direct.state_view().unwrap();

        let trie_cfg = EvmdbTrieConfig {
            max_ram_bytes: 64 * 1024 * 1024,
            worker_threads: 2,
            nodes_per_shard: 256,
            large_storage_threshold: 256,
        };
        let mut trie_bundle =
            TempoDbBoundedTrie::open_dir(env_bundle.trie_dir(), trie_cfg).unwrap();
        let mut trie_direct =
            TempoDbBoundedTrie::open_dir(env_direct.trie_dir(), trie_cfg).unwrap();

        // Block 1: seed a warm unmodified account+slot and a doomed account+slot into BOTH paths.
        let keep_addr = Address::repeat_byte(0xFE);
        let keep_slot = B256::from(U256::from(999));
        let keep_val = U256::from(0xCAFEu64);
        let doomed_addr = Address::repeat_byte(0xDD);
        let doomed_old_slot = B256::from(U256::from(42));
        let doomed_old_val = U256::from(12_345u64);

        let keep_info = AccountInfo::new(
            U256::from(777u64),
            7,
            B256::from(EMPTY_CODE_HASH.0),
            None,
        );
        let doomed_info = AccountInfo::new(
            U256::from(50u64),
            1,
            B256::from(EMPTY_CODE_HASH.0),
            None,
        );

        let mut b1_bundle = BundleState::default();
        let mut keep_storage = StorageWithOriginalValues::default();
        keep_storage.insert(
            U256::from(999u64),
            StorageSlot::new_changed(U256::ZERO, keep_val),
        );
        b1_bundle.state.insert(
            keep_addr,
            BundleAccount::new(None, Some(keep_info.clone()), keep_storage, AccountStatus::Changed),
        );
        let mut doomed_storage = StorageWithOriginalValues::default();
        doomed_storage.insert(
            U256::from(42u64),
            StorageSlot::new_changed(U256::ZERO, doomed_old_val),
        );
        b1_bundle.state.insert(
            doomed_addr,
            BundleAccount::new(
                None,
                Some(doomed_info.clone()),
                doomed_storage,
                AccountStatus::Changed,
            ),
        );

        let mut b1_shards: Vec<Vec<(Address, B256, U256)>> =
            vec![Vec::new(); PLAIN_STORAGE_SHARDS];
        b1_shards[storage_shard(&keep_addr, &keep_slot)].push((keep_addr, keep_slot, keep_val));
        b1_shards[storage_shard(&doomed_addr, &doomed_old_slot)].push((
            doomed_addr,
            doomed_old_slot,
            doomed_old_val,
        ));
        let b1_accounts = vec![
            (keep_addr, Some(keep_info), false),
            (doomed_addr, Some(doomed_info.clone()), false),
        ];

        let b1_post = view_bundle
            .commit_bundle_state_parallel(&b1_bundle, true)
            .unwrap();
        let b1_root_bundle = trie_bundle.apply_hashed_post_state(1, &b1_post).unwrap();

        let b1_batch = view_direct
            .commit_direct_diff(&b1_accounts, &[], b1_shards, true)
            .unwrap();
        let b1_root_direct = trie_direct
            .apply_prehashed_direct_delta(1, b1_batch)
            .unwrap();
        assert_eq!(b1_root_direct, b1_root_bundle);
        assert_ne!(b1_root_direct, B256::ZERO);

        // Block 2: 80 EOAs (>= 64 parallel path) + 20 small contracts + 1 large contract (300
        // slots incl. zero deletions) + 1 newly deployed bytecode + 1 destroyed account!
        let mut b2_bundle = BundleState::default();
        let mut b2_accounts: Vec<(Address, Option<AccountInfo>, bool)> = Vec::new();
        let mut b2_shards: Vec<Vec<(Address, B256, U256)>> =
            vec![Vec::new(); PLAIN_STORAGE_SHARDS];

        let deployed_raw = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
        let deployed_code = Evm2Bytecode::new_raw(deployed_raw.clone());
        let deployed_hash = deployed_code.hash_slow();
        b2_bundle
            .contracts
            .insert(deployed_hash, deployed_code.clone());
        let new_bytecodes = vec![(deployed_hash, deployed_raw.clone())];

        // 80 EOAs (mix of explicit EMPTY_CODE_HASH and B256::ZERO to verify normalization)
        for i in 0u32..80 {
            let mut raw = [0u8; 20];
            raw[0] = 0x10;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(raw);
            let i_u64 = u64::from(i);
            let info_bundle = AccountInfo::new(
                U256::from(1_000u64 + i_u64),
                i_u64 + 1,
                B256::from(EMPTY_CODE_HASH.0),
                None,
            );
            let info_direct = AccountInfo::new(
                U256::from(1_000u64 + i_u64),
                i_u64 + 1,
                if i % 2 == 0 {
                    B256::ZERO
                } else {
                    B256::from(EMPTY_CODE_HASH.0)
                },
                None,
            );
            b2_bundle.state.insert(
                addr,
                BundleAccount::new(
                    None,
                    Some(info_bundle),
                    StorageWithOriginalValues::default(),
                    AccountStatus::Changed,
                ),
            );
            b2_accounts.push((addr, Some(info_direct), false));
        }

        // 20 small contracts (< 128 slots)
        for c in 0u32..20 {
            let mut raw = [0u8; 20];
            raw[0] = 0x20;
            raw[16..20].copy_from_slice(&c.to_be_bytes());
            let addr = Address::from(raw);
            let c_u64 = u64::from(c);
            let mut storage = StorageWithOriginalValues::default();
            for s in 0u64..5 {
                let val = U256::from(c_u64 * 100 + s + 1);
                storage.insert(U256::from(s), StorageSlot::new_changed(U256::ZERO, val));
                let slot = B256::from(U256::from(s));
                b2_shards[storage_shard(&addr, &slot)].push((addr, slot, val));
            }
            let info = AccountInfo::new(
                U256::from(500u64),
                1,
                deployed_hash,
                Some(deployed_code.clone()),
            );
            b2_bundle.state.insert(
                addr,
                BundleAccount::new(None, Some(info.clone()), storage, AccountStatus::Changed),
            );
            b2_accounts.push((addr, Some(info), false));
        }

        // 1 large contract (300 slots, including zeroed deletions)
        let large_addr = Address::repeat_byte(0x77);
        let mut large_storage = StorageWithOriginalValues::default();
        for s in 0u64..300 {
            let present = if s % 25 == 0 {
                U256::ZERO
            } else {
                U256::from(s * 17 + 3)
            };
            large_storage.insert(U256::from(s), StorageSlot::new_changed(U256::from(1u64), present));
            let slot = B256::from(U256::from(s));
            b2_shards[storage_shard(&large_addr, &slot)].push((large_addr, slot, present));
        }
        let large_info = AccountInfo::new(
            U256::from(999u64),
            3,
            deployed_hash,
            Some(deployed_code),
        );
        b2_bundle.state.insert(
            large_addr,
            BundleAccount::new(
                None,
                Some(large_info.clone()),
                large_storage,
                AccountStatus::Changed,
            ),
        );
        b2_accounts.push((large_addr, Some(large_info), false));

        // 1 destroyed account
        b2_bundle.state.insert(
            doomed_addr,
            BundleAccount::new(
                Some(doomed_info),
                None,
                StorageWithOriginalValues::default(),
                AccountStatus::Destroyed,
            ),
        );
        b2_accounts.push((doomed_addr, None, true));

        let b2_post = view_bundle
            .commit_bundle_state_parallel(&b2_bundle, true)
            .unwrap();
        let b2_root_bundle = trie_bundle.apply_hashed_post_state(2, &b2_post).unwrap();

        let b2_batch = view_direct
            .commit_direct_diff(&b2_accounts, &new_bytecodes, b2_shards, true)
            .unwrap();
        let b2_root_direct = trie_direct
            .apply_prehashed_direct_delta(2, b2_batch)
            .unwrap();

        // 100% bit-for-bit identical MPT state_root!
        assert_eq!(b2_root_direct, b2_root_bundle);
        assert_ne!(b2_root_direct, b1_root_direct);

        // Verify warm cache on view_direct with ZERO disk misses!
        view_direct.reset_miss_keys();
        assert_eq!(
            DatabaseRef::get_storage(&view_direct, &keep_addr, &U256::from(999u64)).unwrap(),
            keep_val
        );
        assert_eq!(
            DatabaseRef::get_account(&view_direct, &keep_addr)
                .unwrap()
                .unwrap()
                .nonce,
            7
        );
        for i in 0u32..80 {
            let mut raw = [0u8; 20];
            raw[0] = 0x10;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(raw);
            let i_u64 = u64::from(i);
            let info = DatabaseRef::get_account(&view_direct, &addr)
                .unwrap()
                .unwrap();
            assert_eq!(info.nonce, i_u64 + 1);
            assert_eq!(info.balance, U256::from(1_000u64 + i_u64));
        }
        for c in 0u32..20 {
            let mut raw = [0u8; 20];
            raw[0] = 0x20;
            raw[16..20].copy_from_slice(&c.to_be_bytes());
            let addr = Address::from(raw);
            let c_u64 = u64::from(c);
            for s in 0u64..5 {
                assert_eq!(
                    DatabaseRef::get_storage(&view_direct, &addr, &U256::from(s)).unwrap(),
                    U256::from(c_u64 * 100 + s + 1)
                );
            }
        }
        for s in 0u64..300 {
            let expected_val = if s % 25 == 0 {
                U256::ZERO
            } else {
                U256::from(s * 17 + 3)
            };
            assert_eq!(
                DatabaseRef::get_storage(&view_direct, &large_addr, &U256::from(s)).unwrap(),
                expected_val
            );
        }
        assert!(
            DatabaseRef::get_account(&view_direct, &doomed_addr)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            DatabaseRef::get_code_by_hash(&view_direct, &deployed_hash)
                .unwrap()
                .original_bytes(),
            deployed_raw
        );
        assert_eq!(view_direct.miss_keys(), 0);

        // Destroyed account's stale slot must have been purged from plain_storage_shards!
        assert!(!view_direct.contains_plain_storage(&doomed_addr, &doomed_old_slot));

        // Verify persisted state in EvmdbRadixStore matches across fresh cold views!
        let cold_bundle = db_bundle.state_view().unwrap();
        let cold_direct = db_direct.state_view().unwrap();
        assert_eq!(
            DatabaseRef::get_account(&cold_direct, &large_addr)
                .unwrap()
                .map(|a| (a.nonce, a.balance, a.code_hash)),
            DatabaseRef::get_account(&cold_bundle, &large_addr)
                .unwrap()
                .map(|a| (a.nonce, a.balance, a.code_hash)),
        );
        assert!(
            DatabaseRef::get_account(&cold_direct, &doomed_addr)
                .unwrap()
                .is_none()
        );
        for s in [0u64, 1, 25, 42, 299] {
            assert_eq!(
                DatabaseRef::get_storage(&cold_direct, &large_addr, &U256::from(s)).unwrap(),
                DatabaseRef::get_storage(&cold_bundle, &large_addr, &U256::from(s)).unwrap(),
            );
        }
        assert_eq!(
            DatabaseRef::get_code_by_hash(&cold_direct, &deployed_hash)
                .unwrap()
                .original_bytes(),
            deployed_raw
        );

        // Block 3: empty diff must succeed cleanly and preserve state_root.
        let empty_batch = view_direct
            .commit_direct_diff(&[], &[], Vec::new(), true)
            .unwrap();
        let b3_root = trie_direct
            .apply_prehashed_direct_delta(3, empty_batch)
            .unwrap();
        assert_eq!(b3_root, b2_root_direct);
    }
}
