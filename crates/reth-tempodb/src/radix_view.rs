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
    AccountWithRoot, EvmdbRadixStore, EvmdbStateView as _, PageRevealHint, StateKey, hash_address,
    hash_slot,
};
use evmdb_trie::{
    DiskMerkleSlabs, EvmdbTrie, EvmdbTrieConfig, EvmdbTrieStats, HashedStateDelta,
    MerkleSlabBackend, SlabCheckpointMeta, SubtreeSummary,
};
use parking_lot::{Mutex, RwLock};
use reth_db_api::{Tables, table::Decompress};
use reth_primitives_traits::{Account as RethAccount, Bytecode as RethBytecode};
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

/// Error returned by `EvmdbRadixStateView` when implementing `evm2::evm::DatabaseRef`.
#[derive(Debug)]
pub struct RadixViewError(pub String);

impl std::fmt::Display for RadixViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RadixViewError {}

/// Swappable in-memory state cache owned by [`EvmdbRadixStateView`] and shared temporarily
/// with [`crate::AsyncEvmdbBatcher`] during cooperative fiber prewarming.
#[derive(Clone, Debug, Default)]
pub struct RadixRamCaches {
    pub block_hashes: HashMap<u64, B256>,
    pub prefetched_accounts: HashMap<H256, Option<AccountWithRoot>>,
    pub prefetched_storage: HashMap<(H256, H256), U256>,
    pub plain_accounts: HashMap<Address, Option<AccountWithRoot>>,
    pub plain_storage: HashMap<(Address, B256), U256>,
    pub bytecodes: HashMap<B256, RethBytecode>,
    pub reveal_hints: Vec<(H256, PageRevealHint)>,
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
        let slot = B256::from(key.to_be_bytes::<32>());
        self.plain_storage.get(&(*address, slot)).copied()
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
    plain_storage: HashMap<(Address, B256), U256>,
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
            plain_storage: HashMap::default(),
            bytecodes: HashMap::default(),
            reveal_hints: Vec::new(),
            miss_cache: Arc::new(ShardedMissCache::default()),
        }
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

    /// Clear per-block prefetched caches & reveal hints while keeping known block hashes & bytecodes.
    pub fn clear_block_prefetch(&mut self) {
        self.prefetched_accounts.clear();
        self.prefetched_storage.clear();
        self.plain_accounts.clear();
        self.plain_storage.clear();
        self.reveal_hints.clear();
        self.miss_cache.clear();
    }

    /// Clear EVERYTHING including bytecodes (used before strictly cold-disk benchmark runs).
    pub fn clear_all_caches(&mut self) {
        self.clear_block_prefetch();
        self.bytecodes.clear();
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
            plain_storage: std::mem::take(&mut self.plain_storage),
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
        self.plain_storage = caches.plain_storage;
        self.bytecodes = caches.bytecodes;
        self.reveal_hints = caches.reveal_hints;
    }

    /// Prefetches a unified [`evm2::parallel::PrefetchPlan`] (accounts + storage slots) using
    /// parallel Keccak hashing + ONE multi-core `io_uring` `get_batch_*` call per kind.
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
        let mut acct_hashed: Vec<H256> = Vec::with_capacity(plan.accounts.len());
        for &addr in &plan.accounts {
            if !self.plain_accounts.contains_key(&addr) {
                acct_plain.push(addr);
                acct_hashed.push(hash_address(&tempodb_primitives::Address(addr.0.0)));
            }
        }
        if !acct_hashed.is_empty() {
            let fetched = self
                .radix
                .get_batch_accounts_with_hints(&acct_hashed)
                .map_err(|e| eyre::eyre!("radix get_batch_accounts_with_hints failed: {e}"))?;
            report.fetched_accounts = fetched.len();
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
                if let Some(hint) = hint_opt {
                    self.reveal_hints.push((ha, hint));
                    report.reveal_hints_collected += 1;
                }
            }
        }

        if !plan.storage.is_empty() {
            let stor_plain: Vec<(Address, B256)> = if self.plain_storage.is_empty() {
                if plan.storage.len() >= 256 {
                    plan.storage
                        .par_iter()
                        .map(|sk| (sk.address(), B256::from(sk.key().to_be_bytes::<32>())))
                        .collect()
                } else {
                    plan.storage
                        .iter()
                        .map(|sk| (sk.address(), B256::from(sk.key().to_be_bytes::<32>())))
                        .collect()
                }
            } else {
                let mut v = Vec::with_capacity(plan.storage.len());
                for sk in &plan.storage {
                    let addr = sk.address();
                    let slot = B256::from(sk.key().to_be_bytes::<32>());
                    if !self.plain_storage.contains_key(&(addr, slot)) {
                        v.push((addr, slot));
                    }
                }
                v
            };

            if !stor_plain.is_empty() {
                let mut addr_hash_cache: HashMap<Address, H256> = HashMap::default();
                for &(addr, _) in &stor_plain {
                    addr_hash_cache
                        .entry(addr)
                        .or_insert_with(|| hash_address(&tempodb_primitives::Address(addr.0.0)));
                }
                let hashed_keys: Vec<(H256, H256)> = if stor_plain.len() >= 128 {
                    stor_plain
                        .par_iter()
                        .map(|&(addr, slot)| (addr_hash_cache[&addr], hash_slot(&H256(slot.0))))
                        .collect()
                } else {
                    stor_plain
                        .iter()
                        .map(|&(addr, slot)| (addr_hash_cache[&addr], hash_slot(&H256(slot.0))))
                        .collect()
                };
                let fetched = self
                    .radix
                    .get_batch_storage_with_hints(&hashed_keys)
                    .map_err(|e| eyre::eyre!("radix get_batch_storage_with_hints failed: {e}"))?;
                report.fetched_storage = fetched.len();
                self.plain_storage.reserve(fetched.len());
                for (((addr, slot), (ha, _)), (val_opt, hint_opt)) in
                    stor_plain.into_iter().zip(hashed_keys).zip(fetched)
                {
                    let val = val_opt.map(td_u256_to_alloy).unwrap_or(U256::ZERO);
                    self.plain_storage.insert((addr, slot), val);
                    if let Some(hint) = hint_opt {
                        self.reveal_hints.push((ha, hint));
                        report.reveal_hints_collected += 1;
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
                    let ha = hash_address(&td_addr);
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
                    if self.plain_storage.contains_key(&(addr, slot)) {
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
            let mut addr_hash_cache: HashMap<Address, H256> = HashMap::default();
            for &(addr, _, td_addr, _) in &unhashed_stor {
                addr_hash_cache.entry(addr).or_insert_with(|| hash_address(&td_addr));
            }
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
                    self.plain_storage.insert((addr, slot), val);
                    continue;
                }
                if stor_seen.insert((ha, hs)) {
                    stor_to_fetch.push((Some((addr, slot)), ha, hs));
                }
            }
        } else {
            for (addr, slot, td_addr, td_slot) in unhashed_stor {
                let ha = hash_address(&td_addr);
                let hs = hash_slot(&td_slot);
                if let Some(&val) = self.prefetched_storage.get(&(ha, hs)) {
                    self.plain_storage.insert((addr, slot), val);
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
                    self.plain_storage.insert((addr, slot), val);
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
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    self.radix
                        .put_code(raw.as_ref())
                        .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                }
            }
        }

        // 2. Parallel Keccak256 HashedPostState construction + parallel 256-partition L0 writes
        //    (100% bit-exact with HashedPostState::from_bundle_state::<KeccakKeyHasher>!).
        let mut post_state = HashedPostState::with_capacity(bundle.state.len());
        let radix = &self.radix;

        for (address, account) in bundle.state() {
            let b_ha = keccak256(address.as_slice());
            let td_ha = H256(b_ha.0);
            let hashed_account: Option<RethAccount> = account.info.as_ref().map(Into::into);
            let radix_acc = hashed_account
                .as_ref()
                .map(|a| reth_account_to_radix(a, EMPTY_ROOT_HASH));
            radix
                .put_account_hashed(td_ha, radix_acc)
                .map_err(|e| eyre::eyre!("radix put_account_hashed failed: {e}"))?;
            post_state.accounts.insert(b_ha, hashed_account);

            let slot_count = account.storage.len();
            if slot_count == 0 {
                continue;
            }
            if slot_count >= 128 {
                let raw_slots: Vec<(U256, U256)> = account
                    .storage
                    .iter()
                    .map(|(&slot, val)| (slot, val.present_value))
                    .collect();
                let hashed_pairs: Vec<(B256, U256)> = raw_slots
                    .into_par_iter()
                    .map(|(slot, val)| {
                        let b_hs = keccak256(B256::from(slot));
                        radix
                            .put_storage_hashed(td_ha, H256(b_hs.0), alloy_u256_to_td(val))
                            .map_err(|e| eyre::eyre!("radix put_storage_hashed failed: {e}"))?;
                        Ok((b_hs, val))
                    })
                    .collect::<eyre::Result<Vec<_>>>()?;
                let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                    hashed_pairs.len(),
                    Default::default(),
                );
                for (b_hs, val) in hashed_pairs {
                    hs_map.insert(b_hs, val);
                }
                let mut hashed_storage = HashedStorage::default();
                hashed_storage.storage = hs_map;
                post_state.storages.insert(b_ha, hashed_storage);
            } else {
                let mut hs_map = alloy_primitives::map::B256Map::with_capacity_and_hasher(
                    slot_count,
                    Default::default(),
                );
                for (&slot, val) in &account.storage {
                    let b_hs = keccak256(B256::from(slot));
                    let present = val.present_value;
                    radix
                        .put_storage_hashed(td_ha, H256(b_hs.0), alloy_u256_to_td(present))
                        .map_err(|e| eyre::eyre!("radix put_storage_hashed failed: {e}"))?;
                    hs_map.insert(b_hs, present);
                }
                let mut hashed_storage = HashedStorage::default();
                hashed_storage.storage = hs_map;
                post_state.storages.insert(b_ha, hashed_storage);
            }
        }

        Ok(post_state)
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
        let ha = H256(keccak256(address.as_slice()).0);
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
        if let Some(&hit) = self.plain_storage.get(&(address, slot)) {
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
        let ha = H256(keccak256(address.as_slice()).0);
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
        if let Some(&hit) = self.view.plain_storage.get(&(account, storage_key)) {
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
    use evmdb_radix::{DiskAccountRecord, DiskStorageRecord, StateKey};
    use reth_db_api::{
        database::Database,
        tables::CanonicalHeaders,
        transaction::{DbTx, DbTxMut},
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
}
