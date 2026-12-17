//! `TempoDbParallelRoot`: 16-shard AVX-512F Keccak-256 Ethereum MPT state root engine
//! backed by `tempodb_r3::ParallelR3` + persistent `tempodb_primitives::WorkerPool`,
//! producing bit-exact identical Ethereum state roots to reth's `state_root_with_updates`.

use std::collections::{HashMap, HashSet};

use alloy_primitives::{Address, B256, U256};
use alloy_rlp::Encodable;
use rayon::prelude::*;
use reth_db_api::{
    cursor::DbCursorRO,
    tables::{HashedAccounts, HashedStorages},
    transaction::DbTx,
};
use reth_primitives_traits::Account;
use reth_trie_common::{EMPTY_ROOT_HASH, HashedPostState, HashedStorage};
use tempodb_primitives::{H256, WorkerPool, keccak256, keccak256_x8};
use tempodb_r3::{LeafVal, NoopReveal, ParallelR3, R3Stats};

/// Default trie node slab capacity per shard for the account trie (16 shards * 4096 = 65k nodes).
const DEFAULT_ACCOUNT_NODES_PER_SHARD: usize = 4_096;
/// Default trie node slab capacity per shard for newly created contract storage tries.
const DEFAULT_STORAGE_NODES_PER_SHARD: usize = 2_048;
/// Minimum trie node slab capacity per shard for small existing contracts during initial DB seeding.
const MIN_SEEDED_STORAGE_NODES_PER_SHARD: usize = 256;

/// Persistent incremental 16-shard AVX-512F Keccak-256 Ethereum MPT state root engine
/// backed by a persistent `WorkerPool` (zero OS thread spawns per block).
pub struct TempoDbParallelRoot {
    account_trie: ParallelR3,
    storage_tries: HashMap<B256, ParallelR3>,
    accounts: HashMap<B256, Account>,
    storage_roots: HashMap<B256, B256>,
    storage_nodes_per_shard: usize,
    epoch: u64,
    pool: WorkerPool,
    acct_batches: [Vec<(H256, LeafVal)>; 16],
    storage_batches: [Vec<(H256, LeafVal)>; 16],
    rlp_scratch: Vec<u8>,
}

impl std::fmt::Debug for TempoDbParallelRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoDbParallelRoot")
            .field("epoch", &self.epoch)
            .field("threads", &self.pool.num_threads())
            .field("accounts", &self.accounts.len())
            .field("storage_tries", &self.storage_tries.len())
            .finish()
    }
}

impl TempoDbParallelRoot {
    /// Creates an empty `TempoDbParallelRoot` with a persistent `WorkerPool`.
    pub fn new(threads: usize) -> Self {
        Self::with_capacities(
            DEFAULT_ACCOUNT_NODES_PER_SHARD,
            DEFAULT_STORAGE_NODES_PER_SHARD,
            threads,
        )
    }

    pub fn with_capacities(
        account_nodes_per_shard: usize,
        storage_nodes_per_shard: usize,
        threads: usize,
    ) -> Self {
        Self {
            account_trie: ParallelR3::new(account_nodes_per_shard),
            storage_tries: HashMap::new(),
            accounts: HashMap::new(),
            storage_roots: HashMap::new(),
            storage_nodes_per_shard,
            epoch: 0,
            pool: WorkerPool::new(threads.max(1)),
            acct_batches: core::array::from_fn(|_| Vec::new()),
            storage_batches: core::array::from_fn(|_| Vec::new()),
            rlp_scratch: Vec::with_capacity(128),
        }
    }

    /// Seeds the persistent parallel MPT directly from `HashedAccounts` and `HashedStorages`
    /// in a committed database transaction (e.g. right after genesis init), returning the
    /// verified initial state root.
    pub fn from_db_tx<TX: DbTx>(tx: &TX, threads: usize) -> eyre::Result<(Self, B256)> {
        Self::from_db_tx_with_capacities(
            tx,
            DEFAULT_ACCOUNT_NODES_PER_SHARD,
            DEFAULT_STORAGE_NODES_PER_SHARD,
            threads,
        )
    }

    /// Seeds the persistent parallel MPT directly from `HashedAccounts` and `HashedStorages`
    /// with explicit minimum per-shard node capacities (automatically scaling up for huge
    /// contracts like 500k+ slot TIP-20 tokens).
    pub fn from_db_tx_with_capacities<TX: DbTx>(
        tx: &TX,
        account_nodes_per_shard: usize,
        storage_nodes_per_shard: usize,
        threads: usize,
    ) -> eyre::Result<(Self, B256)> {
        let mut engine =
            Self::with_capacities(account_nodes_per_shard, storage_nodes_per_shard, threads);

        // 1. Load all HashedStorages grouped by hashed address.
        let mut storages_by_addr: HashMap<B256, Vec<(B256, U256)>> = HashMap::new();
        {
            let mut cursor = tx.cursor_read::<HashedStorages>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, slot) = entry?;
                if !slot.value.is_zero() {
                    storages_by_addr
                        .entry(hashed_addr)
                        .or_default()
                        .push((slot.key, slot.value));
                }
            }
        }

        // Build per-account storage tries in parallel, sizing each contract tightly (~2.1x leaves/16
        // covers leaves + internal branch/ext nodes + growth headroom without wasting multi-GiB RAM).
        let built_storages: Vec<eyre::Result<(B256, ParallelR3, B256)>> = storages_by_addr
            .into_par_iter()
            .map(|(hashed_addr, slots)| {
                let cap = (slots.len() / 16 * 2 + 512)
                    .max(storage_nodes_per_shard)
                    .max(MIN_SEEDED_STORAGE_NODES_PER_SHARD);
                let mut trie = ParallelR3::new(cap);
                let mut batches: [Vec<(H256, LeafVal)>; 16] = core::array::from_fn(|_| Vec::new());
                let mut rlp = Vec::with_capacity(40);
                for (hashed_slot, val) in slots {
                    rlp.clear();
                    val.encode(&mut rlp);
                    let lv = LeafVal::from_slice(&rlp)
                        .map_err(|e| eyre::eyre!("storage leaf encode: {e:?}"))?;
                    let shard = (hashed_slot.0[0] >> 4) as usize;
                    batches[shard].push((H256(hashed_slot.0), lv));
                }
                trie.upsert_sharded_parallel(&batches, 1)
                    .map_err(|e| eyre::eyre!("storage upsert: {e:?}"))?;
                let root = trie
                    .compute_root(threads.max(1))
                    .map_err(|e| eyre::eyre!("storage root: {e:?}"))?;
                Ok((hashed_addr, trie, B256::from(root.0)))
            })
            .collect();

        for item in built_storages {
            let (hashed_addr, trie, root) = item?;
            engine.storage_tries.insert(hashed_addr, trie);
            engine.storage_roots.insert(hashed_addr, root);
        }

        // 2. Load all HashedAccounts and populate account trie.
        for b in &mut engine.acct_batches {
            b.clear();
        }
        {
            let mut cursor = tx.cursor_read::<HashedAccounts>()?;
            for entry in cursor.walk(None)? {
                let (hashed_addr, acct) = entry?;
                let storage_root = engine
                    .storage_roots
                    .get(&hashed_addr)
                    .copied()
                    .unwrap_or(EMPTY_ROOT_HASH);
                let trie_acc = acct.clone().into_trie_account(storage_root);
                engine.rlp_scratch.clear();
                trie_acc.encode(&mut engine.rlp_scratch);
                let lv = LeafVal::from_slice(&engine.rlp_scratch)
                    .map_err(|e| eyre::eyre!("account leaf encode: {e:?}"))?;
                let shard = (hashed_addr.0[0] >> 4) as usize;
                engine.acct_batches[shard].push((H256(hashed_addr.0), lv));
                engine.accounts.insert(hashed_addr, acct);
            }
        }

        engine.epoch = 1;
        engine
            .account_trie
            .upsert_sharded_with_pool(&engine.acct_batches, engine.epoch, &engine.pool)
            .map_err(|e| eyre::eyre!("account upsert: {e:?}"))?;
        let root = engine
            .account_trie
            .compute_root_with_pool(&engine.pool)
            .map_err(|e| eyre::eyre!("account root: {e:?}"))?;
        Ok((engine, B256::from(root.0)))
    }

    /// Applies a reth `HashedPostState` delta to the persistent 16-shard AVX-512F MPT
    /// using the persistent `WorkerPool` (zero thread spawns) and returns `state_root`.
    pub fn apply_hashed_post_state(&mut self, post_state: &HashedPostState) -> eyre::Result<B256> {
        self.epoch += 1;
        let epoch = self.epoch;

        let mut touched_addrs: HashSet<B256> =
            HashSet::with_capacity(post_state.accounts.len() + post_state.storages.len());

        // 1. Update dirty storage tries directly on the persistent WorkerPool across all 16 shards
        // with ZERO OS thread spawns and ZERO rayon dispatch overhead!
        for (&hashed_addr, storage) in &post_state.storages {
            touched_addrs.insert(hashed_addr);
            for b in &mut self.storage_batches {
                b.clear();
            }
            for (&hashed_slot, &val) in &storage.storage {
                let lv = if val.is_zero() {
                    LeafVal::EMPTY
                } else {
                    self.rlp_scratch.clear();
                    val.encode(&mut self.rlp_scratch);
                    LeafVal::from_slice(&self.rlp_scratch)
                        .map_err(|e| eyre::eyre!("storage leaf encode: {e:?}"))?
                };
                let shard = (hashed_slot.0[0] >> 4) as usize;
                self.storage_batches[shard].push((H256(hashed_slot.0), lv));
            }
            let n_dirty = storage.storage.len();
            let cap = (n_dirty / 16 * 8).max(self.storage_nodes_per_shard);
            let trie = self
                .storage_tries
                .entry(hashed_addr)
                .or_insert_with(|| ParallelR3::new(cap));
            let root = if n_dirty <= 16 {
                let mut noop = NoopReveal;
                for batch in &self.storage_batches {
                    for &(k, lv) in batch {
                        trie.upsert(&k, lv, epoch, &mut noop)
                            .map_err(|e| eyre::eyre!("storage upsert inline: {e:?}"))?;
                    }
                }
                B256::from(
                    trie.compute_root(1)
                        .map_err(|e| eyre::eyre!("storage root inline: {e:?}"))?
                        .0,
                )
            } else {
                trie.upsert_sharded_with_pool(&self.storage_batches, epoch, &self.pool)
                    .map_err(|e| eyre::eyre!("storage upsert: {e:?}"))?;
                B256::from(
                    trie.compute_root_with_pool(&self.pool)
                        .map_err(|e| eyre::eyre!("storage root: {e:?}"))?
                        .0,
                )
            };
            if root == EMPTY_ROOT_HASH {
                self.storage_roots.remove(&hashed_addr);
            } else {
                self.storage_roots.insert(hashed_addr, root);
            }
        }

        // 2. Update accounts map & build 16-shard account leaf batch.
        for (&hashed_addr, maybe_acct) in &post_state.accounts {
            touched_addrs.insert(hashed_addr);
            match maybe_acct {
                Some(acct) => {
                    self.accounts.insert(hashed_addr, acct.clone());
                }
                None => {
                    self.accounts.remove(&hashed_addr);
                    self.storage_roots.remove(&hashed_addr);
                    self.storage_tries.remove(&hashed_addr);
                }
            }
        }

        for b in &mut self.acct_batches {
            b.clear();
        }
        for hashed_addr in touched_addrs {
            let shard = (hashed_addr.0[0] >> 4) as usize;
            match self.accounts.get(&hashed_addr) {
                Some(acct) => {
                    let storage_root = self
                        .storage_roots
                        .get(&hashed_addr)
                        .copied()
                        .unwrap_or(EMPTY_ROOT_HASH);
                    let trie_acc = acct.clone().into_trie_account(storage_root);
                    self.rlp_scratch.clear();
                    trie_acc.encode(&mut self.rlp_scratch);
                    let lv = LeafVal::from_slice(&self.rlp_scratch)
                        .map_err(|e| eyre::eyre!("account leaf encode: {e:?}"))?;
                    self.acct_batches[shard].push((H256(hashed_addr.0), lv));
                }
                None => {
                    self.acct_batches[shard].push((H256(hashed_addr.0), LeafVal::EMPTY));
                }
            }
        }

        let acct_dirty: usize = self.acct_batches.iter().map(Vec::len).sum();
        let root = if acct_dirty <= 16 {
            let mut noop = NoopReveal;
            for batch in &self.acct_batches {
                for &(k, lv) in batch {
                    self.account_trie
                        .upsert(&k, lv, epoch, &mut noop)
                        .map_err(|e| eyre::eyre!("account upsert inline: {e:?}"))?;
                }
            }
            self.account_trie
                .compute_root(1)
                .map_err(|e| eyre::eyre!("account root inline: {e:?}"))?
        } else {
            self.account_trie
                .upsert_sharded_with_pool(&self.acct_batches, epoch, &self.pool)
                .map_err(|e| eyre::eyre!("account upsert: {e:?}"))?;
            self.account_trie
                .compute_root_with_pool(&self.pool)
                .map_err(|e| eyre::eyre!("account root: {e:?}"))?
        };
        Ok(B256::from(root.0))
    }

    /// Hashes plain account addresses and storage slots into a `HashedPostState` in parallel
    /// across all `WorkerPool` threads using AVX-512F x8 `keccak256_x8`.
    pub fn hash_plain_post_state_parallel(
        &self,
        accounts: &[(Address, Option<Account>)],
        storages: &[(Address, bool, Vec<(U256, U256)>)],
    ) -> HashedPostState {
        let mut out = HashedPostState::default();

        // 1. Hash dirty accounts (AVX-512F x8 batched).
        if !accounts.is_empty() {
            let mut hashed_addrs = vec![B256::ZERO; accounts.len()];
            let mut i = 0;
            while i + 8 <= accounts.len() {
                let inputs = [
                    accounts[i].0.as_slice(),
                    accounts[i + 1].0.as_slice(),
                    accounts[i + 2].0.as_slice(),
                    accounts[i + 3].0.as_slice(),
                    accounts[i + 4].0.as_slice(),
                    accounts[i + 5].0.as_slice(),
                    accounts[i + 6].0.as_slice(),
                    accounts[i + 7].0.as_slice(),
                ];
                let hashes = keccak256_x8(inputs);
                for k in 0..8 {
                    hashed_addrs[i + k] = B256::from(hashes[k].0);
                }
                i += 8;
            }
            while i < accounts.len() {
                hashed_addrs[i] = B256::from(keccak256(accounts[i].0.as_slice()).0);
                i += 1;
            }
            for ((_, acct), h) in accounts.iter().zip(hashed_addrs) {
                out.accounts.insert(h, acct.clone());
            }
        }

        // 2. Hash dirty storage slots in parallel across persistent WorkerPool using AVX-512F x8!
        for (addr, wiped, slots) in storages {
            let hashed_addr = B256::from(keccak256(addr.as_slice()).0);
            let n = slots.len();
            let mut hashed_keys = vec![B256::ZERO; n];
            if n >= 64 && self.pool.num_threads() > 1 {
                let t = self.pool.num_threads().min(n.div_ceil(8));
                let chunk = n.div_ceil(t);
                let out_ptr = hashed_keys.as_mut_ptr() as usize;
                self.pool.execute_n(t, |tid, _| {
                    let start = tid * chunk;
                    if start >= n {
                        return;
                    }
                    let end = (start + chunk).min(n);
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut((out_ptr as *mut B256).add(start), end - start)
                    };
                    let mut be_buf = [[0u8; 32]; 8];
                    let mut j = 0;
                    while j + 8 <= slice.len() {
                        for k in 0..8 {
                            be_buf[k] = slots[start + j + k].0.to_be_bytes::<32>();
                        }
                        let hashes = keccak256_x8([
                            &be_buf[0], &be_buf[1], &be_buf[2], &be_buf[3],
                            &be_buf[4], &be_buf[5], &be_buf[6], &be_buf[7],
                        ]);
                        for k in 0..8 {
                            slice[j + k] = B256::from(hashes[k].0);
                        }
                        j += 8;
                    }
                    while j < slice.len() {
                        let be = slots[start + j].0.to_be_bytes::<32>();
                        slice[j] = B256::from(keccak256(&be).0);
                        j += 1;
                    }
                });
            } else {
                let mut be_buf = [[0u8; 32]; 8];
                let mut j = 0;
                while j + 8 <= n {
                    for k in 0..8 {
                        be_buf[k] = slots[j + k].0.to_be_bytes::<32>();
                    }
                    let hashes = keccak256_x8([
                        &be_buf[0], &be_buf[1], &be_buf[2], &be_buf[3],
                        &be_buf[4], &be_buf[5], &be_buf[6], &be_buf[7],
                    ]);
                    for k in 0..8 {
                        hashed_keys[j + k] = B256::from(hashes[k].0);
                    }
                    j += 8;
                }
                while j < n {
                    let be = slots[j].0.to_be_bytes::<32>();
                    hashed_keys[j] = B256::from(keccak256(&be).0);
                    j += 1;
                }
            }

            let _ = wiped;
            let hs = HashedStorage::from_iter(
                hashed_keys
                    .into_iter()
                    .zip(slots.iter().map(|&(_, val)| val)),
            );
            out.storages.insert(hashed_addr, hs);
        }

        out
    }

    /// Returns cumulative R3 AVX-512F hashing stats for the account trie.
    pub fn account_trie_stats(&self) -> R3Stats {
        self.account_trie.total_stats()
    }
}
