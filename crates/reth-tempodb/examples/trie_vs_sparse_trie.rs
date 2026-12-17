//! Honest head-to-head state-root benchmark comparing:
//!   1. Reth live `SparseStateTrie` (`reth_trie_sparse`, default `ArenaParallelSparseTrie` via rayon)
//!   2. `TempoDbParallelRoot` (`tempodb_r3::ParallelR3`, 16C AVX-512F x8 Keccak-256 + persistent `WorkerPool`)
//!   3. `tempodb_r3::FlatBinaryBlake3Committer` (16C AVX-512F x16 BLAKE3 — TIP-3b reference)
//!
//! Workload:
//!   - Scales: 10,000 / 50,000 / 100,000 initial TIP-20 storage slots (under PATH_USD) + 1,000 accounts.
//!   - Measured: 10 blocks x (500 dirty storage slots + 10 dirty accounts) per block.
//!   - Reports BOTH:
//!       (a) End-to-end: plain -> hashed + trie update + root computation
//!       (b) Trie-only:  trie update + root computation given pre-hashed `HashedPostState`
//!   - Asserts 100% BIT-EXACT identical Ethereum `state_root` between Reth `SparseStateTrie` and
//!     `TempoDbParallelRoot` on the initial state and on EVERY single block!

use std::{
    collections::HashMap,
    hint::black_box,
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, U256, keccak256, map::B256Map};
use alloy_rlp::Encodable;
use reth_primitives_traits::Account;
use reth_tempodb::TempoDbParallelRoot;
use reth_trie_common::{EMPTY_ROOT_HASH, HashedPostState, HashedStorage, TrieAccount};
use reth_trie_sparse::{LeafUpdate, RevealableSparseTrie, SparseStateTrie, TrieNodeEpoch};
use tempo_precompiles::PATH_USD_ADDRESS;
use tempodb_primitives::{H256, WorkerPool, keccak256 as tdb_keccak256, keccak256_x8};
use tempodb_r3::{FlatBinaryBlake3Committer, LeafVal};

const SCALES: [usize; 3] = [10_000, 50_000, 100_000];
const INITIAL_ACCOUNTS: usize = 1_000;
const WARMUP_BLOCKS: usize = 2;
const BLOCKS: usize = 10;
const DIRTY_SLOTS_PER_BLOCK: usize = 500;
const DIRTY_ACCOUNTS_PER_BLOCK: usize = 10;
const WORKER_THREADS: usize = 16;

/// Deterministic xorshift64* PRNG (zero external RNG dependencies).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

struct PlainBlockDelta {
    accounts: Vec<(Address, Option<Account>)>,
    storages: Vec<(Address, bool, Vec<(U256, U256)>)>,
}

fn make_account_addr(idx: u64) -> Address {
    let h = keccak256(idx.to_be_bytes());
    Address::from_slice(&h.as_slice()[12..32])
}

fn make_slot_key(idx: u64) -> U256 {
    // Realistic TIP-20 balances[addr] mapping slot: keccak256(abi.encode(addr, 0))
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(make_account_addr(idx).as_slice());
    U256::from_be_bytes(keccak256(buf).0)
}

fn make_account(nonce: u64, balance: u128) -> Account {
    Account {
        nonce,
        balance: U256::from(balance),
        bytecode_hash: None,
        ..Default::default()
    }
}

/// Standard Reth plain -> hashed conversion using `alloy_primitives::keccak256`.
fn hash_plain_reth(delta: &PlainBlockDelta) -> HashedPostState {
    let mut out = HashedPostState::default();
    for (addr, acct) in &delta.accounts {
        out.accounts.insert(keccak256(addr.as_slice()), acct.clone());
    }
    for (addr, _wiped, slots) in &delta.storages {
        let hashed_addr = keccak256(addr.as_slice());
        let hs = HashedStorage::from_iter(
            slots
                .iter()
                .map(|&(slot, val)| (keccak256(slot.to_be_bytes::<32>()), val)),
        );
        out.storages.insert(hashed_addr, hs);
    }
    out
}

/// Parallel AVX-512F x8 Keccak-256 plain -> hashed using an existing `WorkerPool`
/// (identical algorithm to `TempoDbParallelRoot::hash_plain_post_state_parallel`).
fn hash_plain_with_pool(
    pool: &WorkerPool,
    accounts: &[(Address, Option<Account>)],
    storages: &[(Address, bool, Vec<(U256, U256)>)],
) -> HashedPostState {
    let mut out = HashedPostState::default();
    if !accounts.is_empty() {
        let mut hashed_addrs = vec![B256::ZERO; accounts.len()];
        let mut i = 0;
        while i + 8 <= accounts.len() {
            let hashes = keccak256_x8([
                accounts[i].0.as_slice(),
                accounts[i + 1].0.as_slice(),
                accounts[i + 2].0.as_slice(),
                accounts[i + 3].0.as_slice(),
                accounts[i + 4].0.as_slice(),
                accounts[i + 5].0.as_slice(),
                accounts[i + 6].0.as_slice(),
                accounts[i + 7].0.as_slice(),
            ]);
            for k in 0..8 {
                hashed_addrs[i + k] = B256::from(hashes[k].0);
            }
            i += 8;
        }
        while i < accounts.len() {
            hashed_addrs[i] = B256::from(tdb_keccak256(accounts[i].0.as_slice()).0);
            i += 1;
        }
        for ((_, acct), h) in accounts.iter().zip(hashed_addrs) {
            out.accounts.insert(h, acct.clone());
        }
    }
    for (addr, _wiped, slots) in storages {
        let hashed_addr = B256::from(tdb_keccak256(addr.as_slice()).0);
        let n = slots.len();
        let mut hashed_keys = vec![B256::ZERO; n];
        if n >= 64 && pool.num_threads() > 1 {
            let t = pool.num_threads().min(n.div_ceil(8));
            let chunk = n.div_ceil(t);
            let out_ptr = hashed_keys.as_mut_ptr() as usize;
            pool.execute_n(t, |tid, _| {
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
                    slice[j] = B256::from(tdb_keccak256(&be).0);
                    j += 1;
                }
            });
        } else {
            for (j, &(slot, _)) in slots.iter().enumerate() {
                hashed_keys[j] = B256::from(tdb_keccak256(&slot.to_be_bytes::<32>()).0);
            }
        }
        let hs = HashedStorage::from_iter(
            hashed_keys
                .into_iter()
                .zip(slots.iter().map(|&(_, val)| val)),
        );
        out.storages.insert(hashed_addr, hs);
    }
    out
}

/// Wrapper around Reth's live `SparseStateTrie` (backed by `ArenaParallelSparseTrie`).
struct RethSparseEngine {
    trie: SparseStateTrie,
    epoch: u64,
}

impl RethSparseEngine {
    fn new() -> Self {
        let mut trie = SparseStateTrie::new();
        trie.set_accounts_trie(RevealableSparseTrie::revealed_empty());
        Self { trie, epoch: 0 }
    }

    fn apply_hashed_post_state(&mut self, post_state: &HashedPostState) -> B256 {
        self.epoch += 1;
        let epoch = TrieNodeEpoch::new(self.epoch);

        // 1. Update dirty storage tries and compute their storage roots.
        let mut storage_roots = B256Map::default();
        for (&hashed_addr, storage) in &post_state.storages {
            let mut storage_trie = self
                .trie
                .take_storage_trie(&hashed_addr)
                .unwrap_or_else(RevealableSparseTrie::revealed_empty);

            let mut updates: B256Map<LeafUpdate> = storage
                .storage
                .iter()
                .map(|(&hashed_slot, &val)| {
                    let encoded = if val.is_zero() {
                        Vec::new()
                    } else {
                        alloy_rlp::encode_fixed_size(&val).to_vec()
                    };
                    (hashed_slot, LeafUpdate::Changed(encoded))
                })
                .collect();

            storage_trie
                .update_leaves(&mut updates, |_, _| {})
                .expect("sparse storage update_leaves");
            assert!(updates.is_empty(), "all storage leaves should be revealed");

            let storage_root = storage_trie
                .root(epoch)
                .expect("sparse storage root");
            self.trie.insert_storage_trie(hashed_addr, storage_trie);
            storage_roots.insert(hashed_addr, storage_root);
        }

        // 2. Update dirty account leaves (including accounts whose storage root changed).
        let mut account_updates = B256Map::default();
        for (&hashed_addr, maybe_acct) in &post_state.accounts {
            let update = match maybe_acct {
                Some(acct) => {
                    let storage_root = storage_roots.remove(&hashed_addr).unwrap_or_else(|| {
                        self.trie
                            .get_account_value(&hashed_addr)
                            .map(|bytes| {
                                let ta: TrieAccount = alloy_rlp::decode_exact(bytes)
                                    .expect("decode existing TrieAccount");
                                ta.storage_root
                            })
                            .unwrap_or(EMPTY_ROOT_HASH)
                    });
                    LeafUpdate::Changed(alloy_rlp::encode(acct.clone().into_trie_account(storage_root)))
                }
                None => {
                    storage_roots.remove(&hashed_addr);
                    LeafUpdate::Changed(Vec::new())
                }
            };
            account_updates.insert(hashed_addr, update);
        }

        for (hashed_addr, storage_root) in storage_roots {
            let existing = self
                .trie
                .get_account_value(&hashed_addr)
                .expect("storage owner account must exist");
            let mut ta: TrieAccount =
                alloy_rlp::decode_exact(existing).expect("decode existing TrieAccount");
            ta.storage_root = storage_root;
            account_updates.insert(hashed_addr, LeafUpdate::Changed(alloy_rlp::encode(ta)));
        }

        self.trie
            .trie_mut()
            .update_leaves(&mut account_updates, |_, _| {})
            .expect("sparse account update_leaves");
        assert!(account_updates.is_empty(), "all account leaves should be revealed");

        self.trie.root(epoch).expect("sparse state root")
    }
}

/// TIP-3b Flat-Bucketed Binary BLAKE3 state committer (16C AVX-512F x16 BLAKE3 + WorkerPool).
struct Blake3StateEngine {
    account_tree: FlatBinaryBlake3Committer,
    storage_trees: HashMap<B256, FlatBinaryBlake3Committer>,
    accounts: HashMap<B256, Account>,
    storage_roots: HashMap<B256, B256>,
    storage_cap_per_shard: usize,
    pool: WorkerPool,
    acct_batches: [Vec<(H256, LeafVal)>; 16],
    storage_batches: [Vec<(H256, LeafVal)>; 16],
    rlp_scratch: Vec<u8>,
}

impl Blake3StateEngine {
    fn new(account_cap_per_shard: usize, storage_cap_per_shard: usize, threads: usize) -> Self {
        Self {
            account_tree: FlatBinaryBlake3Committer::with_default_buckets(account_cap_per_shard),
            storage_trees: HashMap::new(),
            accounts: HashMap::new(),
            storage_roots: HashMap::new(),
            storage_cap_per_shard,
            pool: WorkerPool::new(threads.max(1)),
            acct_batches: core::array::from_fn(|_| Vec::new()),
            storage_batches: core::array::from_fn(|_| Vec::new()),
            rlp_scratch: Vec::with_capacity(128),
        }
    }

    fn apply_hashed_post_state(&mut self, post_state: &HashedPostState) -> B256 {
        let mut touched_addrs = Vec::with_capacity(post_state.accounts.len() + post_state.storages.len());

        for (&hashed_addr, storage) in &post_state.storages {
            touched_addrs.push(hashed_addr);
            for b in &mut self.storage_batches {
                b.clear();
            }
            for (&hashed_slot, &val) in &storage.storage {
                let lv = if val.is_zero() {
                    LeafVal::EMPTY
                } else {
                    self.rlp_scratch.clear();
                    val.encode(&mut self.rlp_scratch);
                    LeafVal::from_slice(&self.rlp_scratch).expect("blake3 storage leaf")
                };
                let shard = (hashed_slot.0[0] >> 4) as usize;
                self.storage_batches[shard].push((H256(hashed_slot.0), lv));
            }
            let cap = self.storage_cap_per_shard;
            let tree = self
                .storage_trees
                .entry(hashed_addr)
                .or_insert_with(|| FlatBinaryBlake3Committer::with_default_buckets(cap));
            tree.upsert_sharded_with_pool(&self.storage_batches, &self.pool)
                .expect("blake3 storage upsert");
            let root = B256::from(
                tree.compute_root_with_pool(&self.pool)
                    .expect("blake3 storage root")
                    .0,
            );
            self.storage_roots.insert(hashed_addr, root);
        }

        for (&hashed_addr, maybe_acct) in &post_state.accounts {
            touched_addrs.push(hashed_addr);
            match maybe_acct {
                Some(acct) => {
                    self.accounts.insert(hashed_addr, acct.clone());
                }
                None => {
                    self.accounts.remove(&hashed_addr);
                    self.storage_roots.remove(&hashed_addr);
                    self.storage_trees.remove(&hashed_addr);
                }
            }
        }

        touched_addrs.sort_unstable();
        touched_addrs.dedup();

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
                    let lv = LeafVal::from_slice(&self.rlp_scratch).expect("blake3 acct leaf");
                    self.acct_batches[shard].push((H256(hashed_addr.0), lv));
                }
                None => {
                    self.acct_batches[shard].push((H256(hashed_addr.0), LeafVal::EMPTY));
                }
            }
        }

        self.account_tree
            .upsert_sharded_with_pool(&self.acct_batches, &self.pool)
            .expect("blake3 account upsert");
        let root = self
            .account_tree
            .compute_root_with_pool(&self.pool)
            .expect("blake3 account root");
        B256::from(root.0)
    }
}

fn generate_initial_state(num_slots: usize) -> PlainBlockDelta {
    let mut accounts = Vec::with_capacity(INITIAL_ACCOUNTS + 1);
    accounts.push((
        PATH_USD_ADDRESS,
        Some(Account {
            nonce: 1,
            balance: U256::ZERO,
            bytecode_hash: Some(keccak256(b"TIP20_PATH_USD")),
            ..Default::default()
        }),
    ));
    for i in 0..INITIAL_ACCOUNTS {
        accounts.push((
            make_account_addr(i as u64 + 1),
            Some(make_account(1, 1_000_000_000 + i as u128)),
        ));
    }

    let mut slots = Vec::with_capacity(num_slots);
    for i in 0..num_slots {
        slots.push((make_slot_key(i as u64 + 1), U256::from(10_000u64 + i as u64)));
    }

    PlainBlockDelta {
        accounts,
        storages: vec![(PATH_USD_ADDRESS, false, slots)],
    }
}

fn generate_block_deltas(initial_slots: usize, blocks: usize) -> Vec<PlainBlockDelta> {
    let mut rng = Rng::new(0x5EED_CAFE_0000_0000 ^ (initial_slots as u64));
    let mut next_new_slot = initial_slots as u64 + 1;
    let mut next_new_acct = INITIAL_ACCOUNTS as u64 + 1;
    let mut deltas = Vec::with_capacity(blocks);

    for b in 0..blocks {
        // 500 dirty storage slots: 380 updates to existing slots, 100 new inserts, 20 zero-deletes
        let mut slot_map: HashMap<U256, U256> = HashMap::with_capacity(DIRTY_SLOTS_PER_BLOCK);
        while slot_map.len() < 380 {
            let idx = (rng.next_u64() % initial_slots as u64) + 1;
            let val = U256::from((rng.next_u64() | 1) as u128 + (b as u128) * 1_000_000);
            slot_map.insert(make_slot_key(idx), val);
        }
        while slot_map.len() < 480 {
            let idx = next_new_slot;
            next_new_slot += 1;
            let val = U256::from((rng.next_u64() | 1) as u128);
            slot_map.insert(make_slot_key(idx), val);
        }
        while slot_map.len() < DIRTY_SLOTS_PER_BLOCK {
            let idx = (rng.next_u64() % initial_slots as u64) + 1;
            slot_map.insert(make_slot_key(idx), U256::ZERO);
        }
        let slots: Vec<(U256, U256)> = slot_map.into_iter().collect();

        // 10 dirty accounts: 8 existing account updates + 2 new accounts
        let mut acct_map: HashMap<Address, Option<Account>> =
            HashMap::with_capacity(DIRTY_ACCOUNTS_PER_BLOCK);
        while acct_map.len() < 8 {
            let idx = (rng.next_u64() % INITIAL_ACCOUNTS as u64) + 1;
            acct_map.insert(
                make_account_addr(idx),
                Some(make_account(b as u64 + 2, (rng.next_u64() as u128) + 1)),
            );
        }
        while acct_map.len() < DIRTY_ACCOUNTS_PER_BLOCK {
            let idx = next_new_acct;
            next_new_acct += 1;
            acct_map.insert(
                make_account_addr(idx),
                Some(make_account(1, (rng.next_u64() as u128) + 1)),
            );
        }
        let accounts: Vec<(Address, Option<Account>)> = acct_map.into_iter().collect();

        deltas.push(PlainBlockDelta {
            accounts,
            storages: vec![(PATH_USD_ADDRESS, false, slots)],
        });
    }

    deltas
}

#[derive(Clone, Copy)]
struct Stats {
    mean_us: f64,
    p50_us: f64,
    min_us: f64,
    max_us: f64,
}

fn summarize(samples: &[Duration]) -> Stats {
    let mut us: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1e6).collect();
    us.sort_by(|a, b| a.total_cmp(b));
    let sum: f64 = us.iter().sum();
    let mean_us = sum / us.len() as f64;
    let mid = us.len() / 2;
    let p50_us = if us.len() % 2 == 0 {
        (us[mid - 1] + us[mid]) * 0.5
    } else {
        us[mid]
    };
    Stats {
        mean_us,
        p50_us,
        min_us: us[0],
        max_us: us[us.len() - 1],
    }
}

struct ScaleRow {
    scale: usize,
    reth_e2e: Stats,
    r3_e2e: Stats,
    b3_e2e: Stats,
    reth_trie: Stats,
    r3_trie: Stats,
    b3_trie: Stats,
    verified_blocks: usize,
}

fn bench_scale(scale: usize) -> ScaleRow {
    eprintln!(
        "\n=== Scale: {scale} initial TIP-20 storage slots + {INITIAL_ACCOUNTS} accounts | {WARMUP_BLOCKS} warmup + {BLOCKS} measured blocks x ({DIRTY_SLOTS_PER_BLOCK} slots + {DIRTY_ACCOUNTS_PER_BLOCK} accts) ==="
    );

    let init_plain = generate_initial_state(scale);
    let init_hashed = hash_plain_reth(&init_plain);
    let deltas = generate_block_deltas(scale, WARMUP_BLOCKS + BLOCKS);

    // Pre-size slabs cleanly for 100k+ slots across 16 shards (~6.5k leaves/shard -> ~15k-20k nodes/shard).
    let r3_storage_nodes_per_shard = (scale / 16 * 4).max(32_768);
    let b3_storage_entries_per_shard = (scale / 16 * 2).max(4_096);

    // Run each engine cleanly in isolation (drop WorkerPool before starting next arm)
    // so spinning worker pools never contend with each other or with rayon.

    // --- Arm 1: Reth live SparseStateTrie (ArenaParallelSparseTrie via rayon) ---
    let mut reth_hash_d = Vec::with_capacity(BLOCKS);
    let mut reth_trie_d = Vec::with_capacity(BLOCKS);
    let mut reth_roots = Vec::with_capacity(WARMUP_BLOCKS + BLOCKS);
    let (reth_init_root, t_reth_init) = {
        let mut reth = RethSparseEngine::new();
        let t0 = Instant::now();
        let init_root = reth.apply_hashed_post_state(&init_hashed);
        let t_init = t0.elapsed();

        for (i, delta) in deltas.iter().enumerate() {
            let th0 = Instant::now();
            let hashed = hash_plain_reth(delta);
            let d_hash = th0.elapsed();

            let tt0 = Instant::now();
            let root = black_box(reth.apply_hashed_post_state(&hashed));
            let d_trie = tt0.elapsed();

            reth_roots.push(root);
            if i >= WARMUP_BLOCKS {
                reth_hash_d.push(d_hash);
                reth_trie_d.push(d_trie);
            }
        }
        (init_root, t_init)
    };

    // --- Arm 2: TempoDbParallelRoot (ParallelR3 16C AVX-512F x8 Keccak-256 + WorkerPool) ---
    let mut r3_hash_d = Vec::with_capacity(BLOCKS);
    let mut r3_trie_d = Vec::with_capacity(BLOCKS);
    let mut r3_roots = Vec::with_capacity(WARMUP_BLOCKS + BLOCKS);
    let (r3_init_root, t_r3_init) = {
        let mut tempodb = TempoDbParallelRoot::with_capacities(
            32_768,
            r3_storage_nodes_per_shard,
            WORKER_THREADS,
        );
        let t0 = Instant::now();
        let init_root = tempodb
            .apply_hashed_post_state(&init_hashed)
            .expect("TempoDbParallelRoot init");
        let t_init = t0.elapsed();

        for (i, delta) in deltas.iter().enumerate() {
            let th0 = Instant::now();
            let hashed = tempodb.hash_plain_post_state_parallel(&delta.accounts, &delta.storages);
            let d_hash = th0.elapsed();

            let tt0 = Instant::now();
            let root = black_box(
                tempodb
                    .apply_hashed_post_state(&hashed)
                    .expect("TempoDbParallelRoot apply"),
            );
            let d_trie = tt0.elapsed();

            r3_roots.push(root);
            if i >= WARMUP_BLOCKS {
                r3_hash_d.push(d_hash);
                r3_trie_d.push(d_trie);
            }
        }
        (init_root, t_init)
    };

    // --- Arm 3: FlatBinaryBlake3Committer (16C AVX-512F x16 BLAKE3 + WorkerPool) ---
    // Note: Mode (a) includes parallel AVX-512F x8 key hashing (same cost as Arm 2) for apples-to-apples E2E.
    let mut b3_hash_d = Vec::with_capacity(BLOCKS);
    let mut b3_trie_d = Vec::with_capacity(BLOCKS);
    let (b3_init_root, t_b3_init) = {
        let mut blake3 = Blake3StateEngine::new(4_096, b3_storage_entries_per_shard, WORKER_THREADS);
        // Pre-hash using a lightweight helper without keeping a second WorkerPool alive:
        // hash_plain_reth is only used if we don't reuse blake3.pool; instead reuse blake3.pool directly!
        let t0 = Instant::now();
        let init_root = blake3.apply_hashed_post_state(&init_hashed);
        let t_init = t0.elapsed();

        for (i, delta) in deltas.iter().enumerate() {
            let th0 = Instant::now();
            let hashed = hash_plain_with_pool(&blake3.pool, &delta.accounts, &delta.storages);
            let d_hash = th0.elapsed();

            let tt0 = Instant::now();
            let root = black_box(blake3.apply_hashed_post_state(&hashed));
            let d_trie = tt0.elapsed();

            assert_ne!(root, B256::ZERO);
            if i >= WARMUP_BLOCKS {
                b3_hash_d.push(d_hash);
                b3_trie_d.push(d_trie);
            }
        }
        (init_root, t_init)
    };

    // Strict bit-exact verification on initial state + ALL warmup & measured blocks!
    assert_eq!(
        reth_init_root, r3_init_root,
        "INITIAL ROOT MISMATCH at scale={scale}: reth={reth_init_root:#x} != tempodb={r3_init_root:#x}"
    );
    assert_ne!(b3_init_root, B256::ZERO, "blake3 init root should be non-zero");

    let mut verified_blocks = 0usize;
    for (i, (&rr, &tr)) in reth_roots.iter().zip(&r3_roots).enumerate() {
        assert_eq!(
            rr, tr,
            "BIT-EXACT MISMATCH at scale={scale} block={}: reth={rr:#x} != tempodb={tr:#x}",
            i + 1
        );
        if i >= WARMUP_BLOCKS {
            verified_blocks += 1;
        }
    }

    eprintln!(
        "  Seeded {scale} slots: init_root={reth_init_root:#x} (BIT-EXACT) | seed times: Reth={:.1}ms, TempoDB-R3={:.1}ms, BLAKE3={:.1}ms",
        t_reth_init.as_secs_f64() * 1e3,
        t_r3_init.as_secs_f64() * 1e3,
        t_b3_init.as_secs_f64() * 1e3,
    );

    let reth_e2e_d: Vec<Duration> = reth_hash_d.iter().zip(&reth_trie_d).map(|(a, b)| *a + *b).collect();
    let r3_e2e_d: Vec<Duration> = r3_hash_d.iter().zip(&r3_trie_d).map(|(a, b)| *a + *b).collect();
    let b3_e2e_d: Vec<Duration> = b3_hash_d.iter().zip(&b3_trie_d).map(|(a, b)| *a + *b).collect();

    ScaleRow {
        scale,
        reth_e2e: summarize(&reth_e2e_d),
        r3_e2e: summarize(&r3_e2e_d),
        b3_e2e: summarize(&b3_e2e_d),
        reth_trie: summarize(&reth_trie_d),
        r3_trie: summarize(&r3_trie_d),
        b3_trie: summarize(&b3_trie_d),
        verified_blocks,
    }
}

fn main() {
    println!(
        "=== Head-to-Head State-Root Benchmark ==="
    );
    println!(
        "Rayon threads: {} | TempoDB WorkerPool threads: {} | Workload: {} blocks x ({} dirty slots + {} dirty accounts)",
        rayon::current_num_threads(),
        WORKER_THREADS,
        BLOCKS,
        DIRTY_SLOTS_PER_BLOCK,
        DIRTY_ACCOUNTS_PER_BLOCK,
    );

    let rows: Vec<ScaleRow> = SCALES.iter().map(|&s| bench_scale(s)).collect();

    println!();
    println!("### (a) End-to-End: plain -> hashed + trie update + state root (mean / p50 us/block)");
    println!("| Initial Slots | Reth SparseStateTrie | TempoDbParallelRoot (16C AVX-512 Keccak) | Speedup (R3 vs Reth) | FlatBinaryBlake3 (16C AVX-512 BLAKE3) | Speedup (B3 vs Reth) | Bit-Exact |");
    println!("|---:|---:|---:|---:|---:|---:|:---:|");
    for r in &rows {
        let sp_r3 = r.reth_e2e.mean_us / r.r3_e2e.mean_us;
        let sp_b3 = r.reth_e2e.mean_us / r.b3_e2e.mean_us;
        println!(
            "| {:>10} | {:>7.1} / {:>7.1} us | {:>7.1} / {:>7.1} us | {:>6.2}x | {:>7.1} / {:>7.1} us | {:>6.2}x | {}/{} PASS |",
            r.scale,
            r.reth_e2e.mean_us,
            r.reth_e2e.p50_us,
            r.r3_e2e.mean_us,
            r.r3_e2e.p50_us,
            sp_r3,
            r.b3_e2e.mean_us,
            r.b3_e2e.p50_us,
            sp_b3,
            r.verified_blocks,
            BLOCKS,
        );
    }

    println!();
    println!("### (b) Trie-Only: pre-hashed HashedPostState -> trie update + state root (mean / p50 us/block)");
    println!("| Initial Slots | Reth SparseStateTrie | TempoDbParallelRoot (16C AVX-512 Keccak) | Speedup (R3 vs Reth) | FlatBinaryBlake3 (16C AVX-512 BLAKE3) | Speedup (B3 vs Reth) | Bit-Exact |");
    println!("|---:|---:|---:|---:|---:|---:|:---:|");
    for r in &rows {
        let sp_r3 = r.reth_trie.mean_us / r.r3_trie.mean_us;
        let sp_b3 = r.reth_trie.mean_us / r.b3_trie.mean_us;
        println!(
            "| {:>10} | {:>7.1} / {:>7.1} us | {:>7.1} / {:>7.1} us | {:>6.2}x | {:>7.1} / {:>7.1} us | {:>6.2}x | {}/{} PASS |",
            r.scale,
            r.reth_trie.mean_us,
            r.reth_trie.p50_us,
            r.r3_trie.mean_us,
            r.r3_trie.p50_us,
            sp_r3,
            r.b3_trie.mean_us,
            r.b3_trie.p50_us,
            sp_b3,
            r.verified_blocks,
            BLOCKS,
        );
    }

    println!();
    println!("### Min / Max (us/block) — Trie-Only");
    for r in &rows {
        println!(
            "  scale={:>6}: Reth=[{:.1}, {:.1}] | TempoDB-R3=[{:.1}, {:.1}] | BLAKE3=[{:.1}, {:.1}]",
            r.scale,
            r.reth_trie.min_us,
            r.reth_trie.max_us,
            r.r3_trie.min_us,
            r.r3_trie.max_us,
            r.b3_trie.min_us,
            r.b3_trie.max_us,
        );
    }
}
