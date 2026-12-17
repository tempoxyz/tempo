//! Honest cold-disk E2E benchmark comparing:
//!   - Arm 1 (`--storage.v2`): Stock MDBX + live Reth `SparseStateTrie` (`ArenaParallelSparseTrie`) + evm2
//!   - Arm 2 (`--storage.v3`): Real on-disk `evmdb-disk::EvmdbDiskStore` (flushed to immutable
//!     512 B `O_DIRECT` slabs with L0 cleared before measured blocks so reads MUST hit NVMe
//!     `O_DIRECT`!) + `ParallelR3` + evm2
//!     - Arm 2a: direct on-demand cold `O_DIRECT` reads via `DbTx`/`DbDupCursorRO`
//!     - Arm 2b: batched `io_uring` `O_DIRECT` prewarm (`prewarm_plain_state`) + evm2 + `ParallelR3`
//!
//! Runs across 100,000 and 500,000 initial TIP-20 `PATH_USD` balance slots with real signed Tempo
//! TIP-20 transactions via `TempoEvmConfig` (evm2), isolates each arm in its own OS subprocess
//! for true kernel-measured Peak RSS (`VmHWM`) and `/proc/self/io` accounting, and asserts
//! 100% bit-exact `state_root` and `block_hash` on EVERY block!

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    num::NonZeroU64,
    os::unix::io::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256, map::B256Map};
use alloy_signer::SignerSync;
use alloy_signer_local::MnemonicBuilder;
use alloy_sol_types::SolCall;
use reth_chainspec::EthChainSpec;
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::{
    cursor::DbCursorRO,
    database::Database,
    database_metrics::DatabaseMetrics,
    models::ClientVersion,
    tables::{HashedAccounts, HashedStorages},
    transaction::{DbTx, DbTxMut},
};
use reth_db_common::init::init_genesis;
use reth_evm::{BlockExecutor, ConfigureEvm, database::StateProviderDatabase};
use reth_execution_types::ExecutionOutcome;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_primitives_traits::{
    Account, Block as _, Bytecode, SealedBlock, SignerRecoverable, StorageEntry,
};
use reth_provider::{
    BlockWriter, OriginalValuesKnown, ProviderFactory, StateProviderFactory, StateWriteConfig,
    StateWriter, TrieWriter,
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider},
};
use reth_storage_api::{
    AccountReader, BlockHashReader, BytecodeReader, EvmStateProviderAdapter, HashedPostStateProvider,
    StateProofProvider, StateProvider, StateRootProvider, StorageRootProvider,
    errors::provider::ProviderResult,
};
use reth_tasks::Runtime;
use reth_tempodb::{ActiveIoBackend, TempoDbConfig, TempoDbEnv, TempoDbParallelRoot};
use reth_trie::{HashedPostState, HashedStorage, KeccakKeyHasher, TrieAccount, updates::TrieUpdates};
use reth_trie_common::EMPTY_ROOT_HASH;
use reth_trie_sparse::{LeafUpdate, RevealableSparseTrie, SparseStateTrie, TrieNodeEpoch};
use tempfile::TempDir;
use tempo_chainspec::spec::{DEV, TEMPO_T1_BASE_FEE};
use tempo_contracts::precompiles::ITIP20;
use tempo_evm::TempoEvmConfig;
use tempo_node::node::TempoNode;
use tempo_precompiles::{
    PATH_USD_ADDRESS,
    storage::StorageKey as _,
    tip20::slots as tip20_slots,
};
use tempo_primitives::{
    Block as TempoBlock, BlockBody as TempoBlockBody, TempoHeader, TempoTransaction,
    TempoTxEnvelope,
    transaction::{Call, TEMPO_EXPIRING_NONCE_KEY},
};

const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";
const DEFAULT_SCALES: [usize; 2] = [100_000, 500_000];
const DEFAULT_BLOCKS: u64 = 10;
const DEFAULT_TXS_PER_BLOCK: usize = 500;
const DEFAULT_BASE_DIR: &str = "/mnt/nanocodex-scratch/work";

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
}

/// Drops OS page cache for a regular file without requiring root privileges.
fn evict_file_page_cache(path: &Path) {
    #[cfg(target_os = "linux")]
    {
        const POSIX_FADV_DONTNEED: i32 = 4;
        if let Ok(file) = File::open(path) {
            let _ = file.sync_all();
            // SAFETY: valid open file descriptor, offset=0, len=0 means entire file.
            unsafe {
                let _ = posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED);
            }
        }
    }
}

fn read_proc_io() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/self/io") else {
        return (0, 0);
    };
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            read_bytes = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            write_bytes = rest.trim().parse().unwrap_or(0);
        }
    }
    (read_bytes, write_bytes)
}

/// Returns kernel process Peak RSS (`VmHWM`) in KiB from `/proc/self/status`.
fn read_peak_rss_kib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total += meta.len();
            } else if meta.is_dir() {
                total += dir_size_bytes(&entry.path());
            }
        }
    }
    total
}

fn open_mdbx(dir: &Path) -> DatabaseEnv {
    let mut db = DatabaseEnv::open(
        dir,
        DatabaseEnvKind::RW,
        DatabaseArguments::new(ClientVersion::default()),
    )
    .expect("open mdbx");
    db.create_tables().expect("create tables");
    db
}

fn make_provider_factory<DB>(
    db: DB,
    dir: &Path,
) -> ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>>
where
    DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
{
    let sf = StaticFileProvider::read_write(dir.join("static_files")).unwrap();
    let rocks = RocksDBProvider::builder(dir.join("rocksdb"))
        .with_default_tables()
        .build()
        .unwrap();
    ProviderFactory::<NodeTypesWithDBAdapter<TempoNode, DB>>::new(
        db,
        DEV.clone(),
        sf,
        rocks,
        reth_storage_overlay::OverlayManager::default(),
        Runtime::test(),
    )
    .unwrap()
}

fn make_recipient(idx: usize) -> Address {
    let mut raw = [0u8; 20];
    raw[12..20].copy_from_slice(&(0x1000_0000u64 + idx as u64).to_be_bytes());
    Address::from(raw)
}

fn tip20_balance_slot(addr: Address) -> B256 {
    B256::from(addr.mapping_slot(tip20_slots::BALANCES).to_be_bytes::<32>())
}

fn sign_tip20_tx(
    signer: &alloy_signer_local::PrivateKeySigner,
    chain_id: u64,
    input: Bytes,
    valid_before: u64,
) -> alloy_consensus::transaction::Recovered<TempoTxEnvelope> {
    let tx = TempoTransaction {
        chain_id,
        fee_token: Some(PATH_USD_ADDRESS),
        max_priority_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
        max_fee_per_gas: (TEMPO_T1_BASE_FEE as u128) * 2,
        gas_limit: 500_000,
        calls: vec![Call {
            to: TxKind::Call(PATH_USD_ADDRESS),
            value: U256::ZERO,
            input,
        }],
        access_list: Default::default(),
        nonce_key: TEMPO_EXPIRING_NONCE_KEY,
        nonce: 0,
        fee_payer_signature: None,
        valid_before: Some(NonZeroU64::new(valid_before).unwrap()),
        valid_after: None,
        key_authorization: None,
        tempo_authorization_list: Vec::new(),
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
    let signed = tx.into_signed(sig.into());
    TempoTxEnvelope::from(signed).try_into_recovered().unwrap()
}

/// Live Reth `SparseStateTrie` (`ArenaParallelSparseTrie`) with trie-update emission enabled
/// to represent authentic `--storage.v2` execution.
struct RethSparseEngine {
    trie: SparseStateTrie,
    epoch: u64,
}

impl RethSparseEngine {
    fn from_db_tx<TX: DbTx>(tx: &TX) -> (Self, B256) {
        let mut init = HashedPostState::default();
        {
            let mut cur = tx.cursor_read::<HashedAccounts>().unwrap();
            for entry in cur.walk(None).unwrap() {
                let (haddr, acct) = entry.unwrap();
                init.accounts.insert(haddr, Some(acct));
            }
        }
        {
            let mut cur = tx.cursor_read::<HashedStorages>().unwrap();
            for entry in cur.walk(None).unwrap() {
                let (haddr, slot) = entry.unwrap();
                if !slot.value.is_zero() {
                    init.storages
                        .entry(haddr)
                        .or_default()
                        .storage
                        .insert(slot.key, slot.value);
                }
            }
        }

        let mut trie = SparseStateTrie::default().with_updates(true);
        trie.set_accounts_trie(RevealableSparseTrie::revealed_empty());
        let mut eng = Self { trie, epoch: 0 };
        let (root, _) = eng.apply_hashed_post_state_with_updates(&init);
        (eng, root)
    }

    fn apply_hashed_post_state_with_updates(
        &mut self,
        post_state: &HashedPostState,
    ) -> (B256, TrieUpdates) {
        self.epoch += 1;
        let epoch = TrieNodeEpoch::new(self.epoch);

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
            assert!(updates.is_empty(), "all storage leaves must be revealed");

            let storage_root = storage_trie.root(epoch).expect("sparse storage root");
            self.trie.insert_storage_trie(hashed_addr, storage_trie);
            storage_roots.insert(hashed_addr, storage_root);
        }

        let mut account_updates = B256Map::default();
        for (&hashed_addr, maybe_acct) in &post_state.accounts {
            let update = match maybe_acct {
                Some(acct) => {
                    let storage_root = storage_roots.remove(&hashed_addr).unwrap_or_else(|| {
                        self.trie
                            .get_account_value(&hashed_addr)
                            .map(|bytes| {
                                let ta: TrieAccount = alloy_rlp::decode_exact(bytes)
                                    .expect("decode TrieAccount");
                                ta.storage_root
                            })
                            .unwrap_or(EMPTY_ROOT_HASH)
                    });
                    LeafUpdate::Changed(alloy_rlp::encode(
                        acct.clone().into_trie_account(storage_root),
                    ))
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
        assert!(account_updates.is_empty(), "all account leaves must be revealed");

        self.trie
            .root_with_updates(epoch)
            .expect("sparse root_with_updates")
    }
}

/// Thin per-block prewarmed state wrapper backed by a single batched `io_uring` `O_DIRECT`
/// `TempoDbEnv::prewarm_plain_state` submission before EVM execution.
struct PrewarmedStateProvider<P> {
    inner: P,
    accounts: HashMap<Address, Option<Account>>,
    storages: HashMap<(Address, B256), Option<U256>>,
}

impl<P: BlockHashReader> BlockHashReader for PrewarmedStateProvider<P> {
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        self.inner.block_hash(number)
    }

    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        self.inner.canonical_hashes_range(start, end)
    }
}

impl<P: AccountReader> AccountReader for PrewarmedStateProvider<P> {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        if let Some(hit) = self.accounts.get(address) {
            return Ok(hit.clone());
        }
        self.inner.basic_account(address)
    }
}

impl<P: BytecodeReader> BytecodeReader for PrewarmedStateProvider<P> {
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        self.inner.bytecode_by_hash(code_hash)
    }
}

impl<P: StateRootProvider> StateRootProvider for PrewarmedStateProvider<P> {
    fn state_root(&self, hashed_state: HashedPostState) -> ProviderResult<B256> {
        self.inner.state_root(hashed_state)
    }

    fn state_root_with_updates(
        &self,
        hashed_state: HashedPostState,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.inner.state_root_with_updates(hashed_state)
    }

    fn state_root_from_nodes_with_updates(
        &self,
        input: reth_trie::TrieInputSorted,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.inner.state_root_from_nodes_with_updates(input)
    }
}

impl<P: StorageRootProvider> StorageRootProvider for PrewarmedStateProvider<P> {
    fn storage_root(&self, address: Address, hashed_storage: HashedStorage) -> ProviderResult<B256> {
        self.inner.storage_root(address, hashed_storage)
    }

    fn storage_proof(
        &self,
        address: Address,
        slot: B256,
        hashed_storage: HashedStorage,
    ) -> ProviderResult<reth_trie::StorageProof> {
        self.inner.storage_proof(address, slot, hashed_storage)
    }

    fn storage_multiproof(
        &self,
        address: Address,
        slots: &[B256],
        hashed_storage: HashedStorage,
    ) -> ProviderResult<reth_trie::StorageMultiProof> {
        self.inner.storage_multiproof(address, slots, hashed_storage)
    }
}

impl<P: StateProofProvider> StateProofProvider for PrewarmedStateProvider<P> {
    fn proof(
        &self,
        address: Address,
        slots: &[B256],
    ) -> ProviderResult<reth_trie::AccountProof> {
        self.inner.proof(address, slots)
    }

    fn multiproof_v2(
        &self,
        targets: reth_trie::MultiProofTargetsV2,
        requires_masks: bool,
    ) -> ProviderResult<reth_trie::DecodedMultiProofV2> {
        self.inner.multiproof_v2(targets, requires_masks)
    }

    fn witness(
        &self,
        target: HashedPostState,
        mode: reth_trie::ExecutionWitnessMode,
    ) -> ProviderResult<Vec<Bytes>> {
        self.inner.witness(target, mode)
    }
}

impl<P: HashedPostStateProvider> HashedPostStateProvider for PrewarmedStateProvider<P> {
    fn hashed_post_state(
        &self,
        bundle_state: &reth_trie::bundle_state::BundleState,
    ) -> ProviderResult<HashedPostState> {
        self.inner.hashed_post_state(bundle_state)
    }
}

impl<P: StateProvider> StateProvider for PrewarmedStateProvider<P> {
    fn storage(
        &self,
        account: Address,
        storage_key: alloy_primitives::StorageKey,
    ) -> ProviderResult<Option<alloy_primitives::StorageValue>> {
        if let Some(hit) = self.storages.get(&(account, storage_key)) {
            return Ok(*hit);
        }
        self.inner.storage(account, storage_key)
    }
}

/// Seeds `num_slots` real TIP-20 `PATH_USD` `balances[recipient]` slots into canonical
/// `HashedStorages` (under `StorageSettings::v2`) in sorted chunks so MDBX and `evmdb-disk`
/// start from 100% bit-exact identical state.
fn seed_tip20_slots<DB: Database>(db: &DB, num_slots: usize) {
    let hashed_path_usd = keccak256(PATH_USD_ADDRESS.as_slice());
    let mut hashed_entries: Vec<(B256, U256)> = Vec::with_capacity(num_slots);

    for i in 0..num_slots {
        let addr = make_recipient(i);
        let slot = tip20_balance_slot(addr);
        let val = U256::from(10_000_000u64 + i as u64);
        hashed_entries.push((keccak256(slot.as_slice()), val));
    }

    hashed_entries.sort_unstable_by_key(|(k, _)| *k);

    const CHUNK: usize = 50_000;
    for chunk in hashed_entries.chunks(CHUNK) {
        let tx = db.tx_mut().unwrap();
        for &(hslot, val) in chunk {
            tx.put::<HashedStorages>(hashed_path_usd, StorageEntry { key: hslot, value: val })
                .unwrap();
        }
        tx.commit().unwrap();
    }
}

/// Builds `num_blocks` x `txs_per_block` real signed Tempo TIP-20 transactions targeting
/// strictly unique, uniformly shuffled pre-seeded cold recipient balance slots across `0..scale`.
fn build_cold_blocks(
    chain_id: u64,
    genesis_ts: u64,
    scale: usize,
    num_blocks: u64,
    txs_per_block: usize,
) -> (
    Vec<Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>>>,
    Vec<Vec<Address>>,
) {
    let signers: Vec<_> = (0u32..10)
        .map(|i| {
            MnemonicBuilder::from_phrase(TEST_MNEMONIC)
                .index(i)
                .unwrap()
                .build()
                .unwrap()
        })
        .collect();

    // Coprime stride over `scale` visits strictly unique slots distributed across the full table.
    let mut stride = (scale / 7) | 1;
    while gcd(stride, scale) != 1 {
        stride += 2;
    }

    let mut blocks = Vec::with_capacity(num_blocks as usize);
    let mut block_recipients = Vec::with_capacity(num_blocks as usize);
    let mut cursor = 13usize % scale;

    for b in 0..num_blocks {
        let block_num = b + 1;
        let ts = genesis_ts + block_num * 2;
        let mut txs = Vec::with_capacity(txs_per_block);
        let mut recips = Vec::with_capacity(txs_per_block);
        for j in 0..txs_per_block {
            let sender = &signers[(j + b as usize) % signers.len()];
            let idx = cursor;
            cursor = (cursor + stride) % scale;
            let to = make_recipient(idx);
            recips.push(to);

            let input = if j % 3 == 0 {
                ITIP20::transferWithMemoCall {
                    to,
                    amount: U256::from(100_000u64 + j as u64),
                    memo: B256::with_last_byte((b as u8).wrapping_add(j as u8)),
                }
                .abi_encode()
                .into()
            } else {
                ITIP20::transferCall {
                    to,
                    amount: U256::from(250_000u64 + j as u64),
                }
                .abi_encode()
                .into()
            };
            txs.push(sign_tip20_tx(sender, chain_id, input, ts + 60));
        }
        blocks.push(txs);
        block_recipients.push(recips);
    }

    (blocks, block_recipients)
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

#[derive(Debug, Clone)]
struct WorkerReport {
    arm: String,
    scale: usize,
    total_txs: usize,
    e2e_tps: f64,
    total_ms: f64,
    prewarm_ms: f64,
    exec_ms: f64,
    root_ms: f64,
    commit_ms: f64,
    cold_reads: u64,
    cold_read_bytes: u64,
    cold_iops: f64,
    nvme_write_bytes: u64,
    proc_write_bytes: u64,
    write_bytes_per_tx: f64,
    peak_rss_mib: f64,
    io_backend: String,
    init_root: B256,
    block_roots: Vec<B256>,
    block_hashes: Vec<B256>,
}

impl WorkerReport {
    fn to_kv_lines(&self) -> String {
        let roots_hex: Vec<String> = self.block_roots.iter().map(|r| format!("{r:#x}")).collect();
        let hashes_hex: Vec<String> = self.block_hashes.iter().map(|h| format!("{h:#x}")).collect();
        format!(
            "REPORT_BEGIN
             arm={}
             scale={}
             total_txs={}
             e2e_tps={:.4}
             total_ms={:.4}
             prewarm_ms={:.4}
             exec_ms={:.4}
             root_ms={:.4}
             commit_ms={:.4}
             cold_reads={}
             cold_read_bytes={}
             cold_iops={:.2}
             nvme_write_bytes={}
             proc_write_bytes={}
             write_bytes_per_tx={:.2}
             peak_rss_mib={:.2}
             io_backend={}
             init_root={:#x}
             block_roots={}
             block_hashes={}
             REPORT_END",
            self.arm,
            self.scale,
            self.total_txs,
            self.e2e_tps,
            self.total_ms,
            self.prewarm_ms,
            self.exec_ms,
            self.root_ms,
            self.commit_ms,
            self.cold_reads,
            self.cold_read_bytes,
            self.cold_iops,
            self.nvme_write_bytes,
            self.proc_write_bytes,
            self.write_bytes_per_tx,
            self.peak_rss_mib,
            self.io_backend,
            self.init_root,
            roots_hex.join(","),
            hashes_hex.join(","),
        )
    }

    fn parse(stdout: &str) -> Self {
        let mut kv = HashMap::new();
        let mut inside = false;
        for raw_line in stdout.lines() {
            let line = raw_line.trim();
            if line == "REPORT_BEGIN" {
                inside = true;
                continue;
            }
            if line == "REPORT_END" {
                break;
            }
            if inside && let Some((k, v)) = line.split_once('=') {
                kv.insert(k.to_owned(), v.to_owned());
            }
        }
        let get = |k: &str| kv.get(k).unwrap_or_else(|| panic!("missing field {k} in:
{stdout}"));
        let parse_b256 = |s: &str| s.parse::<B256>().expect("valid B256");
        let parse_list = |s: &str| -> Vec<B256> {
            if s.is_empty() {
                Vec::new()
            } else {
                s.split(',').map(parse_b256).collect()
            }
        };
        Self {
            arm: get("arm").clone(),
            scale: get("scale").parse().unwrap(),
            total_txs: get("total_txs").parse().unwrap(),
            e2e_tps: get("e2e_tps").parse().unwrap(),
            total_ms: get("total_ms").parse().unwrap(),
            prewarm_ms: get("prewarm_ms").parse().unwrap(),
            exec_ms: get("exec_ms").parse().unwrap(),
            root_ms: get("root_ms").parse().unwrap(),
            commit_ms: get("commit_ms").parse().unwrap(),
            cold_reads: get("cold_reads").parse().unwrap(),
            cold_read_bytes: get("cold_read_bytes").parse().unwrap(),
            cold_iops: get("cold_iops").parse().unwrap(),
            nvme_write_bytes: get("nvme_write_bytes").parse().unwrap(),
            proc_write_bytes: get("proc_write_bytes").parse().unwrap(),
            write_bytes_per_tx: get("write_bytes_per_tx").parse().unwrap(),
            peak_rss_mib: get("peak_rss_mib").parse().unwrap(),
            io_backend: get("io_backend").clone(),
            init_root: parse_b256(get("init_root")),
            block_roots: parse_list(get("block_roots")),
            block_hashes: parse_list(get("block_hashes")),
        }
    }
}

fn make_temp_dir(base_dir: &str) -> TempDir {
    if Path::new(base_dir).is_dir() {
        TempDir::new_in(base_dir).expect("tempdir in base_dir")
    } else {
        TempDir::new().expect("tempdir")
    }
}

fn run_arm_v2_mdbx(
    scale: usize,
    blocks: u64,
    txs_per_block: usize,
    base_dir: &str,
) -> WorkerReport {
    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let (workload, _) = build_cold_blocks(chain_id, genesis_ts, scale, blocks, txs_per_block);

    let dir = make_temp_dir(base_dir);
    let mdbx_dir = dir.path().join("db");
    let db = open_mdbx(&mdbx_dir);
    let factory = make_provider_factory(db.clone(), dir.path());
    let mut parent_hash = init_genesis(&factory).unwrap();
    seed_tip20_slots(&db, scale);

    // Seed live Reth SparseStateTrie (ArenaParallelSparseTrie) from seeded MDBX state.
    let (mut sparse, init_root) = {
        let tx = db.tx().unwrap();
        RethSparseEngine::from_db_tx(&tx)
    };

    // Cold-disk eviction: close MDBX, drop OS page cache for mdbx.dat, and reopen cleanly.
    drop(factory);
    drop(db);
    evict_file_page_cache(&mdbx_dir.join("mdbx.dat"));
    let db = open_mdbx(&mdbx_dir);
    let factory = make_provider_factory(db.clone(), dir.path());
    let provider = BlockchainProvider::new(factory.clone()).unwrap();

    let (io_r0, io_w0) = read_proc_io();
    let db_size0 = dir_size_bytes(&mdbx_dir);

    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);

    for (i, txs) in workload.iter().enumerate() {
        let block_num = i as u64 + 1;
        let ts = genesis_ts + block_num * 2;
        let header_template = TempoHeader {
            inner: Header {
                parent_hash,
                number: block_num,
                timestamp: ts,
                gas_limit: 5_000_000_000,
                base_fee_per_gas: Some(TEMPO_T1_BASE_FEE),
                beneficiary: Address::repeat_byte(0x42),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 2_500_000_000,
            shared_gas_limit: 2_500_000_000,
            ..Default::default()
        };
        let block_for_exec = TempoBlock {
            header: header_template.clone(),
            body: Default::default(),
        }
        .seal_slow();

        let t0 = Instant::now();
        let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
        let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
        executor.apply_pre_execution_changes().unwrap();
        for tx in txs {
            executor.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let output = executor.finish().unwrap();
        exec_dur += t0.elapsed();
        assert!(
            output.result.receipts.iter().all(|r| r.success),
            "all txs must succeed in v2 block {block_num}"
        );

        let t1 = Instant::now();
        let hashed = HashedPostState::from_bundle_state::<KeccakKeyHasher>(output.state.state());
        let (root, trie_updates) = sparse.apply_hashed_post_state_with_updates(&hashed);
        root_dur += t1.elapsed();

        let t2 = Instant::now();
        let mut hdr = header_template;
        hdr.inner.state_root = root;
        hdr.inner.gas_used = output.result.gas_used;
        let sealed = SealedBlock::seal_slow(TempoBlock {
            header: hdr,
            body: TempoBlockBody {
                transactions: txs.iter().map(|t| t.inner().clone()).collect(),
                ommers: vec![],
                withdrawals: None,
            },
        });
        let block_hash = sealed.hash();
        let senders: Vec<Address> = txs.iter().map(|t| t.signer()).collect();
        let recovered = reth_primitives_traits::RecoveredBlock::new_sealed(sealed, senders);

        let pw = factory.provider_rw().unwrap();
        pw.insert_block(&recovered).unwrap();
        pw.write_state(
            &ExecutionOutcome::new(
                output.state,
                vec![output.result.receipts],
                block_num,
                vec![],
            ),
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
        pw.write_hashed_state(&hashed.into_sorted()).unwrap();
        pw.write_trie_updates(trie_updates).unwrap();
        pw.commit().unwrap();
        commit_dur += t2.elapsed();

        parent_hash = block_hash;
        block_roots.push(root);
        block_hashes.push(block_hash);
    }

    let (io_r1, io_w1) = read_proc_io();
    let db_size1 = dir_size_bytes(&mdbx_dir);
    let proc_read_bytes = io_r1.saturating_sub(io_r0);
    let proc_write_bytes = io_w1.saturating_sub(io_w0);
    let nvme_write_bytes = proc_write_bytes.max(db_size1.saturating_sub(db_size0));
    let total_txs = (blocks as usize) * txs_per_block;
    let total_dur = exec_dur + root_dur + commit_dur;
    let cold_pages = proc_read_bytes / 4096;
    let cold_iops = if exec_dur.as_secs_f64() > 0.0 {
        cold_pages as f64 / exec_dur.as_secs_f64()
    } else {
        0.0
    };

    WorkerReport {
        arm: "v2-mdbx-sparse".to_owned(),
        scale,
        total_txs,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        total_ms: total_dur.as_secs_f64() * 1e3,
        prewarm_ms: 0.0,
        exec_ms: exec_dur.as_secs_f64() * 1e3,
        root_ms: root_dur.as_secs_f64() * 1e3,
        commit_ms: commit_dur.as_secs_f64() * 1e3,
        cold_reads: cold_pages,
        cold_read_bytes: proc_read_bytes,
        cold_iops,
        nvme_write_bytes,
        proc_write_bytes,
        write_bytes_per_tx: nvme_write_bytes as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        io_backend: "mmap-mdbx".to_owned(),
        init_root,
        block_roots,
        block_hashes,
    }
}

fn run_arm_v3_evmdb(
    scale: usize,
    blocks: u64,
    txs_per_block: usize,
    base_dir: &str,
    use_prewarm: bool,
) -> WorkerReport {
    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(16))
        .unwrap_or(8);
    let (workload, block_recipients) =
        build_cold_blocks(chain_id, genesis_ts, scale, blocks, txs_per_block);

    let dir = make_temp_dir(base_dir);
    let evmdb_dir = dir.path().join("evmdb");
    let cfg = TempoDbConfig::default()
        .with_skip_trie_writes(true)
        .with_o_direct(true)
        .with_max_l0_bytes(256 * 1024 * 1024)
        .with_l1_compaction_trigger(0);
    let db = Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap());
    let factory = make_provider_factory(db.clone(), dir.path());
    let mut parent_hash = init_genesis(&factory).unwrap();
    seed_tip20_slots(&*db, scale);

    // Seed ParallelR3 directly from TempoDbEnv genesis + initial TIP-20 slots.
    let (mut parallel_root, init_root) = {
        let tx = db.tx().unwrap();
        TempoDbParallelRoot::from_db_tx_with_capacities(&tx, 4_096, 2_048, threads).unwrap()
    };

    // CRITICAL HONESTY STEP: Flush ALL initial state to immutable 512 B O_DIRECT slabs and
    // compact to a single bottom-level L2 slab, leaving L0 COMPLETELY EMPTY (l0_bytes == 0)
    // before measured blocks so every cold read MUST hit NVMe O_DIRECT!
    db.flush_checkpoint(0, parent_hash, init_root, 0).unwrap();
    let _ = db.compact().unwrap();
    db.wait_background().unwrap();
    db.clear_hot_cache();

    let tel_before = db.telemetry();
    assert_eq!(
        tel_before.l0_bytes, 0,
        "L0 MUST be completely empty (0 bytes) before measured cold-disk blocks!"
    );
    assert!(
        tel_before.active_slabs >= 1,
        "immutable O_DIRECT slabs must exist on NVMe before measured blocks!"
    );
    let backend = db.active_io_backend().unwrap();
    let backend_str = match backend {
        ActiveIoBackend::UringODirect => "UringODirect",
        ActiveIoBackend::PreadFallback => "PreadFallback",
    };

    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let (_, io_w0) = read_proc_io();

    let mut prewarm_dur = Duration::ZERO;
    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);
    let mut last_root = init_root;

    for (i, txs) in workload.iter().enumerate() {
        let block_num = i as u64 + 1;
        let ts = genesis_ts + block_num * 2;
        let header_template = TempoHeader {
            inner: Header {
                parent_hash,
                number: block_num,
                timestamp: ts,
                gas_limit: 5_000_000_000,
                base_fee_per_gas: Some(TEMPO_T1_BASE_FEE),
                beneficiary: Address::repeat_byte(0x42),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 2_500_000_000,
            shared_gas_limit: 2_500_000_000,
            ..Default::default()
        };
        let block_for_exec = TempoBlock {
            header: header_template.clone(),
            body: Default::default(),
        }
        .seal_slow();

        let output = if use_prewarm {
            // Batched io_uring O_DIRECT prewarm for this block's touched accounts & TIP-20 slots.
            let tp0 = Instant::now();
            let mut acct_set: HashSet<Address> = HashSet::with_capacity(txs.len() + 16);
            let mut stor_keys: Vec<(Address, B256)> = Vec::with_capacity(txs.len() + 16);
            acct_set.insert(PATH_USD_ADDRESS);
            for (tx, &recip) in txs.iter().zip(&block_recipients[i]) {
                let sender = tx.signer();
                acct_set.insert(sender);
                acct_set.insert(recip);
                stor_keys.push((PATH_USD_ADDRESS, tip20_balance_slot(recip)));
                stor_keys.push((PATH_USD_ADDRESS, tip20_balance_slot(sender)));
            }
            // Deduplicate storage keys while preserving all unique cold recipient + sender slots.
            let mut stor_seen: HashSet<(Address, B256)> = HashSet::with_capacity(stor_keys.len());
            stor_keys.retain(|k| stor_seen.insert(*k));
            let acct_list: Vec<Address> = acct_set.into_iter().collect();
            let (acct_vals, stor_vals) = db.prewarm_hashed_state(&acct_list, &stor_keys).unwrap();
            let accounts_map: HashMap<Address, Option<Account>> =
                acct_list.into_iter().zip(acct_vals).collect();
            let storages_map: HashMap<(Address, B256), Option<U256>> =
                stor_keys.into_iter().zip(stor_vals).collect();
            prewarm_dur += tp0.elapsed();

            let t0 = Instant::now();
            let prewarmed = PrewarmedStateProvider {
                inner: provider.latest().unwrap(),
                accounts: accounts_map,
                storages: storages_map,
            };
            let state = StateProviderDatabase::new(EvmStateProviderAdapter(prewarmed));
            let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
            executor.apply_pre_execution_changes().unwrap();
            for tx in txs {
                executor.execute_transaction(tx.as_recovered_ref()).unwrap();
            }
            let out = executor.finish().unwrap();
            exec_dur += t0.elapsed();
            out
        } else {
            let t0 = Instant::now();
            let state =
                StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
            let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
            executor.apply_pre_execution_changes().unwrap();
            for tx in txs {
                executor.execute_transaction(tx.as_recovered_ref()).unwrap();
            }
            let out = executor.finish().unwrap();
            exec_dur += t0.elapsed();
            out
        };

        assert!(
            output.result.receipts.iter().all(|r| r.success),
            "all txs must succeed in v3 block {block_num}"
        );

        let t1 = Instant::now();
        let bundle = output.state.state();
        let mut plain_accts = Vec::with_capacity(bundle.len());
        let mut plain_stors = Vec::new();
        for (&addr, acc) in bundle {
            plain_accts.push((addr, acc.info.clone().map(Into::into)));
            if acc.status.was_destroyed() || !acc.storage.is_empty() {
                let slots: Vec<(U256, U256)> = acc
                    .storage
                    .iter()
                    .map(|(&slot, val)| (slot, val.present_value))
                    .collect();
                plain_stors.push((addr, acc.status.was_destroyed(), slots));
            }
        }
        let hashed = parallel_root.hash_plain_post_state_parallel(&plain_accts, &plain_stors);
        let root = parallel_root.apply_hashed_post_state(&hashed).unwrap();
        root_dur += t1.elapsed();

        let t2 = Instant::now();
        let mut hdr = header_template;
        hdr.inner.state_root = root;
        hdr.inner.gas_used = output.result.gas_used;
        let sealed = SealedBlock::seal_slow(TempoBlock {
            header: hdr,
            body: TempoBlockBody {
                transactions: txs.iter().map(|t| t.inner().clone()).collect(),
                ommers: vec![],
                withdrawals: None,
            },
        });
        let block_hash = sealed.hash();
        let senders: Vec<Address> = txs.iter().map(|t| t.signer()).collect();
        let recovered = reth_primitives_traits::RecoveredBlock::new_sealed(sealed, senders);

        let pw = factory.provider_rw().unwrap();
        pw.insert_block(&recovered).unwrap();
        pw.write_state(
            &ExecutionOutcome::new(
                output.state,
                vec![output.result.receipts],
                block_num,
                vec![],
            ),
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
        pw.write_hashed_state(&hashed.into_sorted()).unwrap();
        // Zero trie DB writes under --storage.v3!
        pw.commit().unwrap();
        commit_dur += t2.elapsed();

        parent_hash = block_hash;
        last_root = root;
        block_roots.push(root);
        block_hashes.push(block_hash);
    }

    // Flush durable Zero-WAL Option B checkpoint at end of measured window (included in commit_dur
    // and NVMe write amplification!).
    let t_ckpt = Instant::now();
    db.flush_checkpoint(blocks, parent_hash, last_root, blocks)
        .unwrap();
    commit_dur += t_ckpt.elapsed();

    let tel_after = db.telemetry();
    let (_, io_w1) = read_proc_io();
    let cold_reads = tel_after.cold_reads.saturating_sub(tel_before.cold_reads);
    let cold_read_bytes = tel_after
        .cold_read_bytes
        .saturating_sub(tel_before.cold_read_bytes);
    let flush_written = (tel_after.flush_bytes_written + tel_after.compaction_bytes_written)
        .saturating_sub(tel_before.flush_bytes_written + tel_before.compaction_bytes_written);
    let proc_write_bytes = io_w1.saturating_sub(io_w0);
    let nvme_write_bytes = flush_written.max(proc_write_bytes);

    let total_txs = (blocks as usize) * txs_per_block;
    assert!(
        cold_reads >= total_txs as u64,
        "expected >= {total_txs} cold O_DIRECT NVMe reads, got {cold_reads}"
    );

    let total_dur = prewarm_dur + exec_dur + root_dur + commit_dur;
    let io_phase_secs = if use_prewarm {
        prewarm_dur.as_secs_f64()
    } else {
        exec_dur.as_secs_f64()
    };
    let cold_iops = if io_phase_secs > 0.0 {
        cold_reads as f64 / io_phase_secs
    } else {
        0.0
    };

    WorkerReport {
        arm: if use_prewarm {
            "v3-evmdb-prewarm-r3".to_owned()
        } else {
            "v3-evmdb-direct-r3".to_owned()
        },
        scale,
        total_txs,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        total_ms: total_dur.as_secs_f64() * 1e3,
        prewarm_ms: prewarm_dur.as_secs_f64() * 1e3,
        exec_ms: exec_dur.as_secs_f64() * 1e3,
        root_ms: root_dur.as_secs_f64() * 1e3,
        commit_ms: commit_dur.as_secs_f64() * 1e3,
        cold_reads,
        cold_read_bytes,
        cold_iops,
        nvme_write_bytes,
        proc_write_bytes,
        write_bytes_per_tx: nvme_write_bytes as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        io_backend: backend_str.to_owned(),
        init_root,
        block_roots,
        block_hashes,
    }
}

fn spawn_worker(
    exe: &PathBuf,
    arm: &str,
    scale: usize,
    blocks: u64,
    txs_per_block: usize,
    base_dir: &str,
) -> WorkerReport {
    let output = Command::new(exe)
        .args([
            "--worker",
            "--arm",
            arm,
            "--scale",
            &scale.to_string(),
            "--blocks",
            &blocks.to_string(),
            "--txs",
            &txs_per_block.to_string(),
            "--dir",
            base_dir,
        ])
        .output()
        .expect("spawn cold_disk_evm2_bench worker");
    if !output.status.success() {
        panic!(
            "worker arm={arm} scale={scale} failed (status={}):
STDOUT:
{}
STDERR:
{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    WorkerReport::parse(&String::from_utf8_lossy(&output.stdout))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut is_worker = false;
    let mut arm = String::new();
    let mut scales: Vec<usize> = Vec::new();
    let mut blocks = DEFAULT_BLOCKS;
    let mut txs_per_block = DEFAULT_TXS_PER_BLOCK;
    let mut base_dir = DEFAULT_BASE_DIR.to_owned();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--worker" => {
                is_worker = true;
                i += 1;
            }
            "--arm" if i + 1 < args.len() => {
                arm = args[i + 1].clone();
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                scales.push(args[i + 1].parse().expect("invalid --scale"));
                i += 2;
            }
            "--blocks" if i + 1 < args.len() => {
                blocks = args[i + 1].parse().expect("invalid --blocks");
                i += 2;
            }
            "--txs" if i + 1 < args.len() => {
                txs_per_block = args[i + 1].parse().expect("invalid --txs");
                i += 2;
            }
            "--dir" if i + 1 < args.len() => {
                base_dir = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    if is_worker {
        let scale = scales.first().copied().unwrap_or(100_000);
        let report = match arm.as_str() {
            "v2" => run_arm_v2_mdbx(scale, blocks, txs_per_block, &base_dir),
            "v3-direct" => run_arm_v3_evmdb(scale, blocks, txs_per_block, &base_dir, false),
            "v3-prewarm" => run_arm_v3_evmdb(scale, blocks, txs_per_block, &base_dir, true),
            other => panic!("unknown --arm {other}"),
        };
        println!("{}", report.to_kv_lines());
        return;
    }

    if scales.is_empty() {
        scales.extend_from_slice(&DEFAULT_SCALES);
    }

    let exe = std::env::current_exe().expect("current_exe");
    println!(
        "=== Honest Cold-Disk E2E Benchmark: --storage.v2 (MDBX + SparseStateTrie + evm2) vs --storage.v3 (evmdb-disk O_DIRECT + ParallelR3 + evm2) ==="
    );
    println!(
        "Workload: scales={scales:?} initial TIP-20 PATH_USD slots | {blocks} blocks x {txs_per_block} real signed TIP-20 txs = {} measured txs/scale | dir={base_dir}",
        blocks as usize * txs_per_block
    );
    println!(
        "Isolation: each (scale, arm) executes in a fresh OS subprocess for true kernel VmHWM Peak RSS and /proc/self/io."
    );
    println!();

    for &scale in &scales {
        eprintln!("Running scale={scale}...");
        let r_v2 = spawn_worker(&exe, "v2", scale, blocks, txs_per_block, &base_dir);
        let r_v3_direct = spawn_worker(&exe, "v3-direct", scale, blocks, txs_per_block, &base_dir);
        let r_v3_prewarm = spawn_worker(&exe, "v3-prewarm", scale, blocks, txs_per_block, &base_dir);

        // Strict 100% bit-exact verification on initial state + EVERY measured block!
        assert_eq!(
            r_v2.init_root, r_v3_direct.init_root,
            "scale={scale}: initial state_root mismatch v2 vs v3-direct"
        );
        assert_eq!(
            r_v2.init_root, r_v3_prewarm.init_root,
            "scale={scale}: initial state_root mismatch v2 vs v3-prewarm"
        );
        assert_eq!(
            r_v2.block_roots, r_v3_direct.block_roots,
            "scale={scale}: block state_root mismatch v2 vs v3-direct"
        );
        assert_eq!(
            r_v2.block_roots, r_v3_prewarm.block_roots,
            "scale={scale}: block state_root mismatch v2 vs v3-prewarm"
        );
        assert_eq!(
            r_v2.block_hashes, r_v3_direct.block_hashes,
            "scale={scale}: block_hash mismatch v2 vs v3-direct"
        );
        assert_eq!(
            r_v2.block_hashes, r_v3_prewarm.block_hashes,
            "scale={scale}: block_hash mismatch v2 vs v3-prewarm"
        );

        println!(
            "### Scale: {scale} Initial TIP-20 Slots ({} measured signed txs across {blocks} blocks) — BIT-EXACT VERIFIED ({blocks}/{blocks} blocks, final root={:#x})",
            r_v2.total_txs,
            r_v2.block_roots.last().unwrap(),
        );
        println!(
            "| {:<22} | {:>9} | {:>8} | {:>8} | {:>8} | {:>8} | {:>8} | {:>10} | {:>10} | {:>10} | {:>9} | {:<12} |",
            "Arm",
            "E2E TPS",
            "Total ms",
            "Prew ms",
            "Exec ms",
            "Root ms",
            "Cmt ms",
            "Cold Reads",
            "Cold IOPS",
            "NVMe B/tx",
            "Peak RSS",
            "IO Backend",
        );
        println!(
            "|{:-<24}|{:-<11}|{:-<10}|{:-<10}|{:-<10}|{:-<10}|{:-<10}|{:-<12}|{:-<12}|{:-<12}|{:-<11}|{:-<14}|",
            "", "", "", "", "", "", "", "", "", "", "", "",
        );
        for r in [&r_v2, &r_v3_direct, &r_v3_prewarm] {
            println!(
                "| {:<22} | {:>9.1} | {:>8.2} | {:>8.2} | {:>8.2} | {:>8.2} | {:>8.2} | {:>10} | {:>10.0} | {:>10.1} | {:>6.1} MiB | {:<12} |",
                r.arm,
                r.e2e_tps,
                r.total_ms,
                r.prewarm_ms,
                r.exec_ms,
                r.root_ms,
                r.commit_ms,
                r.cold_reads,
                r.cold_iops,
                r.write_bytes_per_tx,
                r.peak_rss_mib,
                r.io_backend,
            );
        }
        println!(
            "  Summary (scale={scale}): v3-prewarm vs v2 => E2E TPS {:.2}x | State-Root {:.2}x | Commit {:.2}x | NVMe Write Amp {:.2}x reduction | Peak RSS {:.1} MiB vs {:.1} MiB",
            r_v3_prewarm.e2e_tps / r_v2.e2e_tps,
            r_v2.root_ms / r_v3_prewarm.root_ms.max(0.001),
            r_v2.commit_ms / r_v3_prewarm.commit_ms.max(0.001),
            r_v2.write_bytes_per_tx / r_v3_prewarm.write_bytes_per_tx.max(0.1),
            r_v3_prewarm.peak_rss_mib,
            r_v2.peak_rss_mib,
        );
        println!();
    }
}
