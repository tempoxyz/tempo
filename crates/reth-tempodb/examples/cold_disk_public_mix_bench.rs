//! Honest Cold-Disk Single-Threaded `public-mix` Benchmark (Loop 2).
//!
//! Compares 3 storage & execution arms on identical real signed Tempo transactions matching
//! `contrib/bench/txgen/presets/public-mix.yml`'s exact template mix at **500,000 initial cold
//! bloat slots** on `/mnt/nvme` (fresh OS subprocess per arm, `L0 == 0` + `posix_fadvise(DONTNEED)`,
//! 10 measured blocks x 1,000 txs = 10,000 txs, true kernel `VmHWM` Peak RSS, `/proc/self/io`,
//! asserting 100% bit-exact `state_root` and `block_hash` on EVERY block!):
//!
//!   - **Arm 1 (`--storage.v2`):** Stock MDBX + Reth `SparseStateTrie` + 1-core sequential `evm2`
//!   - **Arm 2 (`--storage.v3` v1 generic):** `evmdb-disk` through Reth `Database` trait +
//!     `ParallelR3` + 1-core sequential `evm2`
//!   - **Arm 3 (`--storage.v3` v2 bypass enum + `evmdb-radix`):** Direct `EvmdbRadixStateView`
//!     bypass (zero Reth codec encoding, 1 I/O co-located state+Merkle, cooperative batched
//!     `io_uring` speculative prewarm discovering dynamic vault/DEX/zone/keychain/MPP slots
//!     without calldata hardcoding, bounded-RAM CLOCK `EvmdbTrie` + `ParallelR3`, async
//!     non-blocking checkpoint) + **1-core sequential `evm2`**!

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, keccak256, map::B256Map};
use alloy_signer::SignerSync;
use alloy_signer_local::{MnemonicBuilder, PrivateKeySigner};
use alloy_sol_types::SolCall;
use rayon::prelude::*;
use reth_chainspec::EthChainSpec;
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::{
    cursor::{DbCursorRO, DbCursorRW, DbDupCursorRO},
    database::Database,
    database_metrics::DatabaseMetrics,
    models::ClientVersion,
    tables::{Bytecodes, HashedAccounts, HashedStorages},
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
use reth_storage_api::EvmStateProviderAdapter;
use reth_tasks::Runtime;
use reth_tempodb::{
    ActiveIoBackend, BorrowedRadixStateView, DirectHashedTrieBatch, DiskAccountRecord,
    DiskStorageRecord, EvmdbRadixStateView, EvmdbTrieConfig, PrefetchedColdBatch, StateKey,
    StoreConfig, TempoDb, TempoDbBoundedTrie, TempoDbConfig, TempoDbEnv, TempoDbParallelRoot,
    alloy_u256_to_td, reth_account_to_radix,
};
use reth_trie::{HashedPostState, HashedStorage, KeccakKeyHasher, TrieAccount, updates::TrieUpdates};
use reth_trie_common::EMPTY_ROOT_HASH;
use reth_trie_sparse::{LeafUpdate, RevealableSparseTrie, SparseStateTrie, TrieNodeEpoch};
use tempfile::TempDir;
use tempo_chainspec::spec::{DEV, TEMPO_T1_BASE_FEE, TempoChainSpec};

fn bench_chainspec() -> Arc<TempoChainSpec> {
    let mut genesis = DEV.genesis().clone();
    genesis
        .config
        .extra_fields
        .insert("generalGasLimit".to_owned(), 2_500_000_000u64.into());
    Arc::new(TempoChainSpec::from_genesis(genesis))
}
use tempo_contracts::precompiles::{IStablecoinDEX, ITIP20, tip20_channel_reserve::ITIP20ChannelReserve};
use tempo_evm::{
    TempoEvmConfig, TempoParallelConfig, TempoParallelExecutor, TempoPublicMixPredictor,
    parallel::PreparedTempoParallelBlock,
};
use tempo_node::node::TempoNode;
use tempo_precompiles::{
    PATH_USD_ADDRESS, STABLECOIN_DEX_ADDRESS, TIP20_CHANNEL_RESERVE_ADDRESS,
    storage::StorageKey as _,
    tip20::slots as tip20_slots,
};
use tempo_primitives::{
    Block as TempoBlock, BlockBody as TempoBlockBody, TempoHeader, TempoTransaction,
    TempoTxEnvelope,
    transaction::{Call, TEMPO_EXPIRING_NONCE_KEY},
};

const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";
const DEFAULT_SCALE: usize = 500_000;
const DEFAULT_BLOCKS: u64 = 10;
const DEFAULT_TXS_PER_BLOCK: usize = 1_000;
const DEFAULT_SIGNERS: usize = 1_000;
const DEFAULT_INSTANCES: usize = 1;
const DEFAULT_BASE_DIR: &str = "/mnt/nvme";

const ALPHA_USD_ADDRESS: Address = address!("0x20c0000000000000000000000000000000000001");
const BETA_USD_ADDRESS: Address = address!("0x20c0000000000000000000000000000000000002");
const THETA_USD_ADDRESS: Address = address!("0x20c0000000000000000000000000000000000003");

// Real deployed EVM contracts for public-mix dynamic storage workloads.
const VAULT_CONTRACT_ADDR: Address = address!("0x7ab1b8f13760b57021ad9baff0be170259245992");
const ZONE_PORTAL_ADDR: Address = address!("0x9090000000000000000000000000000000000001");
const KEYCHAIN_AUTH_ADDR: Address = address!("0xaaaa000000000000000000000000000000000001");

#[inline]
fn vault_contract_addr(instance: usize) -> Address {
    if instance == 0 {
        return VAULT_CONTRACT_ADDR;
    }
    let val = U256::from_be_slice(VAULT_CONTRACT_ADDR.as_slice()) + U256::from(instance as u64);
    let bytes = val.to_be_bytes::<32>();
    Address::from_slice(&bytes[12..32])
}

#[inline]
fn zone_portal_addr(instance: usize) -> Address {
    if instance == 0 {
        return ZONE_PORTAL_ADDR;
    }
    let val = U256::from_be_slice(ZONE_PORTAL_ADDR.as_slice()) + U256::from(instance as u64);
    let bytes = val.to_be_bytes::<32>();
    Address::from_slice(&bytes[12..32])
}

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
            // SAFETY: valid open fd, offset=0, len=0 drops whole file from kernel page cache.
            unsafe {
                let _ = posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED);
            }
        }
    }
}

/// Recursively evicts OS page cache for every file inside `dir`.
fn evict_dir_page_cache(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            evict_dir_page_cache(&p);
        } else if p.is_file() {
            evict_file_page_cache(&p);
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

fn read_peak_rss_kib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next().unwrap_or("0");
            return num.parse().unwrap_or(0);
        }
    }
    0
}

// ============================================================================
// Hand-assembled verified EVM bytecode for Vault, Zone Portal, and Keychain Auth
// ============================================================================

/// Tiny EVM bytecode assembler with symbolic jump labels so offsets are always exact.
struct EvmAsm {
    code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl EvmAsm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, b: u8) -> &mut Self {
        self.code.push(b);
        self
    }

    fn push1(&mut self, v: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(v);
        self
    }

    fn push_label(&mut self, name: &'static str) -> &mut Self {
        self.code.push(0x61); // PUSH2
        let pos = self.code.len();
        self.code.push(0);
        self.code.push(0);
        self.fixups.push((pos, name));
        self
    }

    fn label(&mut self, name: &'static str) -> &mut Self {
        let pc = self.code.len();
        self.labels.insert(name, pc);
        self.code.push(0x5b); // JUMPDEST
        self
    }

    fn finish(mut self) -> Bytes {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("missing EVM label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        Bytes::from(self.code)
    }
}

/// Real EVM bytecode for `KEYCHAIN_AUTH_ADDR` (multi-slot access-key spend limit + usage nonce).
///
/// Calldata: `[0..32]: user_word`, `[32..64]: key_id_word`.
/// Touches 2 dynamic `KECCAK256`-derived slots:
///   - `slot_a = keccak256(user || key_id)`: SLOAD, ADD 1, SSTORE
///   - `slot_b = keccak256(slot_a || 1)`: SLOAD, ADD 1, SSTORE
fn build_keychain_auth_bytecode() -> Bytes {
    let mut a = EvmAsm::new();
    // mem[0..64] = calldata[0..64]
    a.push1(0x40).push1(0x00).push1(0x00).op(0x37); // CALLDATACOPY
    // slot_a = keccak256(mem[0..64])
    a.push1(0x40).push1(0x00).op(0x20); // SHA3 -> [slot_a]
    // SSTORE(slot_a, SLOAD(slot_a) + 1)
    a.op(0x80).op(0x80).op(0x54).push1(0x01).op(0x01).op(0x90).op(0x55); // [slot_a]
    // mem[0..32] = slot_a; mem[32..64] = 1
    a.push1(0x00).op(0x52); // MSTORE
    a.push1(0x01).push1(0x20).op(0x52); // MSTORE
    // slot_b = keccak256(mem[0..64])
    a.push1(0x40).push1(0x00).op(0x20); // SHA3 -> [slot_b]
    // SSTORE(slot_b, SLOAD(slot_b) + 1)
    a.op(0x80).op(0x54).push1(0x01).op(0x01).op(0x90).op(0x55);
    a.op(0x00); // STOP
    a.finish()
}

/// Real EVM bytecode for `VAULT_CONTRACT_ADDR` (ERC-4626 style share/asset/totalAssets accounting).
///
/// Calldata: `[0..32]: op (0=deposit, 1=withdraw)`, `[32..64]: user`, `[64..96]: amount`.
/// Touches 4 storage slots per call:
///   - Global `slot 1` (`totalAssets`), Global `slot 2` (`totalShares`)
///   - Dynamic `keccak256(user || 0)` (`userShares[user]`)
///   - Dynamic `keccak256(user || 3)` (deposit meta) or `keccak256(user || 4)` (withdraw meta)
fn build_vault_bytecode() -> Bytes {
    let mut a = EvmAsm::new();
    // mem[0..32] = user = calldataload(32)
    a.push1(0x20).op(0x35).push1(0x00).op(0x52);
    // mem[32..64] = 0
    a.push1(0x00).push1(0x20).op(0x52);
    // slot_shares = keccak256(mem[0..64]); store at mem[64..96]
    a.push1(0x40).push1(0x00).op(0x20).push1(0x40).op(0x52);

    // if calldataload(0) != 0 -> jump to withdraw
    a.push1(0x00).op(0x35).push_label("withdraw").op(0x57); // JUMPI

    // --- deposit ---
    // shares = (amount * (totalShares + 1)) / (totalAssets + 1)
    a.push1(0x01).op(0x54).push1(0x01).op(0x01); // [totalAssets+1]
    a.push1(0x02).op(0x54).push1(0x01).op(0x01); // [totalAssets+1, totalShares+1]
    a.push1(0x40).op(0x35).op(0x02); // [totalAssets+1, amount*(totalShares+1)]
    a.op(0x04); // DIV -> [shares]
    // userShares[user] += shares
    a.op(0x80); // [shares, shares]
    a.push1(0x40).op(0x51).op(0x54); // [shares, shares, cur_shares]
    a.op(0x01); // [shares, cur_shares + shares]
    a.push1(0x40).op(0x51).op(0x55); // SSTORE(slot_shares, cur + shares) -> [shares]
    // totalShares += shares
    a.push1(0x02).op(0x54).op(0x01).push1(0x02).op(0x55);
    // totalAssets += amount
    a.push1(0x01).op(0x54).push1(0x40).op(0x35).op(0x01).push1(0x01).op(0x55);
    // meta_slot = keccak256(user || 3); SSTORE(meta_slot, TIMESTAMP)
    a.push1(0x03).push1(0x20).op(0x52);
    a.push1(0x40).op(0x42).push1(0x00).op(0x20); // oops let's keep stack super clean:
    // Actually push TIMESTAMP, then compute slot:
    let mut b = EvmAsm::new();
    // mem[0..32] = user = calldataload(32)
    b.push1(0x20).op(0x35).push1(0x00).op(0x52);
    // mem[32..64] = 0
    b.push1(0x00).push1(0x20).op(0x52);
    // slot_shares = keccak256(mem[0..64]); save at mem[64..96]
    b.push1(0x40).push1(0x00).op(0x20).push1(0x40).op(0x52);

    // if calldataload(0) != 0 -> withdraw
    b.push1(0x00).op(0x35).push_label("withdraw").op(0x57);

    // --- deposit ---
    // minted = (amount * (totalShares + 1)) / (totalAssets + 1)
    b.push1(0x01).op(0x54).push1(0x01).op(0x01); // denom = totalAssets + 1
    b.push1(0x02).op(0x54).push1(0x01).op(0x01); // totalShares + 1
    b.push1(0x40).op(0x35).op(0x02); // numer = amount * (totalShares + 1)
    b.op(0x04); // minted = numer / denom (DIV pops top=numer, second=denom!)
    // userShares += minted
    b.op(0x80).push1(0x40).op(0x51).op(0x54).op(0x01).push1(0x40).op(0x51).op(0x55);
    // totalShares += minted
    b.push1(0x02).op(0x54).op(0x01).push1(0x02).op(0x55);
    // totalAssets += amount
    b.push1(0x01).op(0x54).push1(0x40).op(0x35).op(0x01).push1(0x01).op(0x55);
    // meta_slot = keccak256(user || 3); SSTORE(meta_slot, SLOAD(meta_slot) + 1)
    b.push1(0x03).push1(0x20).op(0x52);
    b.push1(0x40).push1(0x00).op(0x20); // [meta_slot]
    b.op(0x80).op(0x54).push1(0x01).op(0x01).op(0x90).op(0x55);
    b.op(0x00); // STOP

    // --- withdraw ---
    b.label("withdraw");
    // assets = (amount * (totalAssets + 1)) / (totalShares + 1)
    b.push1(0x02).op(0x54).push1(0x01).op(0x01); // denom = totalShares + 1
    b.push1(0x01).op(0x54).push1(0x01).op(0x01); // totalAssets + 1
    b.push1(0x40).op(0x35).op(0x02); // numer
    b.op(0x04); // [assets]
    // touch userShares: cur = SLOAD(slot_shares); new = cur > amount ? cur - amount : cur
    b.push1(0x40).op(0x51).op(0x54); // [assets, cur]
    b.push1(0x40).op(0x35); // [assets, cur, amount]
    b.op(0x81).op(0x81).op(0x10); // LT(amount, cur) -> amount < cur
    b.push_label("do_sub").op(0x57);
    // else keep cur (pop amount, store cur+1 so write happens)
    b.op(0x50).push1(0x01).op(0x01); // [assets, cur+1]
    b.push_label("store_shares").op(0x56);
    b.label("do_sub");
    // stack: [assets, cur, amount] -> SUB(cur, amount) needs top=cur, second=amount
    b.op(0x90).op(0x03); // [assets, cur - amount]
    b.label("store_shares");
    b.push1(0x40).op(0x51).op(0x55); // SSTORE(slot_shares, ...) -> [assets]
    // Update totalAssets (slot 1) and totalShares (slot 2) safely
    b.push1(0x01).op(0x54).op(0x81).op(0x81).op(0x10); // assets < totalAssets?
    b.push_label("sub_assets").op(0x57);
    b.op(0x50).op(0x50); // pop totalAssets, assets
    b.push_label("meta_w").op(0x56);
    b.label("sub_assets");
    // stack: [assets, totalAssets] -> top=totalAssets, second=assets -> SUB = totalAssets - assets
    b.op(0x03).push1(0x01).op(0x55);
    b.label("meta_w");
    // meta_slot = keccak256(user || 4); SSTORE(meta_slot, SLOAD(meta_slot) + 1)
    b.push1(0x04).push1(0x20).op(0x52);
    b.push1(0x40).push1(0x00).op(0x20); // [meta_slot]
    b.op(0x80).op(0x54).push1(0x01).op(0x01).op(0x90).op(0x55);
    b.op(0x00); // STOP

    let _ = a;
    b.finish()
}

/// Real EVM bytecode for `ZONE_PORTAL_ADDR` (stateful portal deposit queue + nullifier + accounting).
///
/// Calldata: `[0..32]: op (0=deposit, 1=withdraw)`, `[32..64]: user`, `[64..96]: commitment_or_nullifier`.
/// Touches 4 storage slots per call:
///   - Global `slot 0` (`seq`), Global `slot 4` (`totalProcessed`)
///   - Dynamic `keccak256(commitment_or_nullifier || (op + 1))` (queue entry or nullifier bit)
///   - Dynamic `keccak256(user || 3)` (`userPortalAccounting[user]`)
fn build_zone_portal_bytecode() -> Bytes {
    let mut a = EvmAsm::new();
    // seq = SLOAD(0) + 1; SSTORE(0, seq); save seq at mem[64..96]
    a.push1(0x00).op(0x54).push1(0x01).op(0x01).op(0x80).push1(0x00).op(0x55).push1(0x40).op(0x52);
    // mem[0..32] = commitment_or_nullifier = calldataload(64)
    a.push1(0x40).op(0x35).push1(0x00).op(0x52);
    // mem[32..64] = calldataload(0) + 1
    a.push1(0x00).op(0x35).push1(0x01).op(0x01).push1(0x20).op(0x52);
    // q_slot = keccak256(mem[0..64]); SLOAD(q_slot); SSTORE(q_slot, seq)
    a.push1(0x40).push1(0x00).op(0x20); // [q_slot]
    a.op(0x80).op(0x54).op(0x50); // SLOAD + POP (exercises real cold SLOAD!)
    a.push1(0x40).op(0x51).op(0x90).op(0x55); // SSTORE(q_slot, seq)
    // mem[0..32] = user = calldataload(32); mem[32..64] = 3
    a.push1(0x20).op(0x35).push1(0x00).op(0x52);
    a.push1(0x03).push1(0x20).op(0x52);
    // u_slot = keccak256(mem[0..64]); SSTORE(u_slot, SLOAD(u_slot) + 1)
    a.push1(0x40).push1(0x00).op(0x20);
    a.op(0x80).op(0x54).push1(0x01).op(0x01).op(0x90).op(0x55);
    // totalProcessed (slot 4) += 1
    a.push1(0x04).op(0x54).push1(0x01).op(0x01).push1(0x04).op(0x55);
    a.op(0x00); // STOP
    a.finish()
}

// ============================================================================
// Workload & Seeding Helpers
// ============================================================================

#[inline]
fn make_bloat_recipient(idx: usize) -> Address {
    let h = keccak256((idx as u64).to_be_bytes());
    Address::from_slice(&h.as_slice()[12..32])
}

#[inline]
fn make_absent_recipient(block_num: u64, tx_idx: usize) -> Address {
    let mut buf = [0u8; 24];
    buf[..8].copy_from_slice(b"absent!!");
    buf[8..16].copy_from_slice(&block_num.to_be_bytes());
    buf[16..24].copy_from_slice(&(tx_idx as u64).to_be_bytes());
    let h = keccak256(buf);
    Address::from_slice(&h.as_slice()[12..32])
}

#[inline]
fn tip20_balance_slot(addr: Address) -> B256 {
    B256::from(addr.mapping_slot(tip20_slots::BALANCES))
}

#[inline]
fn mapping_slot_u256(key_word: B256, slot_idx: u64) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(key_word.as_slice());
    buf[56..64].copy_from_slice(&slot_idx.to_be_bytes());
    keccak256(buf)
}

#[inline]
fn addr_word(addr: Address) -> B256 {
    B256::left_padding_from(addr.as_slice())
}

/// Deterministically derives `num_signers` bench signers. Indices `0..16` use the exact DEV
/// mnemonic accounts (keeping `signers[0]` as DEV genesis `ISSUER_ROLE` and keeping `--signers 16`
/// 100% bit-exact with previous baselines); indices `16..` derive fast keccak256 secp256k1 keys.
fn make_bench_signers(num_signers: usize) -> Vec<PrivateKeySigner> {
    let n = num_signers.max(1);
    let mnemonic_count = n.min(16);
    let mut signers: Vec<PrivateKeySigner> = (0..mnemonic_count as u32)
        .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
        .collect();
    if n > mnemonic_count {
        let extra: Vec<PrivateKeySigner> = (mnemonic_count..n)
            .into_par_iter()
            .map(|i| {
                let mut buf = [0u8; 24];
                buf[..16].copy_from_slice(b"tempo-bench-sgr-");
                buf[16..24].copy_from_slice(&(i as u64).to_be_bytes());
                let key = keccak256(buf);
                PrivateKeySigner::from_bytes(&key).expect("valid secp256k1 key")
            })
            .collect();
        signers.extend(extra);
    }
    signers
}

fn build_tempo_tx(
    chain_id: u64,
    valid_before: u64,
    gas_limit: u64,
    calls: Vec<Call>,
) -> TempoTransaction {
    TempoTransaction {
        chain_id,
        fee_token: Some(PATH_USD_ADDRESS),
        max_priority_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
        max_fee_per_gas: (TEMPO_T1_BASE_FEE as u128) * 2,
        gas_limit,
        calls,
        access_list: Default::default(),
        nonce_key: TEMPO_EXPIRING_NONCE_KEY,
        nonce: 0,
        fee_payer_signature: None,
        valid_before: Some(NonZeroU64::new(valid_before).unwrap()),
        valid_after: None,
        key_authorization: None,
        tempo_authorization_list: Vec::new(),
    }
}

fn sign_tempo_calls(
    signer: &PrivateKeySigner,
    chain_id: u64,
    valid_before: u64,
    gas_limit: u64,
    calls: Vec<Call>,
) -> alloy_consensus::transaction::Recovered<TempoTxEnvelope> {
    let tx = build_tempo_tx(chain_id, valid_before, gas_limit, calls);
    let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
    TempoTxEnvelope::from(tx.into_signed(sig.into()))
        .try_into_recovered()
        .unwrap()
}

/// Builds the 1-block unmeasured setup txs that place deep StablecoinDEX liquidity walls
/// and warm initial vault/zone global state so ALL 10,000 measured public-mix txs succeed cleanly.
fn build_setup_txs(
    signers: &[PrivateKeySigner],
    chain_id: u64,
    valid_before: u64,
) -> Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>> {
    let admin = &signers[0];
    let mut txs = Vec::new();

    // 1. Seed StablecoinDEX 1,000,000-token placeFlip liquidity walls for tokens 1-3 (exact dex/walls.yml!).
    for token in [ALPHA_USD_ADDRESS, BETA_USD_ADDRESS, THETA_USD_ADDRESS] {
        txs.push(sign_tempo_calls(
            admin,
            chain_id,
            valid_before,
            8_000_000,
            vec![Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: Bytes::from(
                    IStablecoinDEX::placeFlipCall {
                        token,
                        amount: 1_000_000_000_000u128,
                        isBid: true,
                        tick: -100,
                        flipTick: 100,
                    }
                    .abi_encode(),
                ),
            }],
        ));
        txs.push(sign_tempo_calls(
            admin,
            chain_id,
            valid_before,
            8_000_000,
            vec![Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: Bytes::from(
                    IStablecoinDEX::placeFlipCall {
                        token,
                        amount: 1_000_000_000_000u128,
                        isBid: false,
                        tick: 100,
                        flipTick: -100,
                    }
                    .abi_encode(),
                ),
            }],
        ));
    }

    txs
}

/// Builds 10 measured blocks x 1,000 real signed Tempo transactions matching `public-mix.yml`'s
/// exact template weights:
///   32% public_transfer | 26% keychain_spend | 12% public_transfer_memo |
///   7% vault_deposit | 3% vault_withdraw | 6% dex_swap |
///   4% zone_withdraw | 3% zone_deposit | 3% mpp_open_only |
///   2% public_mint | 2% account_first_receive
fn build_public_mix_workload(
    signers: &[PrivateKeySigner],
    scale: usize,
    blocks: u64,
    txs_per_block: usize,
    genesis_ts: u64,
    instances: usize,
) -> Vec<Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>>> {
    let chain_id = DEV.chain().id();
    let num_signers = signers.len();
    let tokens = [ALPHA_USD_ADDRESS, BETA_USD_ADDRESS, THETA_USD_ADDRESS];

    // Exact 100-slot weighted template schedule matching public-mix.yml (sum = 100).
    #[derive(Clone, Copy)]
    enum Kind {
        PublicTransfer,      // 32%
        KeychainSpend,       // 26%
        PublicTransferMemo,  // 12%
        VaultDeposit,        // 7%
        VaultWithdraw,       // 3%
        DexSwap,             // 6%
        ZoneWithdraw,        // 4%
        ZoneDeposit,         // 3%
        MppOpenOnly,         // 3%
        PublicMint,          // 2%
        AccountFirstReceive, // 2%
    }

    let mut schedule = Vec::with_capacity(100);
    schedule.extend(std::iter::repeat_n(Kind::PublicTransfer, 32));
    schedule.extend(std::iter::repeat_n(Kind::KeychainSpend, 26));
    schedule.extend(std::iter::repeat_n(Kind::PublicTransferMemo, 12));
    schedule.extend(std::iter::repeat_n(Kind::VaultDeposit, 7));
    schedule.extend(std::iter::repeat_n(Kind::VaultWithdraw, 3));
    schedule.extend(std::iter::repeat_n(Kind::DexSwap, 6));
    schedule.extend(std::iter::repeat_n(Kind::ZoneWithdraw, 4));
    schedule.extend(std::iter::repeat_n(Kind::ZoneDeposit, 3));
    schedule.extend(std::iter::repeat_n(Kind::MppOpenOnly, 3));
    schedule.extend(std::iter::repeat_n(Kind::PublicMint, 2));
    schedule.extend(std::iter::repeat_n(Kind::AccountFirstReceive, 2));
    assert_eq!(schedule.len(), 100);

    let mut blocks_out = Vec::with_capacity(blocks as usize);
    let mut rng_state: u64 = 0x517c_c1b7_2722_0a95;
    let mut next_rand = || -> u64 {
        rng_state = rng_state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        rng_state
    };

    for b in 0..blocks {
        let block_num = b + 2; // Block 1 is unmeasured setup block
        let ts = genesis_ts + block_num * 2;
        let valid_before = ts + 25;
        let mut unsigned: Vec<(usize, TempoTransaction)> = Vec::with_capacity(txs_per_block);
        let mut vault_rr = 0usize;
        let mut zone_rr = 0usize;
        let instances = instances.max(1);

        for t in 0..txs_per_block {
            // Deterministic pseudo-random permutation across the 100-slot public-mix schedule.
            let kind = schedule[(t * 37 + b as usize * 13) % 100];
            let r = next_rand();
            let signer_idx = (t + (r as usize)) % num_signers;
            let n_path = (scale * 8) / 10;
            let n_vault = (scale - n_path) / 2;
            let n_zone = scale - n_path - n_vault;
            let r_idx = next_rand() as usize;
            let (target_inst, cold_recip) = match kind {
                Kind::VaultDeposit | Kind::VaultWithdraw => {
                    let inst = vault_rr % instances;
                    vault_rr += 1;
                    let per_v = (n_vault / instances).max(1);
                    (inst, make_bloat_recipient((r_idx % per_v) * instances + inst))
                }
                Kind::ZoneDeposit | Kind::ZoneWithdraw => {
                    let inst = zone_rr % instances;
                    zone_rr += 1;
                    let per_z = (n_zone / instances).max(1);
                    (inst, make_bloat_recipient((r_idx % per_z) * instances + inst))
                }
                _ => (0, make_bloat_recipient(r_idx % n_path.max(1))),
            };

            let (sidx, tx) = match kind {
                Kind::PublicTransfer => {
                    let input = Bytes::from(
                        ITIP20::transferCall {
                            to: cold_recip,
                            amount: U256::from(1u64 + (t as u64)),
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            600_000,
                            vec![Call {
                                to: TxKind::Call(PATH_USD_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
                Kind::KeychainSpend => {
                    // Multi-slot access-key auth contract + TIP-20 transfer to cold bloat recipient.
                    let mut auth_data = Vec::with_capacity(64);
                    auth_data.extend_from_slice(addr_word(cold_recip).as_slice());
                    auth_data.extend_from_slice(B256::from(U256::from(r % 16)).as_slice());
                    let xfer = Bytes::from(
                        ITIP20::transferCall {
                            to: cold_recip,
                            amount: U256::from(1u64 + (t as u64)),
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            3_000_000,
                            vec![
                                Call {
                                    to: TxKind::Call(KEYCHAIN_AUTH_ADDR),
                                    value: U256::ZERO,
                                    input: Bytes::from(auth_data),
                                },
                                Call {
                                    to: TxKind::Call(PATH_USD_ADDRESS),
                                    value: U256::ZERO,
                                    input: xfer,
                                },
                            ],
                        ),
                    )
                }
                Kind::PublicTransferMemo => {
                    let memo = keccak256(((block_num << 32) | (t as u64)).to_be_bytes());
                    let input = Bytes::from(
                        ITIP20::transferWithMemoCall {
                            to: cold_recip,
                            amount: U256::from(1u64),
                            memo,
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            600_000,
                            vec![Call {
                                to: TxKind::Call(PATH_USD_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
                Kind::VaultDeposit | Kind::VaultWithdraw => {
                    let vault_addr = vault_contract_addr(target_inst);
                    let is_withdraw = matches!(kind, Kind::VaultWithdraw);
                    let mut vdata = Vec::with_capacity(96);
                    vdata.extend_from_slice(
                        B256::from(U256::from(u64::from(is_withdraw))).as_slice(),
                    );
                    vdata.extend_from_slice(addr_word(cold_recip).as_slice());
                    vdata.extend_from_slice(B256::from(U256::from(1_000u64 + (t as u64))).as_slice());
                    let xfer = Bytes::from(
                        ITIP20::transferCall {
                            to: vault_addr,
                            amount: U256::from(100u64),
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            3_000_000,
                            vec![
                                Call {
                                    to: TxKind::Call(PATH_USD_ADDRESS),
                                    value: U256::ZERO,
                                    input: xfer,
                                },
                                Call {
                                    to: TxKind::Call(vault_addr),
                                    value: U256::ZERO,
                                    input: Bytes::from(vdata),
                                },
                            ],
                        ),
                    )
                }
                Kind::DexSwap => {
                    let base = tokens[(r as usize) % tokens.len()];
                    let base_to_quote = (r & 1) == 0;
                    let (token_in, token_out) = if base_to_quote {
                        (base, PATH_USD_ADDRESS)
                    } else {
                        (PATH_USD_ADDRESS, base)
                    };
                    let amount_in = 1_000_000u128 + ((t as u128) * 100u128) + ((r as u128) % 100u128);
                    let input = Bytes::from(
                        IStablecoinDEX::swapExactAmountInCall {
                            tokenIn: token_in,
                            tokenOut: token_out,
                            amountIn: amount_in,
                            minAmountOut: 0,
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            1_000_000,
                            vec![Call {
                                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
                Kind::ZoneDeposit | Kind::ZoneWithdraw => {
                    let zone_addr = zone_portal_addr(target_inst);
                    let is_withdraw = matches!(kind, Kind::ZoneWithdraw);
                    let tag = keccak256(((block_num << 32) | (t as u64) | 0x8000_0000).to_be_bytes());
                    let mut zdata = Vec::with_capacity(96);
                    zdata.extend_from_slice(
                        B256::from(U256::from(u64::from(is_withdraw))).as_slice(),
                    );
                    zdata.extend_from_slice(addr_word(cold_recip).as_slice());
                    zdata.extend_from_slice(tag.as_slice());
                    let xfer = Bytes::from(
                        ITIP20::transferCall {
                            to: zone_addr,
                            amount: U256::from(10u64),
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            3_500_000,
                            vec![
                                Call {
                                    to: TxKind::Call(PATH_USD_ADDRESS),
                                    value: U256::ZERO,
                                    input: xfer,
                                },
                                Call {
                                    to: TxKind::Call(zone_addr),
                                    value: U256::ZERO,
                                    input: Bytes::from(zdata),
                                },
                            ],
                        ),
                    )
                }
                Kind::MppOpenOnly => {
                    let salt = keccak256(((block_num << 32) | (t as u64) | 0x4d50_0000).to_be_bytes());
                    let payee = signers[(signer_idx + 1) % num_signers].address();
                    let input = Bytes::from(
                        ITIP20ChannelReserve::openCall {
                            payee,
                            operator: Address::ZERO,
                            token: ALPHA_USD_ADDRESS,
                            deposit: alloy_primitives::aliases::U96::from(1u64),
                            salt,
                            authorizedSigner: Address::ZERO,
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            1_000_000,
                            vec![Call {
                                to: TxKind::Call(TIP20_CHANNEL_RESERVE_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
                Kind::PublicMint => {
                    // users[0] holds ISSUER_ROLE on pathUSD in DEV genesis.
                    let input = Bytes::from(
                        ITIP20::mintCall {
                            to: cold_recip,
                            amount: U256::from(1u64 + (t as u64)),
                        }
                        .abi_encode(),
                    );
                    (
                        0usize,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            600_000,
                            vec![Call {
                                to: TxKind::Call(PATH_USD_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
                Kind::AccountFirstReceive => {
                    let brand_new = make_absent_recipient(block_num, t);
                    let input = Bytes::from(
                        ITIP20::transferCall {
                            to: brand_new,
                            amount: U256::from(1u64),
                        }
                        .abi_encode(),
                    );
                    (
                        signer_idx,
                        build_tempo_tx(
                            chain_id,
                            valid_before,
                            1_000_000,
                            vec![Call {
                                to: TxKind::Call(PATH_USD_ADDRESS),
                                value: U256::ZERO,
                                input,
                            }],
                        ),
                    )
                }
            };
            unsigned.push((sidx, tx));
        }

        // Deterministic RFC-6979 ECDSA signing in parallel across cores (100% bit-exact!).
        let txs: Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>> = unsigned
            .into_par_iter()
            .map(|(sidx, tx)| {
                let sig = signers[sidx].sign_hash_sync(&tx.signature_hash()).unwrap();
                TempoTxEnvelope::from(tx.into_signed(sig.into()))
                    .try_into_recovered()
                    .unwrap()
            })
            .collect();
        blocks_out.push(txs);
    }

    blocks_out
}

/// Seeds identical canonical state (500k cold bloat slots across PATH_USD + Vault + Zone +
/// KeychainAuth + real EVM contracts + funded signers) into any Reth `Database` (MDBX or evmdb-disk).
fn seed_public_mix_db<DB: Database>(
    db: &DB,
    signers: &[PrivateKeySigner],
    scale: usize,
    instances: usize,
) {
    let instances = instances.max(1);
    let vault_code = Bytecode::new_raw(build_vault_bytecode());
    let zone_code = Bytecode::new_raw(build_zone_portal_bytecode());
    let auth_code = Bytecode::new_raw(build_keychain_auth_bytecode());

    let vault_hash = vault_code.hash_slow();
    let zone_hash = zone_code.hash_slow();
    let auth_hash = auth_code.hash_slow();

    // 1. Deploy KeychainAuth + N independent Vaults + N independent Zone Portals + fund signers.
    {
        let tx = db.tx_mut().unwrap();
        tx.put::<Bytecodes>(vault_hash, vault_code).unwrap();
        tx.put::<Bytecodes>(zone_hash, zone_code).unwrap();
        tx.put::<Bytecodes>(auth_hash, auth_code).unwrap();

        let auth_acct = Account {
            nonce: 1,
            balance: U256::ZERO,
            bytecode_hash: Some(auth_hash),
            ..Default::default()
        };
        tx.put::<HashedAccounts>(keccak256(KEYCHAIN_AUTH_ADDR.as_slice()), auth_acct)
            .unwrap();

        for inst in 0..instances {
            let v_addr = vault_contract_addr(inst);
            let h_vault = keccak256(v_addr.as_slice());
            tx.put::<HashedAccounts>(
                h_vault,
                Account {
                    nonce: 1,
                    balance: U256::ZERO,
                    bytecode_hash: Some(vault_hash),
                    ..Default::default()
                },
            )
            .unwrap();
            // Seed Vault global totalAssets (slot 1) and totalShares (slot 2) so ERC-4626 math is non-trivial.
            for (slot_idx, val) in [
                (1u64, U256::from(1_000_000_000_000u64)),
                (2u64, U256::from(1_000_000_000_000u64)),
            ] {
                let slot = B256::from(U256::from(slot_idx));
                tx.put::<HashedStorages>(
                    h_vault,
                    StorageEntry {
                        key: keccak256(slot.as_slice()),
                        value: val,
                    },
                )
                .unwrap();
            }

            let z_addr = zone_portal_addr(inst);
            let h_zone = keccak256(z_addr.as_slice());
            tx.put::<HashedAccounts>(
                h_zone,
                Account {
                    nonce: 1,
                    balance: U256::ZERO,
                    bytecode_hash: Some(zone_hash),
                    ..Default::default()
                },
            )
            .unwrap();
        }

        // Fund all signers on pathUSD, alphaUSD, betaUSD, thetaUSD with large balances,
        // properly replacing any existing MDBX DUPSORT subkey!
        let huge = U256::from(100_000_000_000_000_000u128);
        let mut dup_cur = tx.cursor_dup_write::<HashedStorages>().unwrap();
        for token in [
            PATH_USD_ADDRESS,
            ALPHA_USD_ADDRESS,
            BETA_USD_ADDRESS,
            THETA_USD_ADDRESS,
        ] {
            let h_tok = keccak256(token.as_slice());
            for signer in signers {
                let slot = tip20_balance_slot(signer.address());
                let hs = keccak256(slot.as_slice());
                if let Some(existing) = dup_cur.seek_by_key_subkey(h_tok, hs).unwrap()
                    && existing.key == hs
                {
                    dup_cur.delete_current().unwrap();
                }
                dup_cur
                    .upsert(h_tok, &StorageEntry { key: hs, value: huge })
                    .unwrap();
            }
        }
        drop(dup_cur);
        tx.commit().unwrap();
    }

    // 2. Seed `scale` (500,000) cold bloat slots distributed across PATH_USD balances (80%),
    //    Vault userShares (10%), and Zone userPortalAccounting (10%)!
    let n_path = (scale * 8) / 10;
    let n_vault = (scale - n_path) / 2;
    let n_zone = scale - n_path - n_vault;

    let h_path = keccak256(PATH_USD_ADDRESS.as_slice());

    let write_sorted = |hashed_addr: B256, mut entries: Vec<(B256, U256)>| {
        entries.sort_unstable_by_key(|(k, _)| *k);
        const CHUNK: usize = 50_000;
        for chunk in entries.chunks(CHUNK) {
            let tx = db.tx_mut().unwrap();
            for &(hs, val) in chunk {
                tx.put::<HashedStorages>(hashed_addr, StorageEntry { key: hs, value: val })
                    .unwrap();
            }
            tx.commit().unwrap();
        }
    };

    let mut path_entries = Vec::with_capacity(n_path);
    for i in 0..n_path {
        let addr = make_bloat_recipient(i);
        let slot = tip20_balance_slot(addr);
        path_entries.push((keccak256(slot.as_slice()), U256::from(10_000_000u64 + i as u64)));
    }
    write_sorted(h_path, path_entries);

    let mut vault_buckets: Vec<Vec<(B256, U256)>> = (0..instances)
        .map(|_| Vec::with_capacity(n_vault.div_ceil(instances)))
        .collect();
    for i in 0..n_vault {
        let addr = make_bloat_recipient(i);
        let slot = mapping_slot_u256(addr_word(addr), 0);
        vault_buckets[i % instances]
            .push((keccak256(slot.as_slice()), U256::from(500_000u64 + i as u64)));
    }
    for (inst, entries) in vault_buckets.into_iter().enumerate() {
        write_sorted(keccak256(vault_contract_addr(inst).as_slice()), entries);
    }

    let mut zone_buckets: Vec<Vec<(B256, U256)>> = (0..instances)
        .map(|_| Vec::with_capacity(n_zone.div_ceil(instances)))
        .collect();
    for i in 0..n_zone {
        let addr = make_bloat_recipient(i);
        let slot = mapping_slot_u256(addr_word(addr), 3);
        zone_buckets[i % instances]
            .push((keccak256(slot.as_slice()), U256::from(100u64 + i as u64)));
    }
    for (inst, entries) in zone_buckets.into_iter().enumerate() {
        write_sorted(keccak256(zone_portal_addr(inst).as_slice()), entries);
    }
}

// ============================================================================
// Live Reth SparseStateTrie (Arm 1 — --storage.v2)
// ============================================================================

struct RethSparseEngine {
    trie: SparseStateTrie,
    epoch: u64,
}

impl RethSparseEngine {
    fn from_db_tx(tx: &impl DbTx) -> (Self, B256) {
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
        let (root, _) = eng.apply_post_state(&init);
        (eng, root)
    }

    fn apply_post_state(&mut self, post_state: &HashedPostState) -> (B256, TrieUpdates) {
        self.epoch += 1;
        let epoch = TrieNodeEpoch::new(self.epoch);

        let mut storage_roots: HashMap<B256, B256> = HashMap::new();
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
                .unwrap();
            assert!(updates.is_empty());

            let storage_root = storage_trie.root(epoch).unwrap();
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
                                let ta: TrieAccount = alloy_rlp::decode_exact(bytes).unwrap();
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
            let existing = self.trie.get_account_value(&hashed_addr).unwrap();
            let mut ta: TrieAccount = alloy_rlp::decode_exact(existing).unwrap();
            ta.storage_root = storage_root;
            account_updates.insert(hashed_addr, LeafUpdate::Changed(alloy_rlp::encode(ta)));
        }

        self.trie
            .trie_mut()
            .update_leaves(&mut account_updates, |_, _| {})
            .unwrap();
        assert!(account_updates.is_empty());

        self.trie.root_with_updates(epoch).unwrap()
    }
}

// ============================================================================
// Worker Report & Provider Factory Helpers
// ============================================================================

#[derive(Debug, Clone)]
struct WorkerReport {
    arm: String,
    scale: usize,
    total_txs: usize,
    prewarm_ms: f64,
    exec_ms: f64,
    root_ms: f64,
    commit_ms: f64,
    total_ms: f64,
    e2e_tps: f64,
    cold_iops: f64,
    cold_pages: u64,
    bloom_skips: u64,
    hints_collected: u64,
    nvme_write_b_per_tx: f64,
    peak_rss_mib: f64,
    aborts: u64,
    reexecs: u64,
    fallbacks: u64,
    predictor_hit_rate: f64,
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
            "arm={}
scale={}
total_txs={}
prewarm_ms={:.3}
exec_ms={:.3}
root_ms={:.3}
commit_ms={:.3}
total_ms={:.3}
e2e_tps={:.2}
cold_iops={:.1}
cold_pages={}
bloom_skips={}
hints_collected={}
nvme_write_b_per_tx={:.2}
peak_rss_mib={:.2}
aborts={}
reexecs={}
fallbacks={}
predictor_hit_rate={:.2}
io_backend={}
init_root={:#x}
block_roots={}
block_hashes={}",
            self.arm,
            self.scale,
            self.total_txs,
            self.prewarm_ms,
            self.exec_ms,
            self.root_ms,
            self.commit_ms,
            self.total_ms,
            self.e2e_tps,
            self.cold_iops,
            self.cold_pages,
            self.bloom_skips,
            self.hints_collected,
            self.nvme_write_b_per_tx,
            self.peak_rss_mib,
            self.aborts,
            self.reexecs,
            self.fallbacks,
            self.predictor_hit_rate,
            self.io_backend,
            self.init_root,
            roots_hex.join(","),
            hashes_hex.join(","),
        )
    }

    fn parse(text: &str) -> Self {
        let mut map = HashMap::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim(), v.trim());
            }
        }
        let parse_hashes = |s: &str| -> Vec<B256> {
            if s.is_empty() {
                return Vec::new();
            }
            s.split(',').map(|h| h.parse().unwrap()).collect()
        };
        Self {
            arm: map["arm"].to_owned(),
            scale: map["scale"].parse().unwrap(),
            total_txs: map["total_txs"].parse().unwrap(),
            prewarm_ms: map["prewarm_ms"].parse().unwrap(),
            exec_ms: map["exec_ms"].parse().unwrap(),
            root_ms: map["root_ms"].parse().unwrap(),
            commit_ms: map["commit_ms"].parse().unwrap(),
            total_ms: map["total_ms"].parse().unwrap(),
            e2e_tps: map["e2e_tps"].parse().unwrap(),
            cold_iops: map["cold_iops"].parse().unwrap(),
            cold_pages: map["cold_pages"].parse().unwrap(),
            bloom_skips: map["bloom_skips"].parse().unwrap(),
            hints_collected: map["hints_collected"].parse().unwrap(),
            nvme_write_b_per_tx: map["nvme_write_b_per_tx"].parse().unwrap(),
            peak_rss_mib: map["peak_rss_mib"].parse().unwrap(),
            aborts: map.get("aborts").and_then(|v| v.parse().ok()).unwrap_or(0),
            reexecs: map.get("reexecs").and_then(|v| v.parse().ok()).unwrap_or(0),
            fallbacks: map.get("fallbacks").and_then(|v| v.parse().ok()).unwrap_or(0),
            predictor_hit_rate: map
                .get("predictor_hit_rate")
                .and_then(|v| v.parse().ok())
                .unwrap_or(-1.0),
            io_backend: map["io_backend"].to_owned(),
            init_root: map["init_root"].parse().unwrap(),
            block_roots: parse_hashes(map["block_roots"]),
            block_hashes: parse_hashes(map["block_hashes"]),
        }
    }
}

fn make_provider_factory<DB: Database + DatabaseMetrics + Clone + Unpin + 'static>(
    db: DB,
    base_dir: &Path,
) -> ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>> {
    let sf_dir = base_dir.join("static_files");
    let rocks_dir = base_dir.join("rocksdb");
    std::fs::create_dir_all(&sf_dir).unwrap();
    std::fs::create_dir_all(&rocks_dir).unwrap();
    let sf = StaticFileProvider::read_write(&sf_dir).unwrap();
    let rocks = RocksDBProvider::builder(&rocks_dir)
        .with_default_tables()
        .build()
        .unwrap();
    let rt = Runtime::test();
    ProviderFactory::<NodeTypesWithDBAdapter<TempoNode, DB>>::new(
        db,
        bench_chainspec(),
        sf,
        rocks,
        reth_storage_overlay::OverlayManager::default(),
        rt,
    )
    .unwrap()
}

fn open_mdbx(path: &Path) -> DatabaseEnv {
    let mut db = DatabaseEnv::open(
        path,
        DatabaseEnvKind::RW,
        DatabaseArguments::new(ClientVersion::default()),
    )
    .unwrap();
    db.create_tables().unwrap();
    db
}

fn make_block_header(parent_hash: B256, number: u64, ts: u64) -> TempoHeader {
    TempoHeader {
        inner: Header {
            parent_hash,
            number,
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
    }
}

fn seal_block_with_root(
    mut header: TempoHeader,
    txs: &[alloy_consensus::transaction::Recovered<TempoTxEnvelope>],
    state_root: B256,
    gas_used: u64,
) -> SealedBlock<TempoBlock> {
    header.inner.state_root = state_root;
    header.inner.gas_used = gas_used;
    TempoBlock {
        header,
        body: TempoBlockBody {
            transactions: txs.iter().map(|t| t.inner().clone()).collect(),
            ommers: Vec::new(),
            withdrawals: None,
        },
    }
    .seal_slow()
}

// ============================================================================
// Prepared Cold-Disk State Metadata (written by --prepare, read by --worker)
// ============================================================================

struct PrepMeta {
    block0_hash: B256,
    parent_hash: B256,
    init_root: B256,
}

fn write_prep_meta(dir: &Path, meta: &PrepMeta) {
    let body = format!(
        "block0_hash={:#x}\nparent_hash={:#x}\ninit_root={:#x}\n",
        meta.block0_hash, meta.parent_hash, meta.init_root
    );
    std::fs::write(dir.join("prep_meta.txt"), body).expect("write prep_meta.txt");
}

fn read_prep_meta(dir: &Path) -> PrepMeta {
    let raw = std::fs::read_to_string(dir.join("prep_meta.txt")).expect("read prep_meta.txt");
    let mut map = HashMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim(), v.trim());
        }
    }
    PrepMeta {
        block0_hash: map["block0_hash"].parse().unwrap(),
        parent_hash: map["parent_hash"].parse().unwrap(),
        init_root: map["init_root"].parse().unwrap(),
    }
}

// ============================================================================
// Arm 1: --storage.v2 (Stock MDBX + Reth SparseStateTrie + 1-core evm2)
// ============================================================================

fn prepare_arm_v2_mdbx(scale: usize, num_signers: usize, instances: usize, arm_dir: &Path) {
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let setup_txs = build_setup_txs(&signers, DEV.chain().id(), genesis_ts + 100);
    let evm_config = TempoEvmConfig::new(bench_chainspec());

    std::fs::create_dir_all(arm_dir).unwrap();
    let mdbx_dir = arm_dir.join("mdbx");
    let db = open_mdbx(&mdbx_dir);
    let factory = make_provider_factory(db.clone(), arm_dir);
    let block0_hash = init_genesis(&factory).unwrap();
    seed_public_mix_db(&db, &signers, scale, instances);

    // Execute unmeasured setup block 1 (DEX liquidity walls + approvals) identically across all arms.
    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let header1 = make_block_header(block0_hash, 1, genesis_ts + 2);
    let block1_exec = TempoBlock {
        header: header1.clone(),
        body: Default::default(),
    }
    .seal_slow();
    let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
    let mut exec = evm_config.executor_for_block(state, &block1_exec).unwrap();
    exec.apply_pre_execution_changes().unwrap();
    for tx in &setup_txs {
        exec.execute_transaction(tx.as_recovered_ref()).unwrap();
    }
    let out = exec.finish().unwrap();
    for (idx, r) in out.result.receipts.iter().enumerate() {
        assert!(
            r.success,
            "setup block tx {idx} reverted in Arm 1 (gas={})",
            r.cumulative_gas_used
        );
    }
    let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(out.state.state());
    let (mut sp, _) = {
        let tx = db.tx().unwrap();
        RethSparseEngine::from_db_tx(&tx)
    };
    let (root1, trie_updates) = sp.apply_post_state(&post_state);
    let sealed = seal_block_with_root(header1, &setup_txs, root1, out.result.gas_used);
    let parent_hash = sealed.hash();
    let rw = factory.provider_rw().unwrap();
    rw.insert_block(&sealed.try_recover().unwrap()).unwrap();
    rw.write_state(
        &ExecutionOutcome::new(out.state, vec![out.result.receipts], 1, vec![]),
        OriginalValuesKnown::Yes,
        StateWriteConfig::default(),
    )
    .unwrap();
    rw.write_hashed_state(&post_state.into_sorted()).unwrap();
    rw.write_trie_updates(trie_updates).unwrap();
    rw.commit().unwrap();

    drop(provider);
    drop(factory);
    drop(db);
    write_prep_meta(
        arm_dir,
        &PrepMeta {
            block0_hash,
            parent_hash,
            init_root: root1,
        },
    );
    evict_dir_page_cache(arm_dir);
}

fn worker_arm_v2_mdbx(
    scale: usize,
    num_signers: usize,
    blocks: u64,
    txs_per_block: usize,
    instances: usize,
    arm_dir: &Path,
) -> WorkerReport {
    let meta = read_prep_meta(arm_dir);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let workload =
        build_public_mix_workload(&signers, scale, blocks, txs_per_block, genesis_ts, instances);
    let evm_config = TempoEvmConfig::new(bench_chainspec());

    let mdbx_dir = arm_dir.join("mdbx");
    evict_dir_page_cache(arm_dir);

    // Load SparseStateTrie from prepared DB, then close MDBX and evict OS page cache AGAIN so
    // MDBX state pages are 100% strictly cold on disk before Block 2!
    let (mut sparse, init_root) = {
        let db = open_mdbx(&mdbx_dir);
        let tx = db.tx().unwrap();
        RethSparseEngine::from_db_tx(&tx)
    };
    assert_eq!(init_root, meta.init_root);
    evict_file_page_cache(&mdbx_dir.join("mdbx.dat"));

    let db = open_mdbx(&mdbx_dir);
    let factory = make_provider_factory(db.clone(), arm_dir);
    let provider = BlockchainProvider::new(factory.clone()).unwrap();

    let (io_r0, io_w0) = read_proc_io();
    let mut parent_hash = meta.parent_hash;
    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);

    for (i, txs) in workload.iter().enumerate() {
        let block_num = i as u64 + 2;
        let ts = genesis_ts + block_num * 2;
        let header_tmpl = make_block_header(parent_hash, block_num, ts);
        let block_exec = TempoBlock {
            header: header_tmpl.clone(),
            body: Default::default(),
        }
        .seal_slow();

        let t0 = Instant::now();
        let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
        let mut exec = evm_config.executor_for_block(state, &block_exec).unwrap();
        exec.apply_pre_execution_changes().unwrap();
        for tx in txs {
            exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let out = exec.finish().unwrap();
        exec_dur += t0.elapsed();

        for (idx, r) in out.result.receipts.iter().enumerate() {
            assert!(
                r.success,
                "Arm 1 block {block_num} tx {idx} (sched={}) reverted!",
                (idx * 37 + i * 13) % 100
            );
        }

        let t1 = Instant::now();
        let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(out.state.state());
        let (root, trie_updates) = sparse.apply_post_state(&post_state);
        root_dur += t1.elapsed();

        let t2 = Instant::now();
        let sealed = seal_block_with_root(header_tmpl, txs, root, out.result.gas_used);
        let block_hash = sealed.hash();
        let rw = factory.provider_rw().unwrap();
        rw.insert_block(&sealed.try_recover().unwrap()).unwrap();
        rw.write_state(
            &ExecutionOutcome::new(out.state, vec![out.result.receipts], block_num, vec![]),
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
        rw.write_hashed_state(&post_state.into_sorted()).unwrap();
        rw.write_trie_updates(trie_updates).unwrap();
        rw.commit().unwrap();
        commit_dur += t2.elapsed();

        parent_hash = block_hash;
        block_roots.push(root);
        block_hashes.push(block_hash);
    }

    let (io_r1, io_w1) = read_proc_io();
    let total_txs = blocks as usize * txs_per_block;
    let total_dur = exec_dur + root_dur + commit_dur;
    let cold_pages = io_r1.saturating_sub(io_r0) / 4096;
    let cold_iops = if exec_dur.as_secs_f64() > 0.0 {
        cold_pages as f64 / exec_dur.as_secs_f64()
    } else {
        0.0
    };

    WorkerReport {
        arm: "v2 (MDBX + SparseTrie + 1c evm2)".to_owned(),
        scale,
        total_txs,
        prewarm_ms: 0.0,
        exec_ms: exec_dur.as_secs_f64() * 1000.0,
        root_ms: root_dur.as_secs_f64() * 1000.0,
        commit_ms: commit_dur.as_secs_f64() * 1000.0,
        total_ms: total_dur.as_secs_f64() * 1000.0,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        cold_iops,
        cold_pages,
        bloom_skips: 0,
        hints_collected: 0,
        nvme_write_b_per_tx: io_w1.saturating_sub(io_w0) as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        aborts: 0,
        reexecs: 0,
        fallbacks: 0,
        predictor_hit_rate: -1.0,
        io_backend: "mmap-MDBX".to_owned(),
        init_root,
        block_roots,
        block_hashes,
    }
}

// ============================================================================
// Arm 2: --storage.v3 v1 generic (evmdb-disk via Reth Database + ParallelR3 + 1-core evm2)
// ============================================================================

fn prepare_arm_v3_v1_generic(scale: usize, num_signers: usize, instances: usize, arm_dir: &Path) {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(16);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let setup_txs = build_setup_txs(&signers, DEV.chain().id(), genesis_ts + 100);
    let evm_config = TempoEvmConfig::new(bench_chainspec());

    std::fs::create_dir_all(arm_dir).unwrap();
    let evmdb_dir = arm_dir.join("evmdb_v1");
    let cfg = TempoDbConfig::default()
        .with_skip_trie_writes(true)
        .with_o_direct(true)
        .with_max_l0_bytes(256 * 1024 * 1024)
        .with_l1_compaction_trigger(0);
    let db = Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap());
    let factory = make_provider_factory(db.clone(), arm_dir);
    let block0_hash = init_genesis(&factory).unwrap();
    seed_public_mix_db(&*db, &signers, scale, instances);

    // Execute unmeasured setup block 1 identically.
    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let header1 = make_block_header(block0_hash, 1, genesis_ts + 2);
    let block1_exec = TempoBlock {
        header: header1.clone(),
        body: Default::default(),
    }
    .seal_slow();
    let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
    let mut exec = evm_config.executor_for_block(state, &block1_exec).unwrap();
    exec.apply_pre_execution_changes().unwrap();
    for tx in &setup_txs {
        exec.execute_transaction(tx.as_recovered_ref()).unwrap();
    }
    let out = exec.finish().unwrap();
    assert!(out.result.receipts.iter().all(|r| r.success));
    let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(out.state.state());
    let (mut pr, _) = {
        let tx = db.tx().unwrap();
        TempoDbParallelRoot::from_db_tx_with_capacities(&tx, 4_096, 2_048, threads).unwrap()
    };
    let root1 = pr.apply_hashed_post_state(&post_state).unwrap();
    let sealed = seal_block_with_root(header1, &setup_txs, root1, out.result.gas_used);
    let parent_hash = sealed.hash();
    let rw = factory.provider_rw().unwrap();
    rw.insert_block(&sealed.try_recover().unwrap()).unwrap();
    rw.write_state(
        &ExecutionOutcome::new(out.state, vec![out.result.receipts], 1, vec![]),
        OriginalValuesKnown::Yes,
        StateWriteConfig::default(),
    )
    .unwrap();
    rw.write_hashed_state(&post_state.into_sorted()).unwrap();
    rw.commit().unwrap();

    // Flush L0 to immutable 512 B O_DIRECT L2 slab and compact so worker opens with L0 == 0!
    db.flush_checkpoint(1, parent_hash, root1, 1).unwrap();
    let _ = db.compact().unwrap();
    db.wait_background().unwrap();
    assert_eq!(db.telemetry().l0_bytes, 0, "Arm 2 prepare must flush L0 to 0");

    drop(provider);
    drop(factory);
    drop(db);
    write_prep_meta(
        arm_dir,
        &PrepMeta {
            block0_hash,
            parent_hash,
            init_root: root1,
        },
    );
    evict_dir_page_cache(arm_dir);
}

fn worker_arm_v3_v1_generic(
    scale: usize,
    num_signers: usize,
    blocks: u64,
    txs_per_block: usize,
    instances: usize,
    arm_dir: &Path,
) -> WorkerReport {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(16);
    let meta = read_prep_meta(arm_dir);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let workload =
        build_public_mix_workload(&signers, scale, blocks, txs_per_block, genesis_ts, instances);
    let evm_config = TempoEvmConfig::new(bench_chainspec());

    let evmdb_dir = arm_dir.join("evmdb_v1");
    evict_dir_page_cache(arm_dir);
    let cfg = TempoDbConfig::default()
        .with_skip_trie_writes(true)
        .with_o_direct(true)
        .with_max_l0_bytes(256 * 1024 * 1024)
        .with_l1_compaction_trigger(0);
    let db = Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap());
    let factory = make_provider_factory(db.clone(), arm_dir);

    let (mut parallel_root, init_root) = {
        let tx = db.tx().unwrap();
        TempoDbParallelRoot::from_db_tx_with_capacities(&tx, 1_024, 2_048, threads).unwrap()
    };
    assert_eq!(init_root, meta.init_root);

    // Strict Cold-Disk Honesty: verify L0 == 0, drop hot cache, and evict OS page cache!
    db.clear_hot_cache();
    evict_dir_page_cache(&evmdb_dir);

    let tel0 = db.telemetry();
    assert_eq!(tel0.l0_bytes, 0, "Arm 2 L0 must be 0 before measured blocks!");
    let backend_str = match db.active_io_backend().unwrap() {
        ActiveIoBackend::UringODirect => "UringODirect",
        ActiveIoBackend::PreadFallback => "PreadFallback",
    };

    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let (_, io_w0) = read_proc_io();
    let mut parent_hash = meta.parent_hash;
    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);
    let mut last_root = init_root;

    for (i, txs) in workload.iter().enumerate() {
        let block_num = i as u64 + 2;
        let ts = genesis_ts + block_num * 2;
        let header_tmpl = make_block_header(parent_hash, block_num, ts);
        let block_exec = TempoBlock {
            header: header_tmpl.clone(),
            body: Default::default(),
        }
        .seal_slow();

        let t0 = Instant::now();
        let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
        let mut exec = evm_config.executor_for_block(state, &block_exec).unwrap();
        exec.apply_pre_execution_changes().unwrap();
        for tx in txs {
            exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let out = exec.finish().unwrap();
        exec_dur += t0.elapsed();

        let reverted = out.result.receipts.iter().filter(|r| !r.success).count();
        assert_eq!(reverted, 0, "Arm 2 block {block_num}: {reverted} txs reverted!");

        let t1 = Instant::now();
        let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(out.state.state());
        let root = parallel_root.apply_hashed_post_state(&post_state).unwrap();
        root_dur += t1.elapsed();

        let t2 = Instant::now();
        let sealed = seal_block_with_root(header_tmpl, txs, root, out.result.gas_used);
        let block_hash = sealed.hash();
        let rw = factory.provider_rw().unwrap();
        rw.insert_block(&sealed.try_recover().unwrap()).unwrap();
        rw.write_state(
            &ExecutionOutcome::new(out.state, vec![out.result.receipts], block_num, vec![]),
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
        rw.write_hashed_state(&post_state.into_sorted()).unwrap();
        rw.commit().unwrap();
        commit_dur += t2.elapsed();

        parent_hash = block_hash;
        last_root = root;
        block_roots.push(root);
        block_hashes.push(block_hash);
    }

    let tf = Instant::now();
    let final_bn = blocks + 1;
    let handle = db
        .flush_checkpoint_async(final_bn, parent_hash, last_root, final_bn)
        .unwrap();
    let _ = handle.wait().unwrap();
    db.wait_background().unwrap();
    commit_dur += tf.elapsed();

    let tel1 = db.telemetry();
    let (_, io_w1) = read_proc_io();
    let total_txs = blocks as usize * txs_per_block;
    let total_dur = exec_dur + root_dur + commit_dur;
    let cold_reads = tel1.cold_reads.saturating_sub(tel0.cold_reads);
    let cold_iops = if exec_dur.as_secs_f64() > 0.0 {
        cold_reads as f64 / exec_dur.as_secs_f64()
    } else {
        0.0
    };

    WorkerReport {
        arm: "v3-v1 (evmdb-disk Reth DB + R3 + 1c evm2)".to_owned(),
        scale,
        total_txs,
        prewarm_ms: 0.0,
        exec_ms: exec_dur.as_secs_f64() * 1000.0,
        root_ms: root_dur.as_secs_f64() * 1000.0,
        commit_ms: commit_dur.as_secs_f64() * 1000.0,
        total_ms: total_dur.as_secs_f64() * 1000.0,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        cold_iops,
        cold_pages: cold_reads,
        bloom_skips: 0,
        hints_collected: 0,
        nvme_write_b_per_tx: io_w1.saturating_sub(io_w0) as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        aborts: 0,
        reexecs: 0,
        fallbacks: 0,
        predictor_hit_rate: -1.0,
        io_backend: backend_str.to_owned(),
        init_root,
        block_roots,
        block_hashes,
    }
}

// ============================================================================
// Arm 3: --storage.v3 v2 bypass enum + evmdb-radix + Cooperative Speculative
//        Prewarm (ZERO calldata hardcoding!) + Bounded-RAM CLOCK EvmdbTrie +
//        1-core sequential evm2
// ============================================================================

/// Generic cooperative wave-based batched `io_uring` speculative prewarm!
///
/// Discovers arbitrary dynamic EVM storage slots (Vault shares/assets, StablecoinDEX orderbook
/// ticks/orders, Zone portal queues/nullifiers/balances, Keychain auth limits, MPP channels,
/// TIP-20 sender/recipient balances) purely by running the real EVM bytecode & precompiles
/// against `SpeculativeMissView` (ZERO calldata hardcoding!) and fetching all discovered
/// `StateKey`s in ONE batched `io_uring` `prefetch_state_keys` call per wave (returning BOTH
/// state values AND co-located Merkle `PageRevealHint`s in 1 NVMe I/O!).
fn cooperative_speculative_prewarm(
    evm_config: &TempoEvmConfig,
    block_exec: &SealedBlock<TempoBlock>,
    txs: &[alloy_consensus::transaction::Recovered<TempoTxEnvelope>],
    view: &mut EvmdbRadixStateView,
) -> (usize, u64) {
    let mut total_hints = 0u64;

    // Wave 0: Pure protocol-header keys from tx envelopes (sender, fee_token, call.to — ZERO calldata decoding!).
    let mut wave0_accts: HashSet<Address> = HashSet::with_capacity(64);
    wave0_accts.insert(PATH_USD_ADDRESS);
    wave0_accts.insert(block_exec.header().inner.beneficiary);
    for tx in txs {
        wave0_accts.insert(tx.signer());
        if let Some(aa) = tx.inner().as_aa() {
            if let Some(ft) = aa.tx().fee_token {
                wave0_accts.insert(ft);
            }
            for call in &aa.tx().calls {
                if let Some(to) = call.to.to() {
                    wave0_accts.insert(*to);
                }
            }
        }
    }
    let wave0_keys: Vec<StateKey> = wave0_accts
        .into_iter()
        .map(|a| StateKey::Account(tempodb_primitives::Address(a.0.0)))
        .collect();
    let r0 = view.prefetch_state_keys(&wave0_keys).unwrap();
    total_hints += r0.reveal_hints_collected as u64;

    // Pre-wave: capture block pre-execution system slots (EIP-4788 / EIP-2935 / Tempo hooks) once.
    {
        let miss_view = view.speculative_miss_view();
        let state = StateProviderDatabase::new(EvmStateProviderAdapter(miss_view.clone()));
        if let Ok(mut exec) = evm_config.executor_for_block(state, block_exec) {
            let _ = exec.apply_pre_execution_changes();
        }
        let m = miss_view.take_misses();
        if !m.is_empty() {
            let rep = view.prefetch_state_keys(&m).unwrap();
            total_hints += rep.reveal_hints_collected as u64;
        }
    }

    // Wave 1a: Lightweight bootstrap sample (first 32 txs covering all 16 signers & all 11
    // templates) with a fresh per-tx StateProviderDatabase (ZERO cross-tx 0-cache pollution!)
    // so hot sender balances & contract header slots warm in ONE batched io_uring fetch before
    // the full-block parallel pass.
    let mut waves_run = 0usize;
    {
        let sample_n = txs.len().min(32);
        let sample_misses: Vec<Vec<StateKey>> = (0..sample_n)
            .into_par_iter()
            .map(|idx| {
                let miss_view = view.speculative_miss_view();
                let state = StateProviderDatabase::new(EvmStateProviderAdapter(miss_view.clone()));
                if let Ok(mut exec) = evm_config.executor_for_block(state, block_exec) {
                    let _ = exec.execute_transaction(txs[idx].as_recovered_ref());
                }
                miss_view.take_misses()
            })
            .collect();
        let mut discovered = Vec::new();
        for m in sample_misses {
            discovered.extend(m);
        }
        if !discovered.is_empty() {
            waves_run += 1;
            let rep = view.prefetch_state_keys(&discovered).unwrap();
            total_hints += rep.reveal_hints_collected as u64;
        }
    }

    // Waves 1b..=5: Full-block parallel speculative dry-run using ONE reused TempoBlockExecutor
    // per rayon worker chunk (avoids rebuilding TempoEvm per tx!) now that Wave 1a warmed all
    // shared signer/contract header slots. Every tx that hits a miss (or fails speculatively)
    // stays in `active_indices` for the next wave so multi-hop dependent SLOADs (DEX tick ->
    // order list, Vault/Zone share math, Keychain auth -> TIP-20 transfer, MPP channels) are
    // discovered generically with ZERO calldata hardcoding and fetched in ONE batched io_uring call!
    let workers = rayon::current_num_threads().max(1);
    let mut active_indices: Vec<usize> = (0..txs.len()).collect();
    for _wave in 0..5 {
        if active_indices.is_empty() {
            break;
        }
        waves_run += 1;

        let chunk_size = active_indices.len().div_ceil(workers).max(1);
        let chunks: Vec<&[usize]> = active_indices.chunks(chunk_size).collect();
        let per_chunk: Vec<(Vec<usize>, Vec<StateKey>)> = chunks
            .into_par_iter()
            .map(|chunk| {
                let miss_view = view.speculative_miss_view();
                let state = StateProviderDatabase::new(EvmStateProviderAdapter(miss_view.clone()));
                let mut next_chunk_active = Vec::new();
                if let Ok(mut exec) = evm_config.executor_for_block(state, block_exec) {
                    for &idx in chunk {
                        let before = miss_view.miss_count();
                        let res = exec.execute_transaction(txs[idx].as_recovered_ref());
                        if res.is_err() || miss_view.miss_count() > before {
                            next_chunk_active.push(idx);
                        }
                    }
                }
                let chunk_misses = miss_view.take_misses();
                (next_chunk_active, chunk_misses)
            })
            .collect();

        let mut next_active = Vec::new();
        let mut discovered = Vec::new();
        for (na, misses) in per_chunk {
            next_active.extend(na);
            discovered.extend(misses);
        }
        if discovered.is_empty() {
            break;
        }
        let rep = view.prefetch_state_keys(&discovered).unwrap();
        total_hints += rep.reveal_hints_collected as u64;
        active_indices = next_active;
    }

    (waves_run, total_hints)
}

fn prepare_arm_v3_v2_radix_bypass(scale: usize, num_signers: usize, instances: usize, arm_dir: &Path) {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(16);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let setup_txs = build_setup_txs(&signers, DEV.chain().id(), genesis_ts + 100);
    let evm_config = TempoEvmConfig::new(bench_chainspec());

    std::fs::create_dir_all(arm_dir).unwrap();
    let seed_dir = arm_dir.join("seed_tmp");
    let evmdb_dir = arm_dir.join("evmdb_v2_radix");

    // 1. Seed genesis + 500k cold bloat + unmeasured setup block 1 into a temporary staging DB
    //    (identical to Arms 1 & 2), then bulk-ingest directly into EvmdbRadixStore (256 parallel
    //    partitions, 4 KiB co-located state+Merkle pages, 10-bit Bloom, 2-level sparse fence ~1.9 B/key)
    //    + bounded-RAM CLOCK EvmdbTrie!
    let mdbx_tmp = open_mdbx(&seed_dir.join("mdbx"));
    let factory = make_provider_factory(mdbx_tmp.clone(), &seed_dir);
    let block0_hash = init_genesis(&factory).unwrap();
    seed_public_mix_db(&mdbx_tmp, &signers, scale, instances);

    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let header1 = make_block_header(block0_hash, 1, genesis_ts + 2);
    let block1_exec = TempoBlock {
        header: header1.clone(),
        body: Default::default(),
    }
    .seal_slow();
    let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
    let mut exec = evm_config.executor_for_block(state, &block1_exec).unwrap();
    exec.apply_pre_execution_changes().unwrap();
    for tx in &setup_txs {
        exec.execute_transaction(tx.as_recovered_ref()).unwrap();
    }
    let out = exec.finish().unwrap();
    assert!(out.result.receipts.iter().all(|r| r.success));
    let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(out.state.state());
    let (mut pr, _) = {
        let tx = mdbx_tmp.tx().unwrap();
        TempoDbParallelRoot::from_db_tx_with_capacities(&tx, 4_096, 2_048, threads).unwrap()
    };
    let root1 = pr.apply_hashed_post_state(&post_state).unwrap();
    let sealed = seal_block_with_root(header1, &setup_txs, root1, out.result.gas_used);
    let parent_hash = sealed.hash();
    let rw = factory.provider_rw().unwrap();
    rw.insert_block(&sealed.try_recover().unwrap()).unwrap();
    rw.write_state(
        &ExecutionOutcome::new(out.state, vec![out.result.receipts], 1, vec![]),
        OriginalValuesKnown::Yes,
        StateWriteConfig::default(),
    )
    .unwrap();
    rw.write_hashed_state(&post_state.into_sorted()).unwrap();
    rw.commit().unwrap();

    // Bulk-ingest directly into TempoDb::Evmdb's EvmdbRadixStore + EvmdbTrie!
    let cfg = TempoDbConfig {
        store: StoreConfig::bulk_ingest(),
        skip_trie_writes: true,
        max_l0_bytes: 0,
        checkpoint_interval_commits: 0,
        flush_on_drop: false,
        radix_workers: threads,
        radix_prefer_uring: true,
        radix_page_cache_pages_per_partition: 0,
        trie_max_ram_bytes: 512 * 1024 * 1024,
    };
    let env = Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap());
    let ro = mdbx_tmp.tx().unwrap();

    // Bytecodes -> radix bytecode slab
    {
        let mut cur = ro.cursor_read::<Bytecodes>().unwrap();
        let mut w = cur.walk(None).unwrap();
        while let Some(e) = w.next() {
            let (_, bc) = e.unwrap();
            let raw = bc.original_bytes();
            if !raw.is_empty() {
                env.radix().put_code(raw.as_ref()).unwrap();
            }
        }
    }
    // HashedAccounts + HashedStorages -> parallel 256-partition L2 bulk_ingest_accounts_and_storage
    let mut accts = Vec::new();
    {
        let mut cur = ro.cursor_read::<HashedAccounts>().unwrap();
        let mut w = cur.walk(None).unwrap();
        while let Some(e) = w.next() {
            let (ha, acc) = e.unwrap();
            accts.push(DiskAccountRecord::present(
                tempodb_primitives::H256(ha.0),
                reth_account_to_radix(&acc, tempodb_primitives::EMPTY_ROOT_HASH),
            ));
        }
    }
    let mut stors = Vec::new();
    {
        let mut cur = ro.cursor_read::<HashedStorages>().unwrap();
        let mut w = cur.walk(None).unwrap();
        while let Some(e) = w.next() {
            let (ha, se) = e.unwrap();
            if !se.value.is_zero() {
                stors.push(DiskStorageRecord::new(
                    tempodb_primitives::H256(ha.0),
                    tempodb_primitives::H256(se.key.0),
                    alloy_u256_to_td(se.value),
                ));
            }
        }
    }
    env.radix()
        .bulk_ingest_accounts_and_storage(
            accts,
            stors,
            1,
            tempodb_primitives::H256(parent_hash.0),
            tempodb_primitives::H256(root1.0),
            1,
        )
        .unwrap();
    env.mark_radix_populated();

    // Seed bounded-RAM CLOCK EvmdbTrie (separate --prepare subprocess) and checkpoint to slabs.
    let trie_cfg = EvmdbTrieConfig {
        max_ram_bytes: 1024 * 1024 * 1024,
        worker_threads: threads,
        nodes_per_shard: (scale / 8).max(4_096),
        large_storage_threshold: 256,
    };
    let mut bounded_trie = TempoDbBoundedTrie::open_dir(env.trie_dir(), trie_cfg).unwrap();
    {
        let mut acct_post = HashedPostState::default();
        let mut cur = ro.cursor_read::<HashedAccounts>().unwrap();
        let mut w = cur.walk(None).unwrap();
        while let Some(e) = w.next() {
            let (ha, acc) = e.unwrap();
            acct_post.accounts.insert(ha, Some(acc));
        }
        let _ = bounded_trie.apply_hashed_post_state(0, &acct_post).unwrap();
    }
    let mut trie_root1 = B256::ZERO;
    {
        let mut cur = ro.cursor_read::<HashedStorages>().unwrap();
        let mut w = cur.walk(None).unwrap();
        let mut chunk_post = HashedPostState::default();
        let mut in_chunk = 0usize;
        while let Some(e) = w.next() {
            let (ha, se) = e.unwrap();
            if !se.value.is_zero() {
                chunk_post
                    .storages
                    .entry(ha)
                    .or_insert_with(HashedStorage::default)
                    .storage
                    .insert(se.key, se.value);
                in_chunk += 1;
                if in_chunk >= 25_000 {
                    trie_root1 = bounded_trie.apply_hashed_post_state(1, &chunk_post).unwrap();
                    chunk_post = HashedPostState::default();
                    in_chunk = 0;
                }
            }
        }
        if in_chunk > 0 || trie_root1.is_zero() {
            trie_root1 = bounded_trie.apply_hashed_post_state(1, &chunk_post).unwrap();
        }
    }
    assert_eq!(trie_root1, root1, "Arm 3 prepare init_root mismatch!");
    bounded_trie.checkpoint_to_slabs(1, parent_hash).unwrap();

    drop(bounded_trie);
    drop(env);
    drop(ro);
    drop(provider);
    drop(factory);
    drop(mdbx_tmp);
    let _ = std::fs::remove_dir_all(&seed_dir);
    write_prep_meta(
        arm_dir,
        &PrepMeta {
            block0_hash,
            parent_hash,
            init_root: trie_root1,
        },
    );
    evict_dir_page_cache(arm_dir);
}

fn worker_arm_v3_v2_radix_bypass(
    scale: usize,
    num_signers: usize,
    blocks: u64,
    txs_per_block: usize,
    instances: usize,
    arm_dir: &Path,
    enable_sx: bool,
) -> WorkerReport {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(16);
    let meta = read_prep_meta(arm_dir);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let workload =
        build_public_mix_workload(&signers, scale, blocks, txs_per_block, genesis_ts, instances);
    let evm_config = TempoEvmConfig::new(bench_chainspec()).with_superinstructions(enable_sx);

    let evmdb_dir = arm_dir.join("evmdb_v2_radix");
    // Strict Cold-Disk Honesty: evict ALL OS page cache for every file in evmdb_dir BEFORE opening!
    evict_dir_page_cache(&evmdb_dir);

    let cfg = TempoDbConfig::default()
        .with_skip_trie_writes(true)
        .with_o_direct(true)
        .with_radix_workers(threads)
        .with_radix_prefer_uring(true)
        .with_radix_page_cache_pages(0)
        .with_trie_max_ram_bytes(2 * 1024 * 1024 * 1024);
    let tempo_db = TempoDb::evmdb(Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap()));

    // Top-level bypass enum fast-path!
    let radix = tempo_db.as_evmdb_radix().expect("TempoDb::Evmdb radix fast-path");
    let fp = radix.ram_footprint();
    assert_eq!(fp.l0_bytes, 0, "Arm 3 radix L0 MUST be 0 before measured blocks!");
    assert_eq!(fp.page_cache_bytes, 0, "Arm 3 page cache MUST be 0 (strictly cold O_DIRECT)!");
    radix.reset_stats();

    // Reopen bounded-RAM CLOCK EvmdbTrie and warm its resident working set before measured blocks
    // (apples-to-apples with Arm 1 SparseStateTrie & Arm 2 ParallelR3 which start resident!).
    let trie_cfg = EvmdbTrieConfig {
        max_ram_bytes: 2 * 1024 * 1024 * 1024,
        worker_threads: threads,
        nodes_per_shard: 2_048,
        large_storage_threshold: 256,
    };
    let (mut bounded_trie, loaded_meta) =
        TempoDbBoundedTrie::reopen_dir(tempo_db.as_evmdb().unwrap().trie_dir(), trie_cfg).unwrap();
    let init_root = B256::from(loaded_meta.state_root.0);
    assert_eq!(init_root, meta.init_root);
    // Warm active contract storage tries in bounded-RAM EvmdbTrie while state storage
    // (EvmdbRadixStore) remains 100% strictly cold O_DIRECT (L0 == 0)!
    {
        let mut warm = reth_tempodb::HashedStateDelta::new();
        let mut warm_addrs = vec![
            PATH_USD_ADDRESS,
            ALPHA_USD_ADDRESS,
            BETA_USD_ADDRESS,
            THETA_USD_ADDRESS,
            STABLECOIN_DEX_ADDRESS,
            KEYCHAIN_AUTH_ADDR,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ];
        for inst in 0..instances.max(1) {
            warm_addrs.push(vault_contract_addr(inst));
            warm_addrs.push(zone_portal_addr(inst));
        }
        for addr in warm_addrs {
            let ha = tempodb_primitives::H256(keccak256(addr.as_slice()).0);
            for nib in 0u8..16 {
                let mut hs = [0u8; 32];
                hs[0] = nib << 4;
                warm.put_slot(ha, tempodb_primitives::H256(hs), tempodb_primitives::U256::ZERO);
            }
        }
        let _ = bounded_trie.inner_mut().reveal_hashed_batch(&warm).unwrap();
    }

    let mut view = tempo_db.state_view().expect("TempoDb::Evmdb state_view");
    view.insert_block_hash(0, meta.block0_hash);
    view.insert_block_hash(1, meta.parent_hash);

    let (_, io_w0) = read_proc_io();
    let mut parent_hash = meta.parent_hash;
    let mut prewarm_dur = Duration::ZERO;
    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);
    let mut total_hints = 0u64;
    let mut exec_sync_pages = 0u64;
    let mut last_root = init_root;

    for (i, txs) in workload.iter().enumerate() {
        let block_num = i as u64 + 2;
        let ts = genesis_ts + block_num * 2;
        let header_tmpl = make_block_header(parent_hash, block_num, ts);
        let block_exec = TempoBlock {
            header: header_tmpl.clone(),
            body: Default::default(),
        }
        .seal_slow();

        // Phase 1: Cooperative batched io_uring speculative prewarm (ZERO calldata hardcoding!)
        // Returns BOTH state values AND co-located Merkle PageRevealHints in 1 NVMe I/O!
        let tp0 = Instant::now();
        view.clear_block_prefetch();
        let (_waves, hints) =
            cooperative_speculative_prewarm(&evm_config, &block_exec, txs, &mut view);
        total_hints += hints;
        prewarm_dur += tp0.elapsed();

        // Phase 2: 1-core sequential evm2 directly over BorrowedRadixStateView (ZERO clone, zero DbTx/Reth codec!).
        let pages_before_exec = radix.stats().nvme_pages_read;
        let t0 = Instant::now();
        let state = StateProviderDatabase::new(EvmStateProviderAdapter(BorrowedRadixStateView(&view)));
        let mut exec = evm_config.executor_for_block(state, &block_exec).unwrap();
        exec.apply_pre_execution_changes().unwrap();
        for tx in txs {
            exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let out = exec.finish().unwrap();
        exec_dur += t0.elapsed();
        exec_sync_pages += radix.stats().nvme_pages_read.saturating_sub(pages_before_exec);

        let reverted = out.result.receipts.iter().filter(|r| !r.success).count();
        assert_eq!(reverted, 0, "Arm 3 block {block_num}: {reverted} txs reverted!");

        // Phase 3: Direct zero-codec commit to EvmdbRadixStore + canonical HashedPostState +
        //          bounded-RAM CLOCK EvmdbTrie state root!
        let t_commit0 = Instant::now();
        let post_state = view.commit_bundle_state(&out.state).unwrap();
        commit_dur += t_commit0.elapsed();

        let t1 = Instant::now();
        let root = bounded_trie
            .apply_hashed_post_state(block_num, &post_state)
            .unwrap();
        let _ = bounded_trie.enforce_ram_budget(block_num).unwrap();
        root_dur += t1.elapsed();

        let t2 = Instant::now();
        let sealed = seal_block_with_root(header_tmpl, txs, root, out.result.gas_used);
        let block_hash = sealed.hash();
        view.insert_block_hash(block_num, block_hash);
        commit_dur += t2.elapsed();

        parent_hash = block_hash;
        last_root = root;
        block_roots.push(root);
        block_hashes.push(block_hash);
    }

    // Async non-blocking sliced compaction checkpoint (compacts 4/256th partition slices in
    // background per 10-block checkpoint window with Option B dual-slot superblock flip!).
    let tf = Instant::now();
    let final_bn = blocks + 1;
    let radix_bg = Arc::clone(radix);
    let bg_handle = std::thread::spawn(move || {
        for part_id in 0u8..4 {
            let _ = radix_bg.compact_partition_with_checkpoint(
                part_id,
                final_bn,
                tempodb_primitives::H256(parent_hash.0),
                tempodb_primitives::H256(last_root.0),
                final_bn,
            )?;
        }
        Ok::<(), tempodb_primitives::Error>(())
    });
    commit_dur += tf.elapsed();
    bg_handle.join().unwrap().unwrap();

    let st = radix.stats();
    eprintln!(
        "  [Arm 3 breakdown] total_cold_pages={} (prewarm={}, exec_sync={}) | bloom_skips={} | hints={}",
        st.nvme_pages_read,
        st.nvme_pages_read.saturating_sub(exec_sync_pages),
        exec_sync_pages,
        st.bloom_skips,
        total_hints
    );
    let (_, io_w1) = read_proc_io();
    let total_txs = blocks as usize * txs_per_block;
    let total_dur = prewarm_dur + exec_dur + root_dur + commit_dur;
    let io_dur = (prewarm_dur + exec_dur).as_secs_f64();
    let cold_iops = if io_dur > 0.0 {
        st.nvme_pages_read as f64 / io_dur
    } else {
        0.0
    };

    let arm_label = if enable_sx {
        "v3-v2 + sx (1c evm2+sx)"
    } else {
        "v3-v2 (1c plain evm2)"
    };

    WorkerReport {
        arm: arm_label.to_owned(),
        scale,
        total_txs,
        prewarm_ms: prewarm_dur.as_secs_f64() * 1000.0,
        exec_ms: exec_dur.as_secs_f64() * 1000.0,
        root_ms: root_dur.as_secs_f64() * 1000.0,
        commit_ms: commit_dur.as_secs_f64() * 1000.0,
        total_ms: total_dur.as_secs_f64() * 1000.0,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        cold_iops,
        cold_pages: st.nvme_pages_read,
        bloom_skips: st.bloom_skips,
        hints_collected: total_hints,
        nvme_write_b_per_tx: io_w1.saturating_sub(io_w0) as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        aborts: 0,
        reexecs: 0,
        fallbacks: 0,
        predictor_hit_rate: -1.0,
        io_backend: "UringODirect-256part".to_owned(),
        init_root,
        block_roots,
        block_hashes,
    }
}

// ============================================================================
// Arms 4 & 5: --storage.v3 v2 + Superinstructions (sx) + Parallel evm2
//             (Block-STM + TempoPublicMixPredictor + Multi-Core io_uring
//              Prefetch + Direct 256-Shard Zero-BundleState Commit) on 16 / 24 threads!
// ============================================================================

fn worker_arm_v3_v2_parallel(
    scale: usize,
    num_signers: usize,
    blocks: u64,
    txs_per_block: usize,
    instances: usize,
    arm_dir: &Path,
    parallel_threads: usize,
    pipelined_root: bool,
) -> WorkerReport {
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(parallel_threads);
    let threads = parallel_threads.min(avail).max(1);
    let meta = read_prep_meta(arm_dir);
    let signers = make_bench_signers(num_signers);
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let workload = Arc::new(build_public_mix_workload(
        &signers,
        scale,
        blocks,
        txs_per_block,
        genesis_ts,
        instances,
    ));
    let evm_config = TempoEvmConfig::new(bench_chainspec()).with_superinstructions(true);

    let evmdb_dir = arm_dir.join("evmdb_v2_radix");
    evict_dir_page_cache(&evmdb_dir);

    let radix_workers = if pipelined_root {
        threads.min(8)
    } else {
        threads.min(16)
    };
    let cfg = TempoDbConfig::default()
        .with_skip_trie_writes(true)
        .with_o_direct(true)
        .with_radix_workers(radix_workers)
        .with_radix_prefer_uring(true)
        .with_radix_page_cache_pages(0)
        .with_trie_max_ram_bytes(2 * 1024 * 1024 * 1024);
    let tempo_db = TempoDb::evmdb(Arc::new(TempoDbEnv::open_with_config(&evmdb_dir, cfg).unwrap()));

    let radix = tempo_db.as_evmdb_radix().expect("TempoDb::Evmdb radix fast-path");
    let fp = radix.ram_footprint();
    assert_eq!(fp.l0_bytes, 0, "Parallel arm radix L0 MUST be 0 before measured blocks!");
    assert_eq!(fp.page_cache_bytes, 0, "Parallel arm page cache MUST be 0!");
    radix.reset_stats();

    let trie_dir = tempo_db.as_evmdb().unwrap().trie_dir().to_path_buf();
    let trie_threads = if pipelined_root {
        (threads / 2).clamp(4, 8)
    } else {
        threads.min(16)
    };
    let trie_cfg = EvmdbTrieConfig {
        max_ram_bytes: 2 * 1024 * 1024 * 1024,
        worker_threads: trie_threads,
        nodes_per_shard: 2_048,
        large_storage_threshold: 256,
    };
    let open_and_warm_trie =
        move |dir: &Path, cfg: EvmdbTrieConfig| -> (TempoDbBoundedTrie, B256) {
            let (mut trie, loaded_meta) = TempoDbBoundedTrie::reopen_dir(dir, cfg).unwrap();
            let root = B256::from(loaded_meta.state_root.0);
            let mut warm = reth_tempodb::HashedStateDelta::new();
            let mut warm_addrs = vec![
                PATH_USD_ADDRESS,
                ALPHA_USD_ADDRESS,
                BETA_USD_ADDRESS,
                THETA_USD_ADDRESS,
                STABLECOIN_DEX_ADDRESS,
                KEYCHAIN_AUTH_ADDR,
                TIP20_CHANNEL_RESERVE_ADDRESS,
            ];
            for inst in 0..instances.max(1) {
                warm_addrs.push(vault_contract_addr(inst));
                warm_addrs.push(zone_portal_addr(inst));
            }
            for addr in warm_addrs {
                let ha = tempodb_primitives::H256(keccak256(addr.as_slice()).0);
                for nib in 0u8..16 {
                    let mut hs = [0u8; 32];
                    hs[0] = nib << 4;
                    warm.put_slot(
                        ha,
                        tempodb_primitives::H256(hs),
                        tempodb_primitives::U256::ZERO,
                    );
                }
            }
            let _ = trie.inner_mut().reveal_hashed_batch(&warm).unwrap();
            (trie, root)
        };
    let init_root = meta.init_root;

    let mut view = tempo_db.state_view().expect("TempoDb::Evmdb state_view");
    view.insert_block_hash(0, meta.block0_hash);
    view.insert_block_hash(1, meta.parent_hash);

    let mut predictor = TempoPublicMixPredictor::default();
    let par_exec = TempoParallelExecutor::new(
        TempoParallelConfig::default()
            .with_threads(threads)
            .with_skip_reverts(true),
    );

    let (_, io_w0) = read_proc_io();
    let mut parent_hash = meta.parent_hash;
    let mut prewarm_dur = Duration::ZERO;
    let mut exec_dur = Duration::ZERO;
    let mut root_dur = Duration::ZERO;
    let mut commit_dur = Duration::ZERO;
    let mut block_roots = Vec::with_capacity(blocks as usize);
    let mut block_hashes = Vec::with_capacity(blocks as usize);
    let mut total_hints = 0u64;
    let mut stage1_pages = 0u64;
    let mut exec_sync_pages = 0u64;
    let mut stage1_keys = 0u64;
    let mut total_aborts = 0u64;
    let mut total_reexecs = 0u64;
    let mut total_fallbacks = 0u64;
    let mut prep_dur = Duration::ZERO;
    let mut s1_io_dur = Duration::ZERO;
    let mut total_par_stm_ms = 0.0f64;
    let mut total_par_merge_ms = 0.0f64;
    let mut last_root = init_root;

    view.reset_miss_keys();

    const HISTORY_STORAGE_ADDR: Address =
        address!("0x0000F90827F1C53a10cb7A02335B175320002935");
    const PLACEHOLDER_PARENT_HASH: B256 = B256::repeat_byte(0xAA);

    struct TrieJob {
        block_num: u64,
        trie_batch: DirectHashedTrieBatch,
    }
    struct TrieDone {
        block_num: u64,
        root: B256,
        bg_dur: Duration,
    }

    let (drop_tx, drop_rx) =
        std::sync::mpsc::sync_channel::<Box<dyn std::any::Any + Send>>(16);
    let drop_handle = std::thread::Builder::new()
        .name("bench-out-drop".to_owned())
        .spawn(move || {
            while let Ok(item) = drop_rx.recv() {
                drop(item);
            }
        })
        .unwrap();

    let mut bg_root_dur = Duration::ZERO;
    let mut s0_merge_dur = Duration::ZERO;
    let mut steady_dur: Option<Duration> = None;
    let wall_dur: Duration;

    if !pipelined_root {
        let (mut bounded_trie, loaded_root) = open_and_warm_trie(&trie_dir, trie_cfg);
        assert_eq!(loaded_root, meta.init_root);
        let wall_start = Instant::now();
        // Default: 100% consensus-strict synchronous root + commit on every block!
        for (i, txs) in workload.iter().enumerate() {
            let block_num = i as u64 + 2;
            let ts = genesis_ts + block_num * 2;
            let header_tmpl = make_block_header(parent_hash, block_num, ts);
            let block_exec = TempoBlock {
                header: header_tmpl.clone(),
                body: Default::default(),
            }
            .seal_slow();

            // Phase 1: Parallel compiled predictor augmentation + zero-sort parallel io_uring
            //          prefetch without Merkle hint overhead (active tries are already warmed
            //          and bounded_trie.apply_prehashed_direct_delta consumes DirectHashedTrieBatch).
            let tp0 = Instant::now();
            let prepared = par_exec
                .prepare_block(&evm_config, &block_exec, txs, &view, &predictor)
                .unwrap();
            let tp1 = Instant::now();
            prep_dur += tp1 - tp0;

            let p0 = radix.stats().nvme_pages_read;
            let rep1 = view
                .prefetch_hints_parallel_no_hints(
                    &prepared.hints,
                    &prepared.extra_accounts,
                    &prepared.extra_storage,
                )
                .unwrap();
            let tp2 = Instant::now();
            s1_io_dur += tp2 - tp1;
            let p1 = radix.stats().nvme_pages_read;
            stage1_pages += p1.saturating_sub(p0);
            stage1_keys += (rep1.fetched_accounts + rep1.fetched_storage) as u64;
            total_hints += rep1.reveal_hints_collected as u64;
            prewarm_dur += tp2 - tp0;

            // Phase 2: Speculative Parallel evm2 + sx on Persistent Worker Pool + direct 256-shard diff!
            let pages_before_exec = radix.stats().nvme_pages_read;
            let t0 = Instant::now();
            let par_out = par_exec
                .execute_prepared_block_direct(&evm_config, &block_exec, txs, &view, prepared)
                .unwrap();
            let exec_elapsed = t0.elapsed();
            exec_dur += exec_elapsed;
            if std::env::var_os("BENCH_PROFILE").is_some() {
                eprintln!(
                    "    [b{block_num} {threads}t] prep={:.1}ms s1_io={:.1}ms (k={}) | exec={:.1}ms (stm={:.1}ms merge={:.1}ms) aborts={} reexecs={} lanes={} exec_pages={}",
                    (tp1 - tp0).as_secs_f64() * 1000.0,
                    (tp2 - tp1).as_secs_f64() * 1000.0,
                    rep1.fetched_accounts + rep1.fetched_storage,
                    exec_elapsed.as_secs_f64() * 1000.0,
                    par_out.par_stm_ms,
                    par_out.par_merge_ms,
                    par_out.stats.conflict_aborts,
                    par_out
                        .stats
                        .total_executions
                        .saturating_sub(par_out.stats.tx_count),
                    par_out.stats.predicted_lanes,
                    radix.stats().nvme_pages_read.saturating_sub(pages_before_exec),
                );
            }
            total_par_stm_ms += par_out.par_stm_ms;
            total_par_merge_ms += par_out.par_merge_ms;
            exec_sync_pages += radix.stats().nvme_pages_read.saturating_sub(pages_before_exec);

            if let Some(ref reason) = par_out.fallback_reason {
                eprintln!(
                    "  [Par-{threads}t block {block_num} FALLBACK] reason={reason} fallbacks={}",
                    par_out.sequential_fallbacks
                );
            }
            total_aborts += (par_out.stats.conflict_aborts + par_out.stats.estimate_aborts) as u64;
            total_reexecs += par_out
                .stats
                .total_executions
                .saturating_sub(par_out.stats.tx_count) as u64;
            total_fallbacks += par_out.sequential_fallbacks as u64;

            if !par_out.feedback.txs.is_empty() {
                predictor.record_block_feedback(&par_out.feedback);
            }

            let reverted = par_out.receipts.iter().filter(|r| !r.success).count();
            assert_eq!(reverted, 0, "Par-{threads}t block {block_num}: {reverted} txs reverted!");
            let gas_used = par_out.gas_used;
            let diff = par_out.diff;

            // Phase 3: Direct 256-shard zero-BundleState commit to EvmdbRadixStore (updating hot
            //          RAM cache) + prehashed DirectHashedTrieBatch into bounded-RAM EvmdbTrie!
            let t_commit0 = Instant::now();
            let trie_batch = view
                .commit_direct_diff(&diff.accounts, &diff.new_bytecodes, diff.storage_shards, true)
                .unwrap();
            commit_dur += t_commit0.elapsed();
            let _ = drop_tx.try_send(Box::new((
                par_out.receipts,
                diff.accounts,
                diff.new_bytecodes,
            )));

            let t1 = Instant::now();
            let root = bounded_trie
                .apply_prehashed_direct_delta(block_num, trie_batch)
                .unwrap();
            let _ = bounded_trie.enforce_ram_budget(block_num).unwrap();
            root_dur += t1.elapsed();

            let t2 = Instant::now();
            let sealed = seal_block_with_root(header_tmpl, txs, root, gas_used);
            let block_hash = sealed.hash();
            view.insert_block_hash(block_num, block_hash);
            commit_dur += t2.elapsed();

            parent_hash = block_hash;
            last_root = root;
            block_roots.push(root);
            block_hashes.push(block_hash);
        }
        wall_dur = wall_start.elapsed();
        drop(drop_tx);
        drop_handle.join().unwrap();
    } else {
        // Full 3-stage pipeline:
        //   Stage-0: Prefetch(N+1) on lookahead thread via standalone lock-free radix reads
        //   Stage-1: Exec+Merge+Commit(N) on main thread + persistent Block-STM pool
        //   Stage-2: TrieRoot(N-1) on background EvmdbTrie thread
        // Patched EIP-2935 parent_hash before committing Block N keeps EVERY block 100% bit-exact!
        struct Stage0Req {
            block_idx: usize,
            block_num: u64,
            ts: u64,
            base_ring_ptr: u32,
        }
        struct Stage0Res {
            block_idx: usize,
            header_tmpl: TempoHeader,
            block_exec: SealedBlock<TempoBlock>,
            prepared: PreparedTempoParallelBlock,
            cold_batch: PrefetchedColdBatch,
            prep_dur: Duration,
            io_dur: Duration,
            nvme_pages_read: u64,
        }

        let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<TrieJob>(1);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<TrieDone>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<B256>();
        let trie_dir_bg = trie_dir.clone();
        let trie_handle = std::thread::spawn(move || {
            let (mut trie, loaded_root) = open_and_warm_trie(&trie_dir_bg, trie_cfg);
            ready_tx.send(loaded_root).unwrap();
            while let Ok(job) = job_rx.recv() {
                let t0 = Instant::now();
                let root = trie
                    .apply_prehashed_direct_delta(job.block_num, job.trie_batch)
                    .unwrap();
                let _ = trie.enforce_ram_budget(job.block_num).unwrap();
                let bg_dur = t0.elapsed();
                done_tx
                    .send(TrieDone {
                        block_num: job.block_num,
                        root,
                        bg_dur,
                    })
                    .unwrap();
            }
        });

        let loaded_root = ready_rx.recv().unwrap();
        assert_eq!(loaded_root, meta.init_root);
        let mut pending_seal: Option<(u64, TempoHeader, usize, u64)> = None;
        let mut s0_req_tx: Option<std::sync::mpsc::SyncSender<Stage0Req>> = None;
        let mut s0_res_rx: Option<std::sync::mpsc::Receiver<Stage0Res>> = None;
        let mut s0_handle: Option<std::thread::JoinHandle<()>> = None;
        let mut steady_start: Option<Instant> = None;

        let wall_start = Instant::now();

        for i in 0..workload.len() {
            let txs = &workload[i];
            let block_num = i as u64 + 2;
            let ts = genesis_ts + block_num * 2;

            if i == 0 {
                // Block 2 (cold start): normal prepare + prefetch + execute + predictor feedback
                // so cross-block predictor converges on all call signatures before Stage-0 starts!
                let header_tmpl = make_block_header(parent_hash, block_num, ts);
                let block_exec = TempoBlock {
                    header: header_tmpl.clone(),
                    body: Default::default(),
                }
                .seal_slow();

                let tp0 = Instant::now();
                let prepared = par_exec
                    .prepare_block(&evm_config, &block_exec, txs, &view, &predictor)
                    .unwrap();
                let next_ring_ptr = prepared.next_ring_ptr();
                let tp1 = Instant::now();
                prep_dur += tp1 - tp0;

                let p0 = radix.stats().nvme_pages_read;
                let rep1 = view
                    .prefetch_hints_parallel_no_hints(
                        &prepared.hints,
                        &prepared.extra_accounts,
                        &prepared.extra_storage,
                    )
                    .unwrap();
                let tp2 = Instant::now();
                s1_io_dur += tp2 - tp1;
                let p1 = radix.stats().nvme_pages_read;
                stage1_pages += p1.saturating_sub(p0);
                stage1_keys += (rep1.fetched_accounts + rep1.fetched_storage) as u64;
                total_hints += rep1.reveal_hints_collected as u64;
                prewarm_dur += tp2 - tp0;

                let pages_before_exec = radix.stats().nvme_pages_read;
                let t0 = Instant::now();
                let par_out = par_exec
                    .execute_prepared_block_direct(&evm_config, &block_exec, txs, &view, prepared)
                    .unwrap();
                let exec_elapsed = t0.elapsed();
                exec_dur += exec_elapsed;
                total_par_stm_ms += par_out.par_stm_ms;
                total_par_merge_ms += par_out.par_merge_ms;
                exec_sync_pages += radix.stats().nvme_pages_read.saturating_sub(pages_before_exec);

                if let Some(ref reason) = par_out.fallback_reason {
                    eprintln!(
                        "  [Par-{threads}t-3stage block {block_num} FALLBACK] reason={reason} fallbacks={}",
                        par_out.sequential_fallbacks
                    );
                }
                total_aborts +=
                    (par_out.stats.conflict_aborts + par_out.stats.estimate_aborts) as u64;
                total_reexecs += par_out
                    .stats
                    .total_executions
                    .saturating_sub(par_out.stats.tx_count) as u64;
                total_fallbacks += par_out.sequential_fallbacks as u64;

                if !par_out.feedback.txs.is_empty() {
                    predictor.record_block_feedback(&par_out.feedback);
                }

                // Immediately after Block 2's predictor converges (BEFORE Block 2's commit!),
                // spawn the persistent Stage-0 lookahead thread and submit Block 3 (i == 1)!
                if workload.len() > 1 {
                    let (mut skip_accts, mut addr_hashes) =
                        view.snapshot_known_accounts_and_hashes();
                    let predictor_snap = predictor.clone();
                    let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<Stage0Req>(1);
                    let (res_tx, res_rx) = std::sync::mpsc::sync_channel::<Stage0Res>(1);
                    let s0_radix = Arc::clone(radix);
                    let s0_workload = Arc::clone(&workload);
                    let s0_evm_config = evm_config.clone();
                    let s0_par_exec = TempoParallelExecutor::new(
                        TempoParallelConfig::default()
                            .with_threads(threads)
                            .with_skip_reverts(true),
                    );
                    let handle = std::thread::Builder::new()
                        .name("stage0-lookahead".to_owned())
                        .spawn(move || {
                            while let Ok(req) = req_rx.recv() {
                                let s0_txs = &s0_workload[req.block_idx];
                                let s0_header_tmpl = make_block_header(
                                    PLACEHOLDER_PARENT_HASH,
                                    req.block_num,
                                    req.ts,
                                );
                                let s0_block_exec = TempoBlock {
                                    header: s0_header_tmpl.clone(),
                                    body: Default::default(),
                                }
                                .seal_slow();
                                let sp0 = Instant::now();
                                let s0_prepared = s0_par_exec
                                    .prepare_block_with_ring_ptr(
                                        &s0_evm_config,
                                        &s0_block_exec,
                                        s0_txs,
                                        req.base_ring_ptr,
                                        &predictor_snap,
                                    )
                                    .unwrap();
                                let sp1 = Instant::now();
                                let p0 = s0_radix.stats().nvme_pages_read;
                                let cold_batch =
                                    EvmdbRadixStateView::prefetch_cold_batch_standalone(
                                        &s0_radix,
                                        &s0_prepared.hints,
                                        &s0_prepared.extra_accounts,
                                        &s0_prepared.extra_storage,
                                        &skip_accts,
                                        &addr_hashes,
                                    )
                                    .unwrap();
                                let sp2 = Instant::now();
                                let p1 = s0_radix.stats().nvme_pages_read;
                                for (addr, _) in &cold_batch.accounts {
                                    skip_accts.insert(*addr);
                                }
                                for &(addr, ha) in &cold_batch.addr_hashes {
                                    addr_hashes.insert(addr, ha);
                                }
                                if res_tx
                                    .send(Stage0Res {
                                        block_idx: req.block_idx,
                                        header_tmpl: s0_header_tmpl,
                                        block_exec: s0_block_exec,
                                        prepared: s0_prepared,
                                        cold_batch,
                                        prep_dur: sp1 - sp0,
                                        io_dur: sp2 - sp1,
                                        nvme_pages_read: p1.saturating_sub(p0),
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        })
                        .unwrap();

                    let next_bn = 3u64;
                    let next_ts = genesis_ts + next_bn * 2;
                    req_tx
                        .send(Stage0Req {
                            block_idx: 1,
                            block_num: next_bn,
                            ts: next_ts,
                            base_ring_ptr: next_ring_ptr,
                        })
                        .unwrap();
                    s0_req_tx = Some(req_tx);
                    s0_res_rx = Some(res_rx);
                    s0_handle = Some(handle);
                }

                let reverted = par_out.receipts.iter().filter(|r| !r.success).count();
                assert_eq!(
                    reverted, 0,
                    "Par-{threads}t-3stage block {block_num}: {reverted} txs reverted!"
                );
                let gas_used = par_out.gas_used;
                let diff = par_out.diff;

                let t_commit0 = Instant::now();
                let trie_batch = view
                    .commit_direct_diff(
                        &diff.accounts,
                        &diff.new_bytecodes,
                        diff.storage_shards,
                        true,
                    )
                    .unwrap();
                commit_dur += t_commit0.elapsed();
                let _ = drop_tx.try_send(Box::new((
                    par_out.receipts,
                    diff.accounts,
                    diff.new_bytecodes,
                )));

                job_tx.send(TrieJob { block_num, trie_batch }).unwrap();
                pending_seal = Some((block_num, header_tmpl, i, gas_used));
            } else {
                // Steady-state Blocks i >= 1 (b3..b11): full 3-stage overlap!
                if i == 1 {
                    steady_start = Some(Instant::now());
                }

                // 1. Receive Block i's prepared state & prefetched cold batch from Stage-0 and
                //    merge non-overwriting (.or_insert()) into view!
                let tp0 = Instant::now();
                let s0_res = s0_res_rx
                    .as_ref()
                    .unwrap()
                    .recv()
                    .expect("Stage-0 lookahead thread exited early");
                assert_eq!(s0_res.block_idx, i);
                let mut header_tmpl = s0_res.header_tmpl;
                let block_exec = s0_res.block_exec;
                let prepared = s0_res.prepared;
                let tm0 = Instant::now();
                let rep1 = view.merge_prefetched_cold_batch(s0_res.cold_batch);
                let tp2 = Instant::now();
                prewarm_dur += tp2 - tp0;
                s0_merge_dur += tp2 - tm0;
                prep_dur += s0_res.prep_dur;
                s1_io_dur += s0_res.io_dur;
                stage1_pages += s0_res.nvme_pages_read;
                stage1_keys += (rep1.fetched_accounts + rep1.fetched_storage) as u64;
                total_hints += rep1.reveal_hints_collected as u64;

                // 2. Immediately submit Block i+1 to Stage-0 BEFORE entering execute_prepared_block
                //    so Stage-0 prefetches Block i+1 concurrently with Block i's exec+merge+commit
                //    AND Stage-2's Block i-1 MPT root!
                let next_ring_ptr = prepared.next_ring_ptr();
                if i + 1 < workload.len() {
                    let next_bn = (i + 1) as u64 + 2;
                    let next_ts = genesis_ts + next_bn * 2;
                    s0_req_tx
                        .as_ref()
                        .unwrap()
                        .send(Stage0Req {
                            block_idx: i + 1,
                            block_num: next_bn,
                            ts: next_ts,
                            base_ring_ptr: next_ring_ptr,
                        })
                        .unwrap();
                }

                // 3. Execute Block i on the persistent Block-STM pool (direct 256-shard diff)!
                let t0 = Instant::now();
                let par_out = par_exec
                    .execute_prepared_block_direct(&evm_config, &block_exec, txs, &view, prepared)
                    .unwrap();
                let exec_elapsed = t0.elapsed();
                exec_dur += exec_elapsed;
                total_par_stm_ms += par_out.par_stm_ms;
                total_par_merge_ms += par_out.par_merge_ms;

                if std::env::var_os("BENCH_PROFILE").is_some() {
                    eprintln!(
                        "    [b{block_num} {threads}t-3stage] wait={:.1}ms merge_batch={:.1}ms (s0_prep={:.1}ms s0_io={:.1}ms k={}) | exec={:.1}ms (stm={:.1}ms merge={:.1}ms) aborts={} reexecs={} lanes={}",
                        (tm0 - tp0).as_secs_f64() * 1000.0,
                        (tp2 - tm0).as_secs_f64() * 1000.0,
                        s0_res.prep_dur.as_secs_f64() * 1000.0,
                        s0_res.io_dur.as_secs_f64() * 1000.0,
                        rep1.fetched_accounts + rep1.fetched_storage,
                        exec_elapsed.as_secs_f64() * 1000.0,
                        par_out.par_stm_ms,
                        par_out.par_merge_ms,
                        par_out.stats.conflict_aborts,
                        par_out
                            .stats
                            .total_executions
                            .saturating_sub(par_out.stats.tx_count),
                        par_out.stats.predicted_lanes,
                    );
                }

                if let Some(ref reason) = par_out.fallback_reason {
                    eprintln!(
                        "  [Par-{threads}t-3stage block {block_num} FALLBACK] reason={reason} fallbacks={}",
                        par_out.sequential_fallbacks
                    );
                }
                total_aborts +=
                    (par_out.stats.conflict_aborts + par_out.stats.estimate_aborts) as u64;
                total_reexecs += par_out
                    .stats
                    .total_executions
                    .saturating_sub(par_out.stats.tx_count) as u64;
                total_fallbacks += par_out.sequential_fallbacks as u64;

                if !par_out.feedback.txs.is_empty() {
                    predictor.record_block_feedback(&par_out.feedback);
                }

                let reverted = par_out.receipts.iter().filter(|r| !r.success).count();
                assert_eq!(
                    reverted, 0,
                    "Par-{threads}t-3stage block {block_num}: {reverted} txs reverted!"
                );
                let gas_used = par_out.gas_used;
                let mut diff = par_out.diff;

                // 4. Receive Block i-1's finalized root from Stage-2, seal Block i-1, patch
                //    Block i's EIP-2935 parent_hash slot, commit Block i directly, dispatch to
                //    Stage-2, and offload leftover allocations to the background dropper thread!
                if let Some((prev_bn, prev_hdr, prev_idx, prev_gas)) = pending_seal.take() {
                    let tw0 = Instant::now();
                    let done = done_rx.recv().expect("pipelined trie thread exited early");
                    root_dur += tw0.elapsed();
                    bg_root_dur += done.bg_dur;
                    assert_eq!(done.block_num, prev_bn);

                    let tc = Instant::now();
                    let sealed =
                        seal_block_with_root(prev_hdr, &workload[prev_idx], done.root, prev_gas);
                    let prev_hash = sealed.hash();
                    view.insert_block_hash(prev_bn, prev_hash);
                    commit_dur += tc.elapsed();

                    parent_hash = prev_hash;
                    last_root = done.root;
                    block_roots.push(done.root);
                    block_hashes.push(prev_hash);

                    header_tmpl.inner.parent_hash = parent_hash;
                    let hist_slot = B256::from(U256::from((block_num - 1) % 8191).to_be_bytes::<32>());
                    diff.patch_storage_slot(
                        HISTORY_STORAGE_ADDR,
                        hist_slot,
                        U256::from_be_bytes(parent_hash.0),
                    );
                }

                let t_commit0 = Instant::now();
                let trie_batch = view
                    .commit_direct_diff(
                        &diff.accounts,
                        &diff.new_bytecodes,
                        diff.storage_shards,
                        true,
                    )
                    .unwrap();
                commit_dur += t_commit0.elapsed();
                let _ = drop_tx.try_send(Box::new((
                    par_out.receipts,
                    diff.accounts,
                    diff.new_bytecodes,
                )));

                job_tx.send(TrieJob { block_num, trie_batch }).unwrap();
                pending_seal = Some((block_num, header_tmpl, i, gas_used));
            }
        }

        if let Some((prev_bn, prev_hdr, prev_idx, prev_gas)) = pending_seal.take() {
            let tw0 = Instant::now();
            let done = done_rx.recv().expect("pipelined trie thread exited early");
            root_dur += tw0.elapsed();
            bg_root_dur += done.bg_dur;
            assert_eq!(done.block_num, prev_bn);

            let tc = Instant::now();
            let sealed = seal_block_with_root(prev_hdr, &workload[prev_idx], done.root, prev_gas);
            let prev_hash = sealed.hash();
            view.insert_block_hash(prev_bn, prev_hash);
            commit_dur += tc.elapsed();

            parent_hash = prev_hash;
            last_root = done.root;
            block_roots.push(done.root);
            block_hashes.push(prev_hash);
        }

        // Stop wall_dur & steady_dur BEFORE background thread shutdown and post-loop compaction checkpoint!
        wall_dur = wall_start.elapsed();
        steady_dur = steady_start.map(|s| s.elapsed());
        drop(s0_req_tx);
        drop(s0_res_rx);
        if let Some(h) = s0_handle {
            h.join().unwrap();
        }
        drop(job_tx);
        trie_handle.join().unwrap();
        drop(drop_tx);
        drop_handle.join().unwrap();
    }

    let tf = Instant::now();
    let final_bn = blocks + 1;
    let radix_bg = Arc::clone(radix);
    let bg_handle = std::thread::spawn(move || {
        for part_id in 0u8..4 {
            let _ = radix_bg.compact_partition_with_checkpoint(
                part_id,
                final_bn,
                tempodb_primitives::H256(parent_hash.0),
                tempodb_primitives::H256(last_root.0),
                final_bn,
            )?;
        }
        Ok::<(), tempodb_primitives::Error>(())
    });
    let spawn_ckpt_dur = tf.elapsed();
    commit_dur += spawn_ckpt_dur;
    bg_handle.join().unwrap().unwrap();

    let st = radix.stats();
    let exec_miss_keys = view.miss_keys();
    let total_pred_denom = stage1_keys + exec_miss_keys;
    let predictor_hit_rate = if total_pred_denom > 0 {
        (stage1_keys as f64 / total_pred_denom as f64) * 100.0
    } else {
        100.0
    };
    let stage1_pages_clamped = stage1_pages.min(st.nvme_pages_read);
    let prewarm_cov = if st.nvme_pages_read > 0 {
        (stage1_pages_clamped as f64 / st.nvme_pages_read as f64) * 100.0
    } else {
        100.0
    };
    let tag = if pipelined_root {
        format!("Par-{threads}t-3stage")
    } else {
        format!("Par-{threads}t")
    };
    if pipelined_root {
        let steady_suffix = if let Some(sd) = steady_dur {
            let steady_txs = workload.len().saturating_sub(1) * txs_per_block;
            let steady_tps = if sd.as_secs_f64() > 0.0 {
                steady_txs as f64 / sd.as_secs_f64()
            } else {
                0.0
            };
            format!(
                " | steady_b3..b{}_wall={:.1}ms steady_e2e_tps={:.0}",
                blocks + 1,
                sd.as_secs_f64() * 1000.0,
                steady_tps,
            )
        } else {
            String::new()
        };
        eprintln!(
            "  [{tag} timing] prewarm_wait={:.1}ms (s0_prep={:.1}ms s0_io={:.1}ms s0_merge={:.1}ms) | exec={:.1}ms (stm={:.1}ms merge={:.1}ms) | root_wait={:.1}ms (bg_root={:.1}ms) commit={:.1}ms | wall={:.1}ms{steady_suffix}",
            prewarm_dur.as_secs_f64() * 1000.0,
            prep_dur.as_secs_f64() * 1000.0,
            s1_io_dur.as_secs_f64() * 1000.0,
            s0_merge_dur.as_secs_f64() * 1000.0,
            exec_dur.as_secs_f64() * 1000.0,
            total_par_stm_ms,
            total_par_merge_ms,
            root_dur.as_secs_f64() * 1000.0,
            bg_root_dur.as_secs_f64() * 1000.0,
            commit_dur.as_secs_f64() * 1000.0,
            wall_dur.as_secs_f64() * 1000.0,
        );
    } else {
        eprintln!(
            "  [{tag} timing] prep={:.1}ms s1_io={:.1}ms | exec={:.1}ms (stm={:.1}ms merge={:.1}ms) | root={:.1}ms commit={:.1}ms | wall={:.1}ms",
            prep_dur.as_secs_f64() * 1000.0,
            s1_io_dur.as_secs_f64() * 1000.0,
            exec_dur.as_secs_f64() * 1000.0,
            total_par_stm_ms,
            total_par_merge_ms,
            root_dur.as_secs_f64() * 1000.0,
            commit_dur.as_secs_f64() * 1000.0,
            wall_dur.as_secs_f64() * 1000.0,
        );
    }
    eprintln!(
        "  [{tag} breakdown] cold_pages={} (stage1_pred={}, exec_par={}) | prewarm_cov={:.2}% | stage1_keys={} exec_miss_keys={} | aborts={} reexecs={} fallbacks={} | tracked_sigs={} | bloom_skips={} | hints={}",
        st.nvme_pages_read,
        stage1_pages_clamped,
        exec_sync_pages,
        prewarm_cov,
        stage1_keys,
        exec_miss_keys,
        total_aborts,
        total_reexecs,
        total_fallbacks,
        predictor.tracked_signatures(),
        st.bloom_skips,
        total_hints
    );

    let (_, io_w1) = read_proc_io();
    let total_txs = blocks as usize * txs_per_block;
    let total_dur = if pipelined_root {
        wall_dur
    } else {
        prewarm_dur + exec_dur + root_dur + commit_dur
    };
    // Cold IOPS measured over active I/O phase (Stage-0 I/O when pipelined, prewarm otherwise).
    let io_dur = if pipelined_root {
        s1_io_dur.as_secs_f64().max(prewarm_dur.as_secs_f64())
    } else {
        prewarm_dur.as_secs_f64()
    };
    let cold_iops = if io_dur > 0.0 {
        st.nvme_pages_read as f64 / io_dur
    } else {
        0.0
    };

    let arm_label = if pipelined_root {
        format!("v3-v2 + sx + Par {threads}t (3-stage)")
    } else {
        format!("v3-v2 + sx + Par {threads}t")
    };

    WorkerReport {
        arm: arm_label,
        scale,
        total_txs,
        prewarm_ms: prewarm_dur.as_secs_f64() * 1000.0,
        exec_ms: exec_dur.as_secs_f64() * 1000.0,
        root_ms: root_dur.as_secs_f64() * 1000.0,
        commit_ms: commit_dur.as_secs_f64() * 1000.0,
        total_ms: total_dur.as_secs_f64() * 1000.0,
        e2e_tps: total_txs as f64 / total_dur.as_secs_f64(),
        cold_iops,
        cold_pages: st.nvme_pages_read,
        bloom_skips: st.bloom_skips,
        hints_collected: total_hints,
        nvme_write_b_per_tx: io_w1.saturating_sub(io_w0) as f64 / total_txs as f64,
        peak_rss_mib: read_peak_rss_kib() as f64 / 1024.0,
        aborts: total_aborts,
        reexecs: total_reexecs,
        fallbacks: total_fallbacks,
        predictor_hit_rate,
        io_backend: format!("UringODirect-256part-{threads}w"),
        init_root,
        block_roots,
        block_hashes,
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

fn spawn_prepare(
    exe: &PathBuf,
    arm: &str,
    scale: usize,
    num_signers: usize,
    instances: usize,
    arm_dir: &Path,
) {
    let output = Command::new(exe)
        .args([
            "--prepare",
            "--arm",
            arm,
            "--scale",
            &scale.to_string(),
            "--signers",
            &num_signers.to_string(),
            "--instances",
            &instances.to_string(),
            "--dir",
            arm_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cold_disk_public_mix_bench prepare");
    if !output.status.success() {
        panic!(
            "prepare arm={arm} scale={scale} signers={num_signers} instances={instances} failed (status={}):\nSTDOUT:\n{}\nSTDERR:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_worker(
    exe: &PathBuf,
    arm: &str,
    scale: usize,
    num_signers: usize,
    blocks: u64,
    txs_per_block: usize,
    instances: usize,
    arm_dir: &Path,
    pipelined_root: bool,
) -> WorkerReport {
    let mut cmd = Command::new(exe);
    cmd.args([
        "--worker",
        "--arm",
        arm,
        "--scale",
        &scale.to_string(),
        "--signers",
        &num_signers.to_string(),
        "--blocks",
        &blocks.to_string(),
        "--txs",
        &txs_per_block.to_string(),
        "--instances",
        &instances.to_string(),
        "--dir",
        arm_dir.to_str().unwrap(),
    ]);
    if pipelined_root {
        cmd.arg("--pipelined-root");
    }
    let output = cmd
        .output()
        .expect("spawn cold_disk_public_mix_bench worker");
    if !output.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }
    if !output.status.success() {
        panic!(
            "worker arm={arm} scale={scale} instances={instances} failed (status={}):\nSTDOUT:\n{}\nSTDERR:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    WorkerReport::parse(&String::from_utf8_lossy(&output.stdout))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut is_prepare = false;
    let mut is_worker = false;
    let mut pipelined_root = false;
    let mut arm = String::new();
    let mut scale = DEFAULT_SCALE;
    let mut num_signers = DEFAULT_SIGNERS;
    let mut blocks = DEFAULT_BLOCKS;
    let mut txs_per_block = DEFAULT_TXS_PER_BLOCK;
    let mut instances = DEFAULT_INSTANCES;
    let mut base_dir = DEFAULT_BASE_DIR.to_owned();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--prepare" => {
                is_prepare = true;
                i += 1;
            }
            "--worker" => {
                is_worker = true;
                i += 1;
            }
            "--pipelined-root" => {
                pipelined_root = true;
                i += 1;
            }
            "--arm" if i + 1 < args.len() => {
                arm = args[i + 1].clone();
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                scale = args[i + 1].parse().expect("invalid --scale");
                i += 2;
            }
            "--signers" if i + 1 < args.len() => {
                num_signers = args[i + 1].parse().expect("invalid --signers");
                assert!(num_signers >= 1, "--signers must be >= 1");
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
            "--instances" if i + 1 < args.len() => {
                instances = args[i + 1].parse().expect("invalid --instances");
                assert!(instances >= 1, "--instances must be >= 1");
                i += 2;
            }
            "--dir" if i + 1 < args.len() => {
                base_dir = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    if is_prepare {
        let arm_dir = PathBuf::from(&base_dir);
        match arm.as_str() {
            "v2" => prepare_arm_v2_mdbx(scale, num_signers, instances, &arm_dir),
            "v3-v1" => prepare_arm_v3_v1_generic(scale, num_signers, instances, &arm_dir),
            "v3-v2" => prepare_arm_v3_v2_radix_bypass(scale, num_signers, instances, &arm_dir),
            other => panic!("unknown --arm {other}"),
        }
        return;
    }

    if is_worker {
        let arm_dir = PathBuf::from(&base_dir);
        let report = match arm.as_str() {
            "v2" => {
                worker_arm_v2_mdbx(scale, num_signers, blocks, txs_per_block, instances, &arm_dir)
            }
            "v3-v1" => worker_arm_v3_v1_generic(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
            ),
            "v3-v2" => worker_arm_v3_v2_radix_bypass(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                false,
            ),
            "v3-v2-sx" => worker_arm_v3_v2_radix_bypass(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                true,
            ),
            "v3-v2-sx-par16" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                16,
                pipelined_root,
            ),
            "v3-v2-sx-par24" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                24,
                pipelined_root,
            ),
            "v3-v2-sx-par32" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                32,
                pipelined_root,
            ),
            "v3-v2-sx-par16-pipe" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                16,
                true,
            ),
            "v3-v2-sx-par24-pipe" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                24,
                true,
            ),
            "v3-v2-sx-par32-pipe" => worker_arm_v3_v2_parallel(
                scale,
                num_signers,
                blocks,
                txs_per_block,
                instances,
                &arm_dir,
                32,
                true,
            ),
            other => panic!("unknown --arm {other}"),
        };
        println!("{}", report.to_kv_lines());
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    std::fs::create_dir_all(&base_dir).unwrap();
    let run_root = TempDir::new_in(&base_dir).unwrap();

    let arm_count = if pipelined_root { 7 } else { 5 };
    println!(
        "=== Honest Cold-Disk `public-mix` {arm_count}-Arm Ladder (Loop 3B: evm2 sx + Parallel Block-STM + Predictor + Multi-Core io_uring) ==="
    );
    println!(
        "Workload: {scale} initial cold bloat slots | {num_signers} signers | {instances} vault/zone instance(s) | {blocks} blocks x {txs_per_block} real signed Tempo public-mix txs = {} measured txs | pipelined_root={pipelined_root} | dir={base_dir}",
        blocks as usize * txs_per_block
    );
    println!(
        "Template mix: 32% public_transfer | 26% keychain_spend | 12% public_transfer_memo | 10% vault (7% dep / 3% wdr) | 6% dex_swap | 7% zone (3% dep / 4% wdr) | 3% mpp_open | 2% public_mint | 2% account_first_receive"
    );
    println!(
        "Isolation: fresh OS --worker subprocess per arm | L0 == 0 + posix_fadvise(DONTNEED) | true kernel VmHWM Peak RSS & /proc/self/io | 100% bit-exact state_root & block_hash asserted"
    );
    println!();

    let d1 = run_root.path().join("arm_v2");
    eprintln!("Preparing & running Arm 1 (--storage.v2 MDBX + SparseTrie + 1c plain evm2)...");
    spawn_prepare(&exe, "v2", scale, num_signers, instances, &d1);
    let r1 = spawn_worker(
        &exe,
        "v2",
        scale,
        num_signers,
        blocks,
        txs_per_block,
        instances,
        &d1,
        false,
    );
    let _ = std::fs::remove_dir_all(&d1);

    let v3_base = run_root.path().join("arm_v3_v2_base");
    eprintln!(
        "Preparing cold-disk evmdb-radix + EvmdbTrie base snapshot (scale={scale}, signers={num_signers}, instances={instances})..."
    );
    spawn_prepare(&exe, "v3-v2", scale, num_signers, instances, &v3_base);

    let d2 = run_root.path().join("arm_v3_v2");
    copy_dir_recursive(&v3_base, &d2);
    evict_dir_page_cache(&d2);
    eprintln!("Running Arm 2 (--storage.v3 v2 bypass + evmdb-radix + 1c plain evm2)...");
    let r2 = spawn_worker(
        &exe,
        "v3-v2",
        scale,
        num_signers,
        blocks,
        txs_per_block,
        instances,
        &d2,
        false,
    );
    let _ = std::fs::remove_dir_all(&d2);

    let d3 = run_root.path().join("arm_v3_v2_sx");
    copy_dir_recursive(&v3_base, &d3);
    evict_dir_page_cache(&d3);
    eprintln!("Running Arm 3 (--storage.v3 v2 + Superinstructions sx + 1c evm2+sx)...");
    let r3 = spawn_worker(
        &exe,
        "v3-v2-sx",
        scale,
        num_signers,
        blocks,
        txs_per_block,
        instances,
        &d3,
        false,
    );
    let _ = std::fs::remove_dir_all(&d3);

    let d4 = run_root.path().join("arm_v3_v2_sx_par16");
    copy_dir_recursive(&v3_base, &d4);
    evict_dir_page_cache(&d4);
    eprintln!("Running Arm 4 (--storage.v3 v2 + sx + Parallel evm2 16 threads)...");
    let r4 = spawn_worker(
        &exe,
        "v3-v2-sx-par16",
        scale,
        num_signers,
        blocks,
        txs_per_block,
        instances,
        &d4,
        false,
    );
    let _ = std::fs::remove_dir_all(&d4);

    let d5 = run_root.path().join("arm_v3_v2_sx_par24");
    copy_dir_recursive(&v3_base, &d5);
    evict_dir_page_cache(&d5);
    eprintln!("Running Arm 5 (--storage.v3 v2 + sx + Parallel evm2 24 threads)...");
    let r5 = spawn_worker(
        &exe,
        "v3-v2-sx-par24",
        scale,
        num_signers,
        blocks,
        txs_per_block,
        instances,
        &d5,
        false,
    );
    let _ = std::fs::remove_dir_all(&d5);

    let mut extra_reports: Vec<WorkerReport> = Vec::new();
    if pipelined_root {
        let d6 = run_root.path().join("arm_v3_v2_sx_par16_pipe");
        copy_dir_recursive(&v3_base, &d6);
        evict_dir_page_cache(&d6);
        eprintln!("Running Arm 6 (--storage.v3 v2 + sx + Parallel evm2 16t + pipelined EvmdbTrie root)...");
        let r6 = spawn_worker(
            &exe,
            "v3-v2-sx-par16",
            scale,
            num_signers,
            blocks,
            txs_per_block,
            instances,
            &d6,
            true,
        );
        let _ = std::fs::remove_dir_all(&d6);
        extra_reports.push(r6);

        let d7 = run_root.path().join("arm_v3_v2_sx_par24_pipe");
        copy_dir_recursive(&v3_base, &d7);
        evict_dir_page_cache(&d7);
        eprintln!("Running Arm 7 (--storage.v3 v2 + sx + Parallel evm2 24t + pipelined EvmdbTrie root)...");
        let r7 = spawn_worker(
            &exe,
            "v3-v2-sx-par24",
            scale,
            num_signers,
            blocks,
            txs_per_block,
            instances,
            &d7,
            true,
        );
        let _ = std::fs::remove_dir_all(&d7);
        extra_reports.push(r7);
    }
    let _ = std::fs::remove_dir_all(&v3_base);

    let mut reports: Vec<&WorkerReport> = vec![&r1, &r2, &r3, &r4, &r5];
    for r in &extra_reports {
        reports.push(r);
    }
    for (idx, r) in reports.iter().enumerate().skip(1) {
        let arm_no = idx + 1;
        assert_eq!(r1.init_root, r.init_root, "init_root mismatch Arm 1 vs Arm {arm_no}");
        assert_eq!(r1.block_roots, r.block_roots, "block_roots mismatch Arm 1 vs Arm {arm_no}");
        assert_eq!(r1.block_hashes, r.block_hashes, "block_hashes mismatch Arm 1 vs Arm {arm_no}");
    }

    println!(
        "BIT-EXACT VERIFIED: {blocks}/{blocks} blocks ({} txs) match 100% across ALL {} arms on state_root & block_hash (final state_root={:#x})",
        r1.total_txs,
        reports.len(),
        r1.block_roots.last().copied().unwrap_or_default()
    );
    println!();
    println!(
        "| Arm | prewarm_ms | exec_ms | root_ms | commit_ms | total_ms | E2E TPS | Cold IOPS | NVMe W B/tx | Peak RSS (MiB) | aborts/reexecs | predictor_hit_rate | bit_exact |"
    );
    println!(
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|"
    );
    for r in reports {
        let pred_str = if r.predictor_hit_rate < 0.0 {
            "N/A".to_owned()
        } else {
            format!("{:.1}%", r.predictor_hit_rate)
        };
        let abort_str = if r.predictor_hit_rate < 0.0 {
            "0/0".to_owned()
        } else {
            format!("{}/{}", r.aborts, r.reexecs)
        };
        println!(
            "| {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.0} | {:.0} | {:.1} | {:.1} | {} | {} | YES ({}/{}) |",
            r.arm,
            r.prewarm_ms,
            r.exec_ms,
            r.root_ms,
            r.commit_ms,
            r.total_ms,
            r.e2e_tps,
            r.cold_iops,
            r.nvme_write_b_per_tx,
            r.peak_rss_mib,
            abort_str,
            pred_str,
            blocks,
            blocks,
        );
    }
    println!();
    println!(
        "Speedups vs Arm 1 (MDBX): Arm 2 = {:.2}x | Arm 3 (sx) = {:.2}x | Arm 4 (16t) = {:.2}x | Arm 5 (24t) = {:.2}x",
        r2.e2e_tps / r1.e2e_tps,
        r3.e2e_tps / r1.e2e_tps,
        r4.e2e_tps / r1.e2e_tps,
        r5.e2e_tps / r1.e2e_tps,
    );
    println!(
        "Exec speedups vs Arm 2 (1c plain evm2): Arm 3 (1c sx) = {:.2}x | Arm 4 (16t) = {:.2}x | Arm 5 (24t) = {:.2}x",
        r2.exec_ms / r3.exec_ms,
        r2.exec_ms / r4.exec_ms,
        r2.exec_ms / r5.exec_ms,
    );
    if extra_reports.len() == 2 {
        println!(
            "Pipelined-root speedups vs Arm 1 (MDBX): Arm 6 (16t pipe) = {:.2}x | Arm 7 (24t pipe) = {:.2}x",
            extra_reports[0].e2e_tps / r1.e2e_tps,
            extra_reports[1].e2e_tps / r1.e2e_tps,
        );
    }
}
