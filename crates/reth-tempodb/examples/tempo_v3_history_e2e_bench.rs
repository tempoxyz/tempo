//! Real 3-Arm Tempo E2E Benchmark comparing state + static files + history indices:
//!   Arm A (`--storage.v2`): Stock MDBX + NippyJar (`StaticFileProvider<TempoPrimitives>`) + RocksDB (`RocksDBProvider`)
//!   Arm B (`--storage.v3`): evmdb (`TempoDbEnv` + `TempoDbParallelRoot`) + NippyJar + RocksDB
//!   Arm C (`--storage.v3 --storage.v3-history`): evmdb (`TempoDbEnv` + `TempoDbParallelRoot`) +
//!     evmdb-archive (`TempoArchiveProvider` — ZERO MDBX, ZERO RocksDB, ZERO NippyJar)
//!
//! Executes real signed Tempo TIP-20 `transfer` and `transferWithMemo` transactions via
//! `TempoEvmConfig` (evm2), verifies 100% bit-exact parity across all 3 arms on every
//! `state_root`, `block_hash`, sampled archive query, and durable reopen, and prints an
//! ASCII table plus optional JSON output.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    num::NonZeroU64,
    os::unix::io::AsRawFd as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_consensus::{
    Header,
    transaction::{Recovered, SignerRecoverable as _, TxHashRef as _},
};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::MnemonicBuilder;
use alloy_sol_types::SolCall as _;
use rayon::prelude::*;
use reth_chainspec::EthChainSpec as _;
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::transaction::DbTx as _;
use reth_db_api::{
    database::Database,
    database_metrics::DatabaseMetrics,
    models::{AccountBeforeTx, ClientVersion, StorageBeforeTx},
    tables::{self, CanonicalHeaders},
    transaction::DbTxMut as _,
};
use reth_db_common::init::init_genesis;
use reth_evm::{BlockExecutor as _, ConfigureEvm as _, database::StateProviderDatabase};
use reth_execution_types::ExecutionOutcome;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_primitives_traits::{Account, Block as _, Bytecode, RecoveredBlock, SealedBlock};
use reth_provider::{
    BlockHashReader as _, BlockWriter as _, ChangeSetReader as _, HeaderProvider as _,
    OriginalValuesKnown, ProviderFactory, ReceiptProvider as _, StateProviderFactory as _,
    StateRootProvider as _, StateWriteConfig, StateWriter as _, StaticFileSegment,
    StorageChangeSetReader as _, TransactionsProvider as _, TrieWriter as _,
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider, StaticFileWriter as _},
};
use reth_storage_api::EvmStateProviderAdapter;
use reth_tasks::Runtime;
use reth_tempodb::{
    ARCHIVE_MANIFEST_FILENAME, ArchiveBlockInput, ArchiveTxInput, TempoArchiveConfig,
    TempoArchiveProvider, TempoDbEnv, TempoDbParallelRoot, alloy_u256_to_td, reth_account_to_radix,
    to_reth_history_info,
};
use reth_trie::{HashedPostState, HashedStorage, KeccakKeyHasher};
use serde_json::json;
use tempfile::TempDir;
use tempo_chainspec::spec::{DEV, TEMPO_T1_BASE_FEE};
use tempo_contracts::precompiles::ITIP20;
use tempo_evm::TempoEvmConfig;
use tempo_node::node::TempoNode;
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::{
    Block as TempoBlock, BlockBody as TempoBlockBody, TempoHeader, TempoPrimitives, TempoReceipt,
    TempoTransaction, TempoTxEnvelope,
    transaction::{Call, TEMPO_EXPIRING_NONCE_KEY},
};

const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";
const BLOAT_CHUNK_TXS: usize = 2_000;

struct BenchArgs {
    bloat: usize,
    blocks: u64,
    txs_per_block: usize,
    commit_batch: usize,
    queries: usize,
    qd: usize,
    base_dir: PathBuf,
    json_out: Option<PathBuf>,
}

impl BenchArgs {
    fn parse() -> Self {
        let mut bloat = 2_000usize;
        let mut blocks = 64u64;
        let mut txs_per_block = 500usize;
        let mut commit_batch = 1usize;
        let mut queries = 2_048usize;
        let mut qd = 128usize;
        let mut base_dir = std::env::temp_dir();
        let mut json_out = None;

        let args: Vec<String> = std::env::args().collect();
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--bloat" if i + 1 < args.len() => {
                    bloat = args[i + 1].parse().expect("invalid --bloat");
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
                "--commit-batch" if i + 1 < args.len() => {
                    commit_batch = args[i + 1]
                        .parse::<usize>()
                        .expect("invalid --commit-batch")
                        .max(1);
                    i += 2;
                }
                "--queries" if i + 1 < args.len() => {
                    queries = args[i + 1]
                        .parse::<usize>()
                        .expect("invalid --queries")
                        .max(1);
                    i += 2;
                }
                "--qd" if i + 1 < args.len() => {
                    qd = args[i + 1].parse::<usize>().expect("invalid --qd").max(1);
                    i += 2;
                }
                "--dir" if i + 1 < args.len() => {
                    base_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                "--json-out" if i + 1 < args.len() => {
                    json_out = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                }
                _ => i += 1,
            }
        }
        Self {
            bloat,
            blocks,
            txs_per_block,
            commit_batch,
            queries,
            qd,
            base_dir,
            json_out,
        }
    }
}

fn make_temp_dir(base_dir: &Path) -> TempDir {
    if base_dir.is_dir() {
        TempDir::new_in(base_dir).expect("tempdir in base_dir")
    } else {
        fs::create_dir_all(base_dir).expect("create base_dir");
        TempDir::new_in(base_dir).expect("tempdir in created base_dir")
    }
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
    sf: StaticFileProvider<TempoPrimitives>,
    rocks: RocksDBProvider,
) -> ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>>
where
    DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
{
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

fn read_proc_write_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/io") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("write_bytes:") {
            return rest.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn read_rss_and_hwm_kib() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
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

fn evict_dir_page_cache(dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                evict_dir_page_cache(&path);
            } else if meta.is_file()
                && let Ok(file) = File::open(&path)
            {
                // SAFETY: valid open file descriptor, len=0 advises entire file.
                unsafe {
                    let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
}

fn percentile_us(sorted_nanos: &[u64], pct: f64) -> f64 {
    if sorted_nanos.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_nanos.len() as f64 - 1.0) * pct)
        .round()
        .clamp(0.0, (sorted_nanos.len() - 1) as f64) as usize;
    sorted_nanos[idx] as f64 / 1_000.0
}

fn sign_tip20_tx(
    signer: &alloy_signer_local::PrivateKeySigner,
    chain_id: u64,
    input: Bytes,
    valid_before: u64,
) -> Recovered<TempoTxEnvelope> {
    let tx = TempoTransaction {
        chain_id,
        fee_token: Some(PATH_USD_ADDRESS),
        max_priority_fee_per_gas: u128::from(TEMPO_T1_BASE_FEE),
        max_fee_per_gas: u128::from(TEMPO_T1_BASE_FEE) * 2,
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

fn build_workload(
    chain_id: u64,
    genesis_ts: u64,
    bloat_recipients: usize,
    num_blocks: u64,
    txs_per_block: usize,
) -> (
    Vec<Vec<Recovered<TempoTxEnvelope>>>,
    Vec<Vec<Recovered<TempoTxEnvelope>>>,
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

    let recipients: Vec<Address> = (0..bloat_recipients.max(1))
        .map(|i| {
            let mut raw = [0u8; 20];
            raw[12..20].copy_from_slice(&(0x1000_0000u64 + i as u64).to_be_bytes());
            Address::from(raw)
        })
        .collect();

    let mut bloat_blocks = Vec::new();
    for (chunk_idx, chunk) in recipients.chunks(BLOAT_CHUNK_TXS).enumerate() {
        let block_num = (chunk_idx as u64) + 1;
        let bloat_ts = genesis_ts + block_num * 2;
        let base_idx = chunk_idx * BLOAT_CHUNK_TXS;
        let txs: Vec<_> = chunk
            .iter()
            .enumerate()
            .map(|(j, &to)| {
                let i = base_idx + j;
                let sender = &signers[i % signers.len()];
                let input = ITIP20::transferCall {
                    to,
                    amount: U256::from(10_000_000u64 + i as u64),
                }
                .abi_encode()
                .into();
                sign_tip20_tx(sender, chain_id, input, bloat_ts + 30)
            })
            .collect();
        bloat_blocks.push(txs);
    }

    let first_measured_block = (bloat_blocks.len() as u64) + 1;
    let mut blocks = Vec::with_capacity(usize::try_from(num_blocks).unwrap());
    for b in 0..num_blocks {
        let block_num = first_measured_block + b;
        let ts = genesis_ts + block_num * 2;
        let mut txs = Vec::with_capacity(txs_per_block);
        for j in 0..txs_per_block {
            let sender = &signers[(j + usize::try_from(b).unwrap()) % signers.len()];
            let to = if j.is_multiple_of(4) {
                let mut raw = [0u8; 20];
                raw[12..20].copy_from_slice(
                    &(0x2000_0000u64 + b * (txs_per_block as u64) + j as u64).to_be_bytes(),
                );
                Address::from(raw)
            } else {
                recipients[(j * 17 + usize::try_from(b).unwrap() * 31) % recipients.len()]
            };
            let input = if j.is_multiple_of(3) {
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
            txs.push(sign_tip20_tx(sender, chain_id, input, ts + 30));
        }
        blocks.push(txs);
    }

    (bloat_blocks, blocks)
}

#[derive(Clone)]
struct ExecutedArchiveBlock {
    block_number: u64,
    first_tx_num: u64,
    header: TempoHeader,
    header_hash: B256,
    txs: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)>,
    account_changes: Vec<AccountBeforeTx>,
    storage_changes: Vec<StorageBeforeTx>,
}

impl ExecutedArchiveBlock {
    fn as_archive_input(
        &self,
    ) -> ArchiveBlockInput<'_, TempoHeader, TempoTxEnvelope, TempoReceipt> {
        ArchiveBlockInput {
            block_number: self.block_number,
            header: &self.header,
            header_hash: self.header_hash,
            bal_bytes: None,
            bal_hash: None,
            txs: self
                .txs
                .iter()
                .map(|(hash, sender, tx, receipt)| ArchiveTxInput {
                    hash: *hash,
                    sender: *sender,
                    tx,
                    receipt,
                })
                .collect(),
            account_changes: self.account_changes.clone(),
            storage_changes: self.storage_changes.clone(),
        }
    }
}

fn extract_changesets(
    state: &reth_trie::bundle_state::BundleState,
) -> (Vec<AccountBeforeTx>, Vec<StorageBeforeTx>) {
    let reverts = state.reverts.to_plain_state_reverts();
    let mut account_changes: Vec<AccountBeforeTx> = reverts
        .accounts
        .into_iter()
        .flatten()
        .map(|(address, info)| AccountBeforeTx {
            address,
            info: info.map(Into::into),
        })
        .collect();
    account_changes.sort_by_key(|c| c.address);
    account_changes.dedup_by_key(|c| c.address);

    let mut storage_changes: Vec<StorageBeforeTx> = reverts
        .storage
        .into_iter()
        .flatten()
        .flat_map(|revert| {
            revert
                .storage_revert
                .into_iter()
                .map(move |(key, revert_to_slot)| StorageBeforeTx {
                    address: revert.address,
                    key: B256::from(key),
                    value: revert_to_slot.to_previous_value(),
                })
        })
        .collect();
    storage_changes.sort_by_key(|c| (c.address, c.key));
    storage_changes.dedup_by_key(|c| (c.address, c.key));

    (account_changes, storage_changes)
}

fn ensure_v2_genesis_static(
    sf: &StaticFileProvider<TempoPrimitives>,
    genesis_header: &TempoHeader,
    genesis_hash: B256,
) {
    if sf
        .get_highest_static_file_block(StaticFileSegment::Headers)
        .is_none()
    {
        let mut w = sf.latest_writer(StaticFileSegment::Headers).unwrap();
        w.append_header(genesis_header, &genesis_hash).unwrap();
    }
    for seg in [
        StaticFileSegment::Transactions,
        StaticFileSegment::Receipts,
        StaticFileSegment::TransactionSenders,
    ] {
        if sf.get_highest_static_file_block(seg).is_none() {
            let mut w = sf.latest_writer(seg).unwrap();
            w.increment_block(0).unwrap();
        }
    }
    if sf
        .get_highest_static_file_block(StaticFileSegment::AccountChangeSets)
        .is_none()
    {
        let mut w = sf
            .latest_writer(StaticFileSegment::AccountChangeSets)
            .unwrap();
        w.append_account_changeset(Vec::new(), 0).unwrap();
    }
    if sf
        .get_highest_static_file_block(StaticFileSegment::StorageChangeSets)
        .is_none()
    {
        let mut w = sf
            .latest_writer(StaticFileSegment::StorageChangeSets)
            .unwrap();
        w.append_storage_changeset(Vec::new(), 0).unwrap();
    }
    sf.commit().unwrap();
}

fn write_v2_archive_batch(
    sf: &StaticFileProvider<TempoPrimitives>,
    rocks: &RocksDBProvider,
    batch_blocks: &[ExecutedArchiveBlock],
) {
    if batch_blocks.is_empty() {
        return;
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::Headers);
        let mut w = sf.latest_writer(StaticFileSegment::Headers).unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.append_header(&b.header, &b.header_hash).unwrap();
            }
        }
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::Transactions);
        let mut w = sf.latest_writer(StaticFileSegment::Transactions).unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.increment_block(b.block_number).unwrap();
                for (i, (_, _, tx, _)) in b.txs.iter().enumerate() {
                    w.append_transaction(b.first_tx_num + i as u64, tx).unwrap();
                }
            }
        }
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::Receipts);
        let mut w = sf.latest_writer(StaticFileSegment::Receipts).unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.increment_block(b.block_number).unwrap();
                for (i, (_, _, _, receipt)) in b.txs.iter().enumerate() {
                    w.append_receipt(b.first_tx_num + i as u64, receipt)
                        .unwrap();
                }
            }
        }
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::TransactionSenders);
        let mut w = sf
            .latest_writer(StaticFileSegment::TransactionSenders)
            .unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.increment_block(b.block_number).unwrap();
                for (i, (_, sender, _, _)) in b.txs.iter().enumerate() {
                    w.append_transaction_sender(b.first_tx_num + i as u64, sender)
                        .unwrap();
                }
            }
        }
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::AccountChangeSets);
        let mut w = sf
            .latest_writer(StaticFileSegment::AccountChangeSets)
            .unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.append_account_changeset(b.account_changes.clone(), b.block_number)
                    .unwrap();
            }
        }
    }
    {
        let highest = sf.get_highest_static_file_block(StaticFileSegment::StorageChangeSets);
        let mut w = sf
            .latest_writer(StaticFileSegment::StorageChangeSets)
            .unwrap();
        for b in batch_blocks {
            if highest.is_none_or(|h| b.block_number > h) {
                w.append_storage_changeset(b.storage_changes.clone(), b.block_number)
                    .unwrap();
            }
        }
    }
    sf.commit().unwrap();

    // Group history postings across the batch so each key is appended once per RocksDB batch.
    let mut rbatch = rocks.batch();
    let mut acct_hist: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
    let mut stor_hist: BTreeMap<(Address, B256), Vec<u64>> = BTreeMap::new();
    for b in batch_blocks {
        for (i, (tx_hash, _, _, _)) in b.txs.iter().enumerate() {
            let tx_num = b.first_tx_num + i as u64;
            rbatch
                .put::<tables::TransactionHashNumbers>(*tx_hash, &tx_num)
                .unwrap();
        }
        let mut seen_accts = BTreeSet::new();
        for change in &b.account_changes {
            if seen_accts.insert(change.address) {
                acct_hist
                    .entry(change.address)
                    .or_default()
                    .push(b.block_number);
            }
        }
        let mut seen_stors = BTreeSet::new();
        for change in &b.storage_changes {
            if seen_stors.insert((change.address, change.key)) {
                stor_hist
                    .entry((change.address, change.key))
                    .or_default()
                    .push(b.block_number);
            }
        }
    }
    for (addr, indices) in acct_hist {
        rbatch.append_account_history_shard(addr, indices).unwrap();
    }
    for ((addr, slot), indices) in stor_hist {
        rbatch
            .append_storage_history_shard(addr, slot, indices)
            .unwrap();
    }
    rbatch.commit().unwrap();
}

fn execute_provider_block<DB>(
    factory: &ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>>,
    provider: &BlockchainProvider<NodeTypesWithDBAdapter<TempoNode, DB>>,
    evm_config: &TempoEvmConfig,
    block_num: u64,
    first_tx_num: u64,
    parent_hash: B256,
    ts: u64,
    txs: &[Recovered<TempoTxEnvelope>],
    parallel_root: Option<&mut TempoDbParallelRoot>,
) -> (ExecutedArchiveBlock, Duration, Duration, Duration)
where
    DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
{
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

    let t_exec0 = Instant::now();
    let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
    let mut executor = evm_config
        .executor_for_block(state, &block_for_exec)
        .unwrap();
    executor.apply_pre_execution_changes().unwrap();
    for tx in txs {
        executor.execute_transaction(tx.as_recovered_ref()).unwrap();
    }
    let output = executor.finish().unwrap();
    let exec_dur = t_exec0.elapsed();
    assert!(
        output.result.receipts.iter().all(|r| r.success),
        "all benchmark txs must succeed at block {block_num}"
    );

    let t_root0 = Instant::now();
    let (hashed, root, updates_opt) = if let Some(pr) = parallel_root {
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
        let hashed = pr.hash_plain_post_state_parallel(&plain_accts, &plain_stors);
        let r = pr.apply_hashed_post_state(&hashed).unwrap();
        (hashed, r, None)
    } else {
        let hashed = HashedPostState::from_bundle_state::<KeccakKeyHasher>(output.state.state());
        let (r, u) = provider
            .latest()
            .unwrap()
            .state_root_with_updates(hashed.clone())
            .unwrap();
        (hashed, r, Some(u))
    };
    let root_dur = t_root0.elapsed();

    let (account_changes, storage_changes) = extract_changesets(&output.state);
    let txs_zipped: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)> = txs
        .iter()
        .zip(output.result.receipts.iter())
        .map(|(tx, rec)| (*tx.tx_hash(), tx.signer(), tx.inner().clone(), rec.clone()))
        .collect();

    let t_state0 = Instant::now();
    let mut hdr = header_template;
    hdr.inner.state_root = root;
    hdr.inner.gas_used = output.result.gas_used;
    let sealed = SealedBlock::seal_slow(TempoBlock {
        header: hdr.clone(),
        body: TempoBlockBody {
            transactions: txs.iter().map(|t| t.inner().clone()).collect(),
            ommers: vec![],
            withdrawals: None,
        },
    });
    let block_hash = sealed.hash();
    let senders: Vec<Address> = txs.iter().map(|t| t.signer()).collect();
    let recovered = RecoveredBlock::new_sealed(sealed, senders);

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
    if let Some(updates) = updates_opt {
        pw.write_trie_updates(updates).unwrap();
    }
    pw.commit().unwrap();
    let state_commit_dur = t_state0.elapsed();

    let record = ExecutedArchiveBlock {
        block_number: block_num,
        first_tx_num,
        header: hdr,
        header_hash: block_hash,
        txs: txs_zipped,
        account_changes,
        storage_changes,
    };
    (record, exec_dur, root_dur, state_commit_dur)
}

fn seed_arm_c_genesis(
    db: &TempoDbEnv,
    archive: &TempoArchiveProvider,
    threads: usize,
) -> (TempoDbParallelRoot, B256) {
    db.mark_radix_populated();
    let mut genesis_hashed = HashedPostState::default();
    for (&addr, gen_acct) in &DEV.genesis().alloc {
        let b_ha = keccak256(addr.as_slice());
        let td_ha = tempodb_primitives::H256(b_ha.0);
        let bytecode_hash = if let Some(code) = &gen_acct.code {
            if code.is_empty() {
                None
            } else {
                let bc = Bytecode::new_raw(code.clone());
                let ch = bc.hash_slow();
                db.radix()
                    .put_code(code.as_ref())
                    .expect("radix genesis put_code");
                Some(ch)
            }
        } else {
            None
        };
        let acct = Account {
            nonce: gen_acct.nonce.unwrap_or_default(),
            balance: gen_acct.balance,
            bytecode_hash,
            ..Default::default()
        };
        db.radix()
            .put_account_hashed(
                td_ha,
                Some(reth_account_to_radix(
                    &acct,
                    tempodb_primitives::EMPTY_ROOT_HASH,
                )),
            )
            .expect("radix genesis put_account_hashed");
        genesis_hashed.accounts.insert(b_ha, Some(acct));

        if let Some(storage) = &gen_acct.storage {
            let mut hs = HashedStorage::default();
            for (&slot, &val) in storage {
                let uval = U256::from_be_bytes(val.0);
                if !uval.is_zero() {
                    let b_hs = keccak256(slot.as_slice());
                    db.radix()
                        .put_storage_hashed(
                            td_ha,
                            tempodb_primitives::H256(b_hs.0),
                            alloy_u256_to_td(uval),
                        )
                        .expect("radix genesis put_storage_hashed");
                    hs.storage.insert(b_hs, uval);
                }
            }
            if !hs.storage.is_empty() {
                genesis_hashed.storages.insert(b_ha, hs);
            }
        }
    }

    let mut pr = TempoDbParallelRoot::with_capacities(4_096, 16_384, threads);
    let genesis_root = pr
        .apply_hashed_post_state(&genesis_hashed)
        .expect("Arm C genesis parallel root");
    assert_eq!(
        genesis_root,
        DEV.genesis_header().inner.state_root,
        "Arm C genesis state_root must match DEV chainspec"
    );

    let genesis_hash = DEV.genesis_hash();
    {
        let tx = db.tx_mut().unwrap();
        tx.put::<CanonicalHeaders>(0, genesis_hash).unwrap();
        tx.commit().unwrap();
    }

    let genesis_block = ArchiveBlockInput::<TempoHeader, TempoTxEnvelope, TempoReceipt> {
        block_number: 0,
        header: DEV.genesis_header(),
        header_hash: genesis_hash,
        bal_bytes: None,
        bal_hash: None,
        txs: Vec::new(),
        account_changes: Vec::new(),
        storage_changes: Vec::new(),
    };
    archive.append_block(&genesis_block).unwrap();
    db.flush_checkpoint(0, genesis_hash, genesis_root, 0)
        .unwrap();

    (pr, genesis_hash)
}

fn execute_arm_c_block(
    db: &TempoDbEnv,
    evm_config: &TempoEvmConfig,
    pr: &mut TempoDbParallelRoot,
    block_num: u64,
    first_tx_num: u64,
    parent_hash: B256,
    ts: u64,
    txs: &[Recovered<TempoTxEnvelope>],
) -> (ExecutedArchiveBlock, Duration, Duration, Duration) {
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

    let t_exec0 = Instant::now();
    let view = db.state_view();
    let state = StateProviderDatabase::new(EvmStateProviderAdapter(view.clone()));
    let mut executor = evm_config
        .executor_for_block(state, &block_for_exec)
        .unwrap();
    executor.apply_pre_execution_changes().unwrap();
    for tx in txs {
        executor.execute_transaction(tx.as_recovered_ref()).unwrap();
    }
    let output = executor.finish().unwrap();
    let exec_dur = t_exec0.elapsed();
    assert!(
        output.result.receipts.iter().all(|r| r.success),
        "all Arm C benchmark txs must succeed at block {block_num}"
    );

    let (account_changes, storage_changes) = extract_changesets(&output.state);
    let txs_zipped: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)> = txs
        .iter()
        .zip(output.result.receipts.iter())
        .map(|(tx, rec)| (*tx.tx_hash(), tx.signer(), tx.inner().clone(), rec.clone()))
        .collect();

    let t_state0 = Instant::now();
    let hashed = view.commit_bundle_state(&output.state).unwrap();
    let state_commit_dur_1 = t_state0.elapsed();

    let t_root0 = Instant::now();
    let root = pr.apply_hashed_post_state(&hashed).unwrap();
    let root_dur = t_root0.elapsed();

    let t_state1 = Instant::now();
    let mut hdr = header_template;
    hdr.inner.state_root = root;
    hdr.inner.gas_used = output.result.gas_used;
    let sealed = SealedBlock::seal_slow(TempoBlock {
        header: hdr.clone(),
        body: TempoBlockBody {
            transactions: txs.iter().map(|t| t.inner().clone()).collect(),
            ommers: vec![],
            withdrawals: None,
        },
    });
    let block_hash = sealed.hash();
    {
        let tx = db.tx_mut().unwrap();
        tx.put::<CanonicalHeaders>(block_num, block_hash).unwrap();
        tx.commit().unwrap();
    }
    let state_commit_dur = state_commit_dur_1 + t_state1.elapsed();

    let record = ExecutedArchiveBlock {
        block_number: block_num,
        first_tx_num,
        header: hdr,
        header_hash: block_hash,
        txs: txs_zipped,
        account_changes,
        storage_changes,
    };
    (record, exec_dur, root_dur, state_commit_dur)
}

#[derive(Clone)]
struct QuerySuite {
    visible_tip: u64,
    headers: Vec<u64>,
    txs: Vec<u64>,
    tx_hashes: Vec<B256>,
    receipts: Vec<u64>,
    senders: Vec<u64>,
    account_changesets: Vec<(u64, Address)>,
    storage_changesets: Vec<(u64, Address, B256)>,
    account_history: Vec<(Address, u64)>,
    storage_history: Vec<(Address, B256, u64)>,
}

impl QuerySuite {
    fn from_executed(blocks: &[ExecutedArchiveBlock], total_queries: usize) -> Self {
        let visible_tip = blocks.last().expect("at least one block").block_number;
        let per_class = (total_queries / 9).max(1);

        let mut all_tx_nums = Vec::new();
        let mut all_tx_hashes = Vec::new();
        let mut all_acct_cs = Vec::new();
        let mut all_stor_cs = Vec::new();
        for b in blocks {
            for (i, (h, _, _, _)) in b.txs.iter().enumerate() {
                all_tx_nums.push(b.first_tx_num + i as u64);
                all_tx_hashes.push(*h);
            }
            for ac in &b.account_changes {
                all_acct_cs.push((b.block_number, ac.address));
            }
            for sc in &b.storage_changes {
                all_stor_cs.push((b.block_number, sc.address, sc.key));
            }
        }

        let pick = |len: usize, idx: usize| -> usize {
            (idx.wrapping_mul(2_654_435_761) ^ (idx >> 3)) % len
        };

        let headers: Vec<u64> = (0..per_class)
            .map(|i| blocks[pick(blocks.len(), i)].block_number)
            .collect();
        let txs: Vec<u64> = (0..per_class)
            .map(|i| all_tx_nums[pick(all_tx_nums.len(), i + 11)])
            .collect();
        let tx_hashes: Vec<B256> = (0..per_class)
            .map(|i| all_tx_hashes[pick(all_tx_hashes.len(), i + 23)])
            .collect();
        let receipts: Vec<u64> = (0..per_class)
            .map(|i| all_tx_nums[pick(all_tx_nums.len(), i + 37)])
            .collect();
        let senders: Vec<u64> = (0..per_class)
            .map(|i| all_tx_nums[pick(all_tx_nums.len(), i + 53)])
            .collect();
        let fallback_accts: Vec<(u64, Address)> = blocks
            .iter()
            .map(|b| {
                let addr = b.txs.first().map_or(PATH_USD_ADDRESS, |(_, s, _, _)| *s);
                (b.block_number, addr)
            })
            .collect();
        let acct_pool = if all_acct_cs.is_empty() {
            &fallback_accts
        } else {
            &all_acct_cs
        };
        let account_changesets: Vec<(u64, Address)> = (0..per_class)
            .map(|i| acct_pool[pick(acct_pool.len(), i + 71)])
            .collect();
        let storage_changesets: Vec<(u64, Address, B256)> = (0..per_class)
            .map(|i| all_stor_cs[pick(all_stor_cs.len(), i + 89)])
            .collect();
        let account_history: Vec<(Address, u64)> = (0..per_class)
            .map(|i| {
                let (bn, addr) = acct_pool[pick(acct_pool.len(), i + 101)];
                let q = bn.saturating_sub((i % 3) as u64);
                (addr, q)
            })
            .collect();
        let storage_history: Vec<(Address, B256, u64)> = (0..per_class)
            .map(|i| {
                let (bn, addr, slot) = all_stor_cs[pick(all_stor_cs.len(), i + 131)];
                let q = bn.saturating_sub((i % 3) as u64);
                (addr, slot, q)
            })
            .collect();

        Self {
            visible_tip,
            headers,
            txs,
            tx_hashes,
            receipts,
            senders,
            account_changesets,
            storage_changesets,
            account_history,
            storage_history,
        }
    }

    fn total_queries(&self) -> usize {
        self.headers.len()
            + self.txs.len()
            + self.tx_hashes.len()
            + self.receipts.len()
            + self.senders.len()
            + self.account_changesets.len()
            + self.storage_changesets.len()
            + self.account_history.len()
            + self.storage_history.len()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct QueryAnswers {
    headers: Vec<Option<TempoHeader>>,
    header_hashes: Vec<Option<B256>>,
    txs: Vec<Option<TempoTxEnvelope>>,
    tx_nums: Vec<Option<u64>>,
    receipts: Vec<Option<TempoReceipt>>,
    senders: Vec<Option<Address>>,
    account_changesets: Vec<Option<AccountBeforeTx>>,
    storage_changesets: Vec<Option<StorageBeforeTx>>,
    account_history: Vec<reth_storage_api::HistoryInfo>,
    storage_history: Vec<reth_storage_api::HistoryInfo>,
}

fn run_v2_cold_queries(
    sf: &StaticFileProvider<TempoPrimitives>,
    rocks: &RocksDBProvider,
    sf_dir: &Path,
    rocks_dir: &Path,
    suite: &QuerySuite,
    qd: usize,
) -> (QueryAnswers, f64, f64, f64) {
    // 1. Cold QD=1 after page-cache eviction.
    evict_dir_page_cache(sf_dir);
    evict_dir_page_cache(rocks_dir);
    let snap = rocks.snapshot();

    let mut nanos = Vec::with_capacity(suite.total_queries());
    let mut headers = Vec::with_capacity(suite.headers.len());
    let mut header_hashes = Vec::with_capacity(suite.headers.len());
    for &bn in &suite.headers {
        let t0 = Instant::now();
        let h = sf.header_by_number(bn).unwrap();
        let hh = sf.block_hash(bn).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        headers.push(h);
        header_hashes.push(hh);
    }
    let mut txs = Vec::with_capacity(suite.txs.len());
    for &id in &suite.txs {
        let t0 = Instant::now();
        let v = sf.transaction_by_id(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        txs.push(v);
    }
    let mut tx_nums = Vec::with_capacity(suite.tx_hashes.len());
    for &h in &suite.tx_hashes {
        let t0 = Instant::now();
        let v = snap.get::<tables::TransactionHashNumbers>(h).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        tx_nums.push(v);
    }
    let mut receipts = Vec::with_capacity(suite.receipts.len());
    for &id in &suite.receipts {
        let t0 = Instant::now();
        let v = sf.receipt(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        receipts.push(v);
    }
    let mut senders = Vec::with_capacity(suite.senders.len());
    for &id in &suite.senders {
        let t0 = Instant::now();
        let v = sf.transaction_sender(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        senders.push(v);
    }
    let mut account_changesets = Vec::with_capacity(suite.account_changesets.len());
    for &(bn, addr) in &suite.account_changesets {
        let t0 = Instant::now();
        let v = sf.get_account_before_block(bn, addr).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        account_changesets.push(v);
    }
    let mut storage_changesets = Vec::with_capacity(suite.storage_changesets.len());
    for &(bn, addr, slot) in &suite.storage_changesets {
        let t0 = Instant::now();
        let v = sf
            .get_storage_before_block(bn, addr, slot)
            .unwrap()
            .map(|se| StorageBeforeTx {
                address: addr,
                key: se.key,
                value: se.value,
            });
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        storage_changesets.push(v);
    }
    let mut account_history = Vec::with_capacity(suite.account_history.len());
    for &(addr, q) in &suite.account_history {
        let t0 = Instant::now();
        let v = reth_storage_api::HistoryInfo::from(
            snap.account_history_info(addr, q, None, suite.visible_tip)
                .unwrap(),
        );
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        account_history.push(v);
    }
    let mut storage_history = Vec::with_capacity(suite.storage_history.len());
    for &(addr, slot, q) in &suite.storage_history {
        let t0 = Instant::now();
        let v = reth_storage_api::HistoryInfo::from(
            snap.storage_history_info(addr, slot, q, None, suite.visible_tip)
                .unwrap(),
        );
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        storage_history.push(v);
    }
    drop(snap);

    nanos.sort_unstable();
    let p50_us = percentile_us(&nanos, 0.50);
    let p99_us = percentile_us(&nanos, 0.99);

    // 2. Cold QD=128 concurrent waves after page-cache eviction.
    evict_dir_page_cache(sf_dir);
    evict_dir_page_cache(rocks_dir);
    let t_qd0 = Instant::now();
    for chunk in suite.headers.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&bn| (sf.header_by_number(bn).unwrap(), sf.block_hash(bn).unwrap()))
            .collect();
    }
    for chunk in suite.txs.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&id| sf.transaction_by_id(id).unwrap())
            .collect();
    }
    for chunk in suite.tx_hashes.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&h| rocks.get::<tables::TransactionHashNumbers>(h).unwrap())
            .collect();
    }
    for chunk in suite.receipts.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&id| sf.receipt(id).unwrap())
            .collect();
    }
    for chunk in suite.senders.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&id| sf.transaction_sender(id).unwrap())
            .collect();
    }
    for chunk in suite.account_changesets.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&(bn, addr)| sf.get_account_before_block(bn, addr).unwrap())
            .collect();
    }
    for chunk in suite.storage_changesets.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&(bn, addr, slot)| sf.get_storage_before_block(bn, addr, slot).unwrap())
            .collect();
    }
    let tip = suite.visible_tip;
    for chunk in suite.account_history.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&(addr, q)| {
                let s = rocks.snapshot();
                s.account_history_info(addr, q, None, tip).unwrap()
            })
            .collect();
    }
    for chunk in suite.storage_history.chunks(qd) {
        let _: Vec<_> = chunk
            .par_iter()
            .map(|&(addr, slot, q)| {
                let s = rocks.snapshot();
                s.storage_history_info(addr, slot, q, None, tip).unwrap()
            })
            .collect();
    }
    let qd_elapsed = t_qd0.elapsed();
    let qd_iops = suite.total_queries() as f64 / qd_elapsed.as_secs_f64();

    let answers = QueryAnswers {
        headers,
        header_hashes,
        txs,
        tx_nums,
        receipts,
        senders,
        account_changesets,
        storage_changesets,
        account_history,
        storage_history,
    };
    (answers, p50_us, p99_us, qd_iops)
}

fn run_arm_c_cold_queries(
    archive: &TempoArchiveProvider,
    suite: &QuerySuite,
    qd: usize,
    rings: usize,
) -> (QueryAnswers, f64, f64, f64) {
    if !archive.active_io_backend().is_direct() {
        evict_dir_page_cache(archive.path());
    }

    // 1. Cold QD=1 point lookups (true O_DIRECT on NVMe).
    let mut nanos = Vec::with_capacity(suite.total_queries());
    let mut headers = Vec::with_capacity(suite.headers.len());
    let mut header_hashes = Vec::with_capacity(suite.headers.len());
    for &bn in &suite.headers {
        let t0 = Instant::now();
        let h = archive.header_by_number::<TempoHeader>(bn).unwrap();
        let hh = archive.header_hash(bn).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        headers.push(h);
        header_hashes.push(hh);
    }
    let mut txs = Vec::with_capacity(suite.txs.len());
    for &id in &suite.txs {
        let t0 = Instant::now();
        let v = archive.transaction_by_id::<TempoTxEnvelope>(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        txs.push(v);
    }
    let mut tx_nums = Vec::with_capacity(suite.tx_hashes.len());
    for &h in &suite.tx_hashes {
        let t0 = Instant::now();
        let v = archive.tx_number_by_hash(h).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        tx_nums.push(v);
    }
    let mut receipts = Vec::with_capacity(suite.receipts.len());
    for &id in &suite.receipts {
        let t0 = Instant::now();
        let v = archive.receipt_by_id::<TempoReceipt>(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        receipts.push(v);
    }
    let mut senders = Vec::with_capacity(suite.senders.len());
    for &id in &suite.senders {
        let t0 = Instant::now();
        let v = archive.transaction_sender(id).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        senders.push(v);
    }
    let mut account_changesets = Vec::with_capacity(suite.account_changesets.len());
    for &(bn, addr) in &suite.account_changesets {
        let t0 = Instant::now();
        let v = archive.account_changeset(bn, addr).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        account_changesets.push(v);
    }
    let mut storage_changesets = Vec::with_capacity(suite.storage_changesets.len());
    for &(bn, addr, slot) in &suite.storage_changesets {
        let t0 = Instant::now();
        let v = archive.storage_changeset(bn, addr, slot).unwrap();
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        storage_changesets.push(v);
    }
    let mut account_history = Vec::with_capacity(suite.account_history.len());
    for &(addr, q) in &suite.account_history {
        let t0 = Instant::now();
        let v = to_reth_history_info(
            archive
                .account_history_info(addr, q, None, suite.visible_tip)
                .unwrap(),
        );
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        account_history.push(v);
    }
    let mut storage_history = Vec::with_capacity(suite.storage_history.len());
    for &(addr, slot, q) in &suite.storage_history {
        let t0 = Instant::now();
        let v = to_reth_history_info(
            archive
                .storage_history_info(addr, slot, q, None, suite.visible_tip)
                .unwrap(),
        );
        nanos.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        storage_history.push(v);
    }

    nanos.sort_unstable();
    let p50_us = percentile_us(&nanos, 0.50);
    let p99_us = percentile_us(&nanos, 0.99);

    // 2. Cold QD=128 batched io_uring + multi-core UringReadPool waves.
    let _ = archive.prepare_read_pool(rings);
    if !archive.active_io_backend().is_direct() {
        evict_dir_page_cache(archive.path());
    }
    let t_qd0 = Instant::now();
    for chunk in suite.headers.chunks(qd) {
        let _ = archive.headers_batch::<TempoHeader>(chunk).unwrap();
        let _ = archive.header_hashes_batch(chunk).unwrap();
    }
    for chunk in suite.txs.chunks(qd) {
        let _ = archive
            .transactions_batch::<TempoTxEnvelope>(chunk)
            .unwrap();
    }
    for chunk in suite.tx_hashes.chunks(qd) {
        let _ = archive.tx_numbers_by_hash_batch(chunk).unwrap();
    }
    for chunk in suite.receipts.chunks(qd) {
        let _ = archive.receipts_batch::<TempoReceipt>(chunk).unwrap();
    }
    for chunk in suite.senders.chunks(qd) {
        let _ = archive.transaction_senders_batch(chunk).unwrap();
    }
    for chunk in suite.account_changesets.chunks(qd) {
        let _ = archive.account_changesets_batch(chunk).unwrap();
    }
    for chunk in suite.storage_changesets.chunks(qd) {
        let _ = archive.storage_changesets_batch(chunk).unwrap();
    }
    let tip = suite.visible_tip;
    for chunk in suite.account_history.chunks(qd) {
        let reqs: Vec<_> = chunk.iter().map(|&(a, q)| (a, q, None, tip)).collect();
        let _ = archive.account_history_info_batch(&reqs).unwrap();
    }
    for chunk in suite.storage_history.chunks(qd) {
        let reqs: Vec<_> = chunk
            .iter()
            .map(|&(a, s, q)| (a, s, q, None, tip))
            .collect();
        let _ = archive.storage_history_info_batch(&reqs).unwrap();
    }
    let qd_elapsed = t_qd0.elapsed();
    let qd_iops = suite.total_queries() as f64 / qd_elapsed.as_secs_f64();

    let answers = QueryAnswers {
        headers,
        header_hashes,
        txs,
        tx_nums,
        receipts,
        senders,
        account_changesets,
        storage_changesets,
        account_history,
        storage_history,
    };
    (answers, p50_us, p99_us, qd_iops)
}

struct ArmReport {
    name: &'static str,
    blocks: u64,
    total_txs: usize,
    exec_time: Duration,
    root_time: Duration,
    state_commit_time: Duration,
    archive_commit_time: Duration,
    state_disk_bytes: u64,
    archive_disk_bytes: u64,
    archive_static_bytes: u64,
    archive_index_bytes: u64,
    os_write_bytes: u64,
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    qd1_p50_us: f64,
    qd1_p99_us: f64,
    qd_iops: f64,
    reopen_ms: f64,
    io_backend: String,
    roots: Vec<B256>,
    block_hashes: Vec<B256>,
    answers: QueryAnswers,
}

impl ArmReport {
    fn total_e2e_time(&self) -> Duration {
        self.exec_time + self.root_time + self.state_commit_time + self.archive_commit_time
    }

    fn e2e_tps(&self) -> f64 {
        self.total_txs as f64 / self.total_e2e_time().as_secs_f64()
    }

    fn ms_per_block(&self, d: Duration) -> f64 {
        d.as_secs_f64() * 1_000.0 / (self.blocks.max(1) as f64)
    }

    fn total_disk_bytes(&self) -> u64 {
        self.state_disk_bytes + self.archive_disk_bytes
    }

    fn write_amp_b_per_tx(&self) -> f64 {
        self.os_write_bytes as f64 / (self.total_txs.max(1) as f64)
    }

    fn to_json(&self) -> serde_json::Value {
        json!({
            "arm": self.name,
            "io_backend": self.io_backend,
            "blocks": self.blocks,
            "total_txs": self.total_txs,
            "e2e_tps": self.e2e_tps(),
            "exec_ms_per_block": self.ms_per_block(self.exec_time),
            "state_root_ms_per_block": self.ms_per_block(self.root_time),
            "state_commit_ms_per_block": self.ms_per_block(self.state_commit_time),
            "archive_commit_ms_per_block": self.ms_per_block(self.archive_commit_time),
            "total_disk_bytes": self.total_disk_bytes(),
            "state_disk_bytes": self.state_disk_bytes,
            "archive_disk_bytes": self.archive_disk_bytes,
            "archive_static_bytes": self.archive_static_bytes,
            "archive_index_bytes": self.archive_index_bytes,
            "os_write_bytes": self.os_write_bytes,
            "write_amp_bytes_per_tx": self.write_amp_b_per_tx(),
            "vm_rss_mib": self.vm_rss_kib as f64 / 1024.0,
            "vm_hwm_mib": self.vm_hwm_kib as f64 / 1024.0,
            "cold_qd1_p50_us": self.qd1_p50_us,
            "cold_qd1_p99_us": self.qd1_p99_us,
            "cold_qd_iops": self.qd_iops,
            "reopen_ms": self.reopen_ms,
        })
    }
}

fn main() {
    let args = BenchArgs::parse();
    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let threads = std::thread::available_parallelism().map_or(8, |n| n.get().min(16));
    let measured_txs = usize::try_from(args.blocks).unwrap() * args.txs_per_block;

    println!("=== Tempo 3-Arm E2E Benchmark: Storage v2 vs v3 vs v3 + v3-history ===");
    println!(
        "Config: bloat={} blocks={} txs/blk={} total_txs={} commit_batch={} queries={} qd={} threads={} dir={}",
        args.bloat,
        args.blocks,
        args.txs_per_block,
        measured_txs,
        args.commit_batch,
        args.queries,
        args.qd,
        threads,
        args.base_dir.display()
    );

    let (bloat_blocks, workload_blocks) = build_workload(
        chain_id,
        genesis_ts,
        args.bloat,
        args.blocks,
        args.txs_per_block,
    );
    let first_measured_bn = (bloat_blocks.len() as u64) + 1;

    // ==================== ARM A: --storage.v2 (MDBX + NippyJar + RocksDB) ====================
    let (arm_a, query_suite) = {
        let dir = make_temp_dir(&args.base_dir);
        let db_dir = dir.path().join("db");
        let sf_dir = dir.path().join("static_files");
        let rocks_dir = dir.path().join("rocksdb");
        let db = open_mdbx(&db_dir);
        let sf = StaticFileProvider::<TempoPrimitives>::read_write(&sf_dir).unwrap();
        let rocks = RocksDBProvider::builder(&rocks_dir)
            .with_default_tables()
            .build()
            .unwrap();
        let factory = make_provider_factory(db.clone(), sf.clone(), rocks.clone());
        let mut parent_hash = init_genesis(&factory).unwrap();
        ensure_v2_genesis_static(&sf, DEV.genesis_header(), parent_hash);
        let provider = BlockchainProvider::new(factory.clone()).unwrap();

        let mut next_tx = 0u64;
        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (rec, _, _, _) = execute_provider_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
                None,
            );
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            write_v2_archive_batch(&sf, &rocks, &[rec]);
        }

        let mut exec_time = Duration::ZERO;
        let mut root_time = Duration::ZERO;
        let mut state_commit_time = Duration::ZERO;
        let mut archive_commit_time = Duration::ZERO;
        let mut roots = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut block_hashes = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut executed_measured = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut pending = Vec::with_capacity(args.commit_batch);

        let io_before = read_proc_write_bytes();
        for (i, txs) in workload_blocks.iter().enumerate() {
            let bn = first_measured_bn + i as u64;
            let (rec, e, r, sc) = execute_provider_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                txs,
                None,
            );
            exec_time += e;
            root_time += r;
            state_commit_time += sc;
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            roots.push(rec.header.inner.state_root);
            block_hashes.push(rec.header_hash);
            executed_measured.push(rec.clone());
            pending.push(rec);

            if pending.len() >= args.commit_batch || i + 1 == workload_blocks.len() {
                let t_arch0 = Instant::now();
                write_v2_archive_batch(&sf, &rocks, &pending);
                archive_commit_time += t_arch0.elapsed();
                pending.clear();
            }
        }
        let t_flush0 = Instant::now();
        rocks.flush_and_compact().unwrap();
        archive_commit_time += t_flush0.elapsed();
        let io_after = read_proc_write_bytes();

        let state_disk_bytes = dir_size_bytes(&db_dir);
        let archive_static_bytes = dir_size_bytes(&sf_dir);
        let archive_index_bytes = dir_size_bytes(&rocks_dir);
        let archive_disk_bytes = archive_static_bytes + archive_index_bytes;
        let query_suite = QuerySuite::from_executed(&executed_measured, args.queries);

        drop(provider);
        drop(factory);
        drop(sf);
        drop(rocks);
        drop(db);

        let t_reopen0 = Instant::now();
        let db2 = open_mdbx(&db_dir);
        let sf2 = StaticFileProvider::<TempoPrimitives>::read_only(&sf_dir).unwrap();
        let rocks2 = RocksDBProvider::builder(&rocks_dir)
            .with_default_tables()
            .with_read_only(true)
            .build()
            .unwrap();
        let reopen_ms = t_reopen0.elapsed().as_secs_f64() * 1_000.0;

        let (answers, qd1_p50_us, qd1_p99_us, qd_iops) =
            run_v2_cold_queries(&sf2, &rocks2, &sf_dir, &rocks_dir, &query_suite, args.qd);
        let (vm_rss_kib, vm_hwm_kib) = read_rss_and_hwm_kib();
        drop(db2);

        let report = ArmReport {
            name: "Arm A (--storage.v2: MDBX+Nippy+Rocks)",
            blocks: args.blocks,
            total_txs: measured_txs,
            exec_time,
            root_time,
            state_commit_time,
            archive_commit_time,
            state_disk_bytes,
            archive_disk_bytes,
            archive_static_bytes,
            archive_index_bytes,
            os_write_bytes: io_after.saturating_sub(io_before),
            vm_rss_kib,
            vm_hwm_kib,
            qd1_p50_us,
            qd1_p99_us,
            qd_iops,
            reopen_ms,
            io_backend: "mmap+RocksDB".to_owned(),
            roots,
            block_hashes,
            answers,
        };
        (report, query_suite)
    };

    // ==================== ARM B: --storage.v3 (evmdb + NippyJar + RocksDB) ====================
    let arm_b = {
        let dir = make_temp_dir(&args.base_dir);
        let evmdb_dir = dir.path().join("evmdb");
        let sf_dir = dir.path().join("static_files");
        let rocks_dir = dir.path().join("rocksdb");
        let db = Arc::new(TempoDbEnv::open(&evmdb_dir).unwrap());
        let sf = StaticFileProvider::<TempoPrimitives>::read_write(&sf_dir).unwrap();
        let rocks = RocksDBProvider::builder(&rocks_dir)
            .with_default_tables()
            .build()
            .unwrap();
        let factory = make_provider_factory(db.clone(), sf.clone(), rocks.clone());
        let mut parent_hash = init_genesis(&factory).unwrap();
        ensure_v2_genesis_static(&sf, DEV.genesis_header(), parent_hash);
        let provider = BlockchainProvider::new(factory.clone()).unwrap();
        let (mut pr, _) = {
            let tx = db.tx().unwrap();
            TempoDbParallelRoot::from_db_tx_with_capacities(&tx, 4_096, 16_384, threads).unwrap()
        };

        let mut next_tx = 0u64;
        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (rec, _, _, _) = execute_provider_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
                Some(&mut pr),
            );
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            write_v2_archive_batch(&sf, &rocks, &[rec]);
        }

        let mut exec_time = Duration::ZERO;
        let mut root_time = Duration::ZERO;
        let mut state_commit_time = Duration::ZERO;
        let mut archive_commit_time = Duration::ZERO;
        let mut roots = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut block_hashes = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut pending = Vec::with_capacity(args.commit_batch);

        let io_before = read_proc_write_bytes();
        for (i, txs) in workload_blocks.iter().enumerate() {
            let bn = first_measured_bn + i as u64;
            let (rec, e, r, sc) = execute_provider_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                txs,
                Some(&mut pr),
            );
            exec_time += e;
            root_time += r;
            state_commit_time += sc;
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            let last_root = rec.header.inner.state_root;
            let last_hash = rec.header_hash;
            roots.push(last_root);
            block_hashes.push(last_hash);
            pending.push(rec);

            if pending.len() >= args.commit_batch || i + 1 == workload_blocks.len() {
                let t_arch0 = Instant::now();
                write_v2_archive_batch(&sf, &rocks, &pending);
                archive_commit_time += t_arch0.elapsed();
                pending.clear();

                let t_cp0 = Instant::now();
                db.flush_checkpoint(bn, last_hash, last_root, bn).unwrap();
                state_commit_time += t_cp0.elapsed();
            }
        }
        let t_flush0 = Instant::now();
        rocks.flush_and_compact().unwrap();
        archive_commit_time += t_flush0.elapsed();
        let io_after = read_proc_write_bytes();

        let state_disk_bytes = dir_size_bytes(&evmdb_dir);
        let archive_static_bytes = dir_size_bytes(&sf_dir);
        let archive_index_bytes = dir_size_bytes(&rocks_dir);
        let archive_disk_bytes = archive_static_bytes + archive_index_bytes;

        assert!(!dir.path().join("db").join("mdbx.dat").exists());
        drop(provider);
        drop(factory);
        drop(sf);
        drop(rocks);
        drop(db);

        let t_reopen0 = Instant::now();
        let db2 = Arc::new(TempoDbEnv::open(&evmdb_dir).unwrap());
        let sf2 = StaticFileProvider::<TempoPrimitives>::read_only(&sf_dir).unwrap();
        let rocks2 = RocksDBProvider::builder(&rocks_dir)
            .with_default_tables()
            .with_read_only(true)
            .build()
            .unwrap();
        let reopen_ms = t_reopen0.elapsed().as_secs_f64() * 1_000.0;

        let (answers, qd1_p50_us, qd1_p99_us, qd_iops) =
            run_v2_cold_queries(&sf2, &rocks2, &sf_dir, &rocks_dir, &query_suite, args.qd);
        let (vm_rss_kib, vm_hwm_kib) = read_rss_and_hwm_kib();
        drop(db2);

        ArmReport {
            name: "Arm B (--storage.v3: evmdb+Nippy+Rocks)",
            blocks: args.blocks,
            total_txs: measured_txs,
            exec_time,
            root_time,
            state_commit_time,
            archive_commit_time,
            state_disk_bytes,
            archive_disk_bytes,
            archive_static_bytes,
            archive_index_bytes,
            os_write_bytes: io_after.saturating_sub(io_before),
            vm_rss_kib,
            vm_hwm_kib,
            qd1_p50_us,
            qd1_p99_us,
            qd_iops,
            reopen_ms,
            io_backend: "evmdb+mmap+RocksDB".to_owned(),
            roots,
            block_hashes,
            answers,
        }
    };

    // ==================== ARM C: --storage.v3 --storage.v3-history (ZERO MDBX/RocksDB/NippyJar) ====================
    let arm_c = {
        let dir = make_temp_dir(&args.base_dir);
        let evmdb_dir = dir.path().join("evmdb");
        let archive_dir = dir.path().join("evmdb-archive");
        let db = Arc::new(TempoDbEnv::open(&evmdb_dir).unwrap());
        let archive_cfg = TempoArchiveConfig::default().with_read_pool_rings(threads);
        let archive = Arc::new(
            TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg.clone()).unwrap(),
        );
        db.attach_archive(Arc::clone(&archive));

        let (mut pr, mut parent_hash) = seed_arm_c_genesis(&db, &archive, threads);
        let mut next_tx = 0u64;

        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (rec, _, _, _) = execute_arm_c_block(
                &db,
                &evm_config,
                &mut pr,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
            );
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            archive.append_block(&rec.as_archive_input()).unwrap();
            db.flush_checkpoint(bn, rec.header_hash, rec.header.inner.state_root, bn)
                .unwrap();
        }

        let mut exec_time = Duration::ZERO;
        let mut root_time = Duration::ZERO;
        let mut state_commit_time = Duration::ZERO;
        let mut archive_commit_time = Duration::ZERO;
        let mut roots = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut block_hashes = Vec::with_capacity(usize::try_from(args.blocks).unwrap());
        let mut pending = Vec::with_capacity(args.commit_batch);

        let io_before = read_proc_write_bytes();
        for (i, txs) in workload_blocks.iter().enumerate() {
            let bn = first_measured_bn + i as u64;
            let (rec, e, r, sc) = execute_arm_c_block(
                &db,
                &evm_config,
                &mut pr,
                bn,
                next_tx,
                parent_hash,
                genesis_ts + bn * 2,
                txs,
            );
            exec_time += e;
            root_time += r;
            state_commit_time += sc;
            next_tx += rec.txs.len() as u64;
            parent_hash = rec.header_hash;
            let last_root = rec.header.inner.state_root;
            let last_hash = rec.header_hash;
            roots.push(last_root);
            block_hashes.push(last_hash);
            pending.push(rec);

            if pending.len() >= args.commit_batch || i + 1 == workload_blocks.len() {
                let t_arch0 = Instant::now();
                let inputs: Vec<_> = pending
                    .iter()
                    .map(ExecutedArchiveBlock::as_archive_input)
                    .collect();
                archive.append_blocks_batch(&inputs).unwrap();
                archive_commit_time += t_arch0.elapsed();
                pending.clear();

                let t_cp0 = Instant::now();
                db.flush_checkpoint(bn, last_hash, last_root, bn).unwrap();
                state_commit_time += t_cp0.elapsed();
            }
        }
        let t_flush0 = Instant::now();
        archive.flush_all_indices().unwrap();
        archive_commit_time += t_flush0.elapsed();
        let io_after = read_proc_write_bytes();

        // Enforce ZERO legacy engines on disk in Arm C.
        assert!(!dir.path().join("db").exists(), "Arm C must have ZERO MDBX");
        assert!(
            !dir.path().join("rocksdb").exists(),
            "Arm C must have ZERO RocksDB"
        );
        assert!(
            !dir.path().join("static_files").exists(),
            "Arm C must have ZERO NippyJar static_files"
        );
        assert!(archive_dir.join(ARCHIVE_MANIFEST_FILENAME).exists());

        let state_disk_bytes = dir_size_bytes(&evmdb_dir);
        let archive_stats = archive.stats_summary().unwrap();
        let archive_static_bytes = archive_stats.static_disk_bytes;
        let archive_index_bytes = archive_stats.index_disk_bytes;
        let archive_disk_bytes = dir_size_bytes(&archive_dir);

        db.detach_archive();
        drop(archive);
        drop(db);

        let t_reopen0 = Instant::now();
        let db2 = Arc::new(TempoDbEnv::open(&evmdb_dir).unwrap());
        let archive2 =
            Arc::new(TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg).unwrap());
        db2.attach_archive(Arc::clone(&archive2));
        let reopen_ms = t_reopen0.elapsed().as_secs_f64() * 1_000.0;

        assert_eq!(archive2.stats_summary().unwrap().l0_entries, 0);
        assert_eq!(archive2.evmdb_replay_range().unwrap(), None);
        let io_backend = archive2.active_io_backend().as_str().to_owned();

        let (answers, qd1_p50_us, qd1_p99_us, qd_iops) =
            run_arm_c_cold_queries(&archive2, &query_suite, args.qd, threads);
        let (vm_rss_kib, vm_hwm_kib) = read_rss_and_hwm_kib();
        db2.detach_archive();
        drop(archive2);
        drop(db2);

        ArmReport {
            name: "Arm C (--storage.v3 + v3-history)",
            blocks: args.blocks,
            total_txs: measured_txs,
            exec_time,
            root_time,
            state_commit_time,
            archive_commit_time,
            state_disk_bytes,
            archive_disk_bytes,
            archive_static_bytes,
            archive_index_bytes,
            os_write_bytes: io_after.saturating_sub(io_before),
            vm_rss_kib,
            vm_hwm_kib,
            qd1_p50_us,
            qd1_p99_us,
            qd_iops,
            reopen_ms,
            io_backend,
            roots,
            block_hashes,
            answers,
        }
    };

    // ==================== 100% Bit-Exact Parity Assertions ====================
    assert_eq!(
        arm_a.roots, arm_b.roots,
        "Arm A vs Arm B state_root mismatch!"
    );
    assert_eq!(
        arm_a.roots, arm_c.roots,
        "Arm A vs Arm C state_root mismatch!"
    );
    assert_eq!(
        arm_a.block_hashes, arm_b.block_hashes,
        "Arm A vs Arm B block_hash mismatch!"
    );
    assert_eq!(
        arm_a.block_hashes, arm_c.block_hashes,
        "Arm A vs Arm C block_hash mismatch!"
    );
    assert_eq!(
        arm_a.answers, arm_b.answers,
        "Arm A vs Arm B archive query parity mismatch!"
    );
    assert_eq!(
        arm_a.answers, arm_c.answers,
        "Arm A vs Arm C archive query parity mismatch!"
    );

    println!();
    println!(
        "BIT-EXACT VERIFIED: All {} blocks (state_root + block_hash) and all {} archive queries across all 9 classes matched 100% across Arms A, B, and C!",
        args.blocks,
        query_suite.total_queries()
    );
    println!("Final block state_root: {:?}", arm_a.roots.last().unwrap());
    println!();

    println!(
        "{:<40} | {:>9} | {:>8} | {:>8} | {:>8} | {:>8} | {:>9} | {:>9} | {:>9}",
        "Arm",
        "E2E TPS",
        "Exec ms",
        "Root ms",
        "StCmt ms",
        "ArCmt ms",
        "Disk MiB",
        "WA B/tx",
        "Reopen ms"
    );
    println!("{}", "-".repeat(130));
    for m in [&arm_a, &arm_b, &arm_c] {
        println!(
            "{:<40} | {:>9.1} | {:>8.2} | {:>8.2} | {:>8.2} | {:>8.2} | {:>9.2} | {:>9.1} | {:>9.2}",
            m.name,
            m.e2e_tps(),
            m.ms_per_block(m.exec_time),
            m.ms_per_block(m.root_time),
            m.ms_per_block(m.state_commit_time),
            m.ms_per_block(m.archive_commit_time),
            m.total_disk_bytes() as f64 / (1024.0 * 1024.0),
            m.write_amp_b_per_tx(),
            m.reopen_ms,
        );
    }

    println!();
    println!(
        "{:<40} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>9} | {:>18}",
        "Arm",
        "State MiB",
        "Arch MiB",
        "QD1 p50 us",
        "QD1 p99 us",
        "QD128 IOPS",
        "VmHWM MiB",
        "I/O Backend"
    );
    println!("{}", "-".repeat(135));
    for m in [&arm_a, &arm_b, &arm_c] {
        println!(
            "{:<40} | {:>10.2} | {:>10.2} | {:>10.1} | {:>10.1} | {:>10.0} | {:>9.1} | {:>18}",
            m.name,
            m.state_disk_bytes as f64 / (1024.0 * 1024.0),
            m.archive_disk_bytes as f64 / (1024.0 * 1024.0),
            m.qd1_p50_us,
            m.qd1_p99_us,
            m.qd_iops,
            m.vm_hwm_kib as f64 / 1024.0,
            m.io_backend,
        );
    }

    if let Some(ref json_path) = args.json_out {
        let payload = json!({
            "config": {
                "bloat": args.bloat,
                "blocks": args.blocks,
                "txs_per_block": args.txs_per_block,
                "commit_batch": args.commit_batch,
                "queries": query_suite.total_queries(),
                "qd": args.qd,
                "threads": threads,
            },
            "parity_verified": true,
            "final_state_root": format!("{:?}", arm_a.roots.last().unwrap()),
            "arms": [arm_a.to_json(), arm_b.to_json(), arm_c.to_json()],
        });
        let text = serde_json::to_string_pretty(&payload).expect("serialize benchmark json");
        fs::write(json_path, text).expect("write --json-out");
        println!(
            "
Wrote JSON report to {}",
            json_path.display()
        );
    }
}
