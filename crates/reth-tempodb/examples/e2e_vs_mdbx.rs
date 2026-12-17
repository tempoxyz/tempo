//! Head-to-head real Tempo E2E benchmark:
//!   Arm A: Stock MDBX + reth MPT state root
//!   Arm B: TempoDbEnv (zero libmdbx, 256-way sharded CoW MVCC + io_uring WAL) + reth MPT state root
//!   Arm C: TempoDbEnv + TempoDbParallelRoot (16-shard AVX-512F Keccak-256 ParallelR3 + WorkerPool)
//!
//! Runs real signed Tempo TIP-20 transfer / transferWithMemo transactions through real
//! `TempoEvmConfig` + `BlockchainProvider` + `ProviderFactory` and asserts 100% bit-exact
//! identical `state_root` and `block_hash` across all 3 arms plus durable restart recovery!

use std::{
    num::NonZeroU64,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::MnemonicBuilder;
use alloy_sol_types::SolCall;
use reth_chainspec::EthChainSpec;
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::{
    cursor::DbDupCursorRO,
    database::Database,
    database_metrics::DatabaseMetrics,
    models::ClientVersion,
    tables::{PlainAccountState, PlainStorageState},
    transaction::DbTx,
};
use reth_db_common::init::init_genesis;
use reth_evm::{BlockExecutor, ConfigureEvm, database::StateProviderDatabase};
use reth_execution_types::ExecutionOutcome;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_primitives_traits::{Block as _, SealedBlock, SignerRecoverable};
use reth_provider::{
    BlockHashReader, BlockWriter, HeaderProvider, OriginalValuesKnown, ProviderFactory,
    StateProviderFactory, StateRootProvider, StateWriteConfig, StateWriter, TrieWriter,
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider},
};
use reth_storage_api::EvmStateProviderAdapter;
use reth_tasks::Runtime;
use reth_tempodb::{TempoDbEnv, TempoDbParallelRoot};
use reth_trie::{HashedPostState, KeccakKeyHasher};
use tempfile::TempDir;
use tempo_chainspec::spec::{DEV, TEMPO_T1_BASE_FEE};
use tempo_contracts::precompiles::ITIP20;
use tempo_evm::TempoEvmConfig;
use tempo_node::node::TempoNode;
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::{
    Block as TempoBlock, BlockBody as TempoBlockBody, TempoHeader, TempoTransaction,
    TempoTxEnvelope,
    transaction::{Call, TEMPO_EXPIRING_NONCE_KEY},
};

const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";
const BLOAT_CHUNK_TXS: usize = 2_000;

struct BenchArgs {
    bloat: usize,
    blocks: u64,
    txs_per_block: usize,
    base_dir: String,
}

impl BenchArgs {
    fn parse() -> Self {
        let mut bloat = 2_000usize;
        let mut blocks = 10u64;
        let mut txs_per_block = 500usize;
        let mut base_dir = "/mnt/nanocodex-scratch/work".to_owned();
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
                "--dir" if i + 1 < args.len() => {
                    base_dir = args[i + 1].clone();
                    i += 2;
                }
                _ => i += 1,
            }
        }
        Self {
            bloat,
            blocks,
            txs_per_block,
            base_dir,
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

fn read_proc_write_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/io") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("write_bytes:") {
            return rest.trim().parse::<u64>().unwrap_or(0);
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

#[derive(Debug, Default, Clone, Copy)]
struct CommitBreakdown {
    seal: Duration,
    insert_block: Duration,
    write_state: Duration,
    write_hashed: Duration,
    write_trie: Duration,
    tx_commit: Duration,
}

impl CommitBreakdown {
    fn add(&mut self, other: Self) {
        self.seal += other.seal;
        self.insert_block += other.insert_block;
        self.write_state += other.write_state;
        self.write_hashed += other.write_hashed;
        self.write_trie += other.write_trie;
        self.tx_commit += other.tx_commit;
    }
}

#[derive(Debug, Default)]
struct ArmMetrics {
    name: &'static str,
    exec_time: Duration,
    root_time: Duration,
    commit_time: Duration,
    commit_bd: CommitBreakdown,
    total_txs: usize,
    roots: Vec<B256>,
    block_hashes: Vec<B256>,
    disk_bytes_written: u64,
    checkpoints: u64,
    warm_read_us: f64,
    cold_read_us: f64,
}

impl ArmMetrics {
    fn total_time(&self) -> Duration {
        self.exec_time + self.root_time + self.commit_time
    }

    fn e2e_tps(&self) -> f64 {
        self.total_txs as f64 / self.total_time().as_secs_f64()
    }

    fn write_amp_b_per_tx(&self) -> f64 {
        self.disk_bytes_written as f64 / self.total_txs as f64
    }
}

fn measure_read_latency<DB: Database>(db: &DB, addrs: &[Address]) -> f64 {
    let t0 = Instant::now();
    let ro = db.tx().unwrap();
    let mut cur = ro.cursor_dup_read::<PlainStorageState>().unwrap();
    let mut count = 0usize;
    for &addr in addrs {
        let _ = ro.get::<PlainAccountState>(addr).unwrap();
        let _ = cur
            .seek_by_key_subkey(PATH_USD_ADDRESS, B256::left_padding_from(addr.as_slice()))
            .unwrap();
        count += 2;
    }
    (t0.elapsed().as_secs_f64() * 1_000_000.0) / (count as f64)
}

fn build_workload(
    chain_id: u64,
    genesis_ts: u64,
    bloat_recipients: usize,
    num_blocks: u64,
    txs_per_block: usize,
) -> (
    Vec<Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>>>,
    Vec<Vec<alloy_consensus::transaction::Recovered<TempoTxEnvelope>>>,
    Vec<Address>,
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

    let recipients: Vec<Address> = (0..bloat_recipients)
        .map(|i| {
            let mut raw = [0u8; 20];
            raw[12..20].copy_from_slice(&(0x1000_0000u64 + i as u64).to_be_bytes());
            Address::from(raw)
        })
        .collect();

    // Split pre-bloat into chunks of BLOAT_CHUNK_TXS per setup block.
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
    let mut blocks = Vec::with_capacity(num_blocks as usize);
    for b in 0..num_blocks {
        let block_num = first_measured_block + b;
        let ts = genesis_ts + block_num * 2;
        let mut txs = Vec::with_capacity(txs_per_block);
        for j in 0..txs_per_block {
            let sender = &signers[(j + b as usize) % signers.len()];
            let to = if j % 4 == 0 {
                let mut raw = [0u8; 20];
                raw[12..20].copy_from_slice(
                    &(0x2000_0000u64 + b * (txs_per_block as u64) + j as u64).to_be_bytes(),
                );
                Address::from(raw)
            } else {
                recipients[(j * 17 + (b as usize) * 31) % recipients.len()]
            };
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
            txs.push(sign_tip20_tx(sender, chain_id, input, ts + 30));
        }
        blocks.push(txs);
    }

    (bloat_blocks, blocks, recipients)
}

fn execute_and_commit_block<DB>(
    factory: &ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>>,
    provider: &BlockchainProvider<NodeTypesWithDBAdapter<TempoNode, DB>>,
    evm_config: &TempoEvmConfig,
    block_num: u64,
    parent_hash: B256,
    ts: u64,
    txs: &[alloy_consensus::transaction::Recovered<TempoTxEnvelope>],
    parallel_root: Option<&mut TempoDbParallelRoot>,
) -> (B256, B256, Duration, Duration, Duration, CommitBreakdown)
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
    let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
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

    let t_commit0 = Instant::now();
    let t_seal0 = Instant::now();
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
    let seal = t_seal0.elapsed();

    let pw = factory.provider_rw().unwrap();
    let t1 = Instant::now();
    pw.insert_block(&recovered).unwrap();
    let insert_block = t1.elapsed();

    let t2 = Instant::now();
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
    let write_state = t2.elapsed();

    let t3 = Instant::now();
    pw.write_hashed_state(&hashed.into_sorted()).unwrap();
    let write_hashed = t3.elapsed();

    let t4 = Instant::now();
    if let Some(updates) = updates_opt {
        pw.write_trie_updates(updates).unwrap();
    }
    let write_trie = t4.elapsed();

    let t5 = Instant::now();
    pw.commit().unwrap();
    let tx_commit = t5.elapsed();

    let commit_dur = t_commit0.elapsed();
    let bd = CommitBreakdown {
        seal,
        insert_block,
        write_state,
        write_hashed,
        write_trie,
        tx_commit,
    };

    (root, block_hash, exec_dur, root_dur, commit_dur, bd)
}

fn main() {
    let args = BenchArgs::parse();
    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(16))
        .unwrap_or(8);

    println!("=== Tempo E2E Head-to-Head Benchmark: MDBX vs TempoDbEnv vs TempoDbEnv+ParallelR3 ===");
    println!(
        "Workload: {} bloat accounts + {} blocks x {} signed TIP-20 txs = {} measured txs (R3 threads={}, dir={})",
        args.bloat,
        args.blocks,
        args.txs_per_block,
        args.blocks as usize * args.txs_per_block,
        threads,
        args.base_dir
    );

    let (bloat_blocks, workload_blocks, recipients) = build_workload(
        chain_id,
        genesis_ts,
        args.bloat,
        args.blocks,
        args.txs_per_block,
    );
    let read_probe_addrs = &recipients[..recipients.len().min(500)];
    let first_measured_bn = (bloat_blocks.len() as u64) + 1;
    let last_bn = first_measured_bn + args.blocks - 1;


    // ======================== ARM A: Stock MDBX ========================
    let arm_a = {
        let dir = make_temp_dir(&args.base_dir);
        let db = open_mdbx(&dir.path().join("db"));
        let factory = make_provider_factory(db.clone(), dir.path());
        let mut parent_hash = init_genesis(&factory).unwrap();
        let provider = BlockchainProvider::new(factory.clone()).unwrap();

        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (_, h, _, _, _, _) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
                None,
            );
            parent_hash = h;
        }

        let mut m = ArmMetrics {
            name: "Arm A: Stock MDBX + reth MPT",
            total_txs: args.blocks as usize * args.txs_per_block,
            ..Default::default()
        };

        let io_before = read_proc_write_bytes();
        let dir_before = dir_size_bytes(&dir.path().join("db"));
        for (i, txs) in workload_blocks.iter().enumerate() {
            let block_num = first_measured_bn + i as u64;
            let (root, hash, e, r, c, bd) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                block_num,
                parent_hash,
                genesis_ts + block_num * 2,
                txs,
                None,
            );
            m.exec_time += e;
            m.root_time += r;
            m.commit_time += c;
            m.commit_bd.add(bd);
            m.roots.push(root);
            m.block_hashes.push(hash);
            parent_hash = hash;
        }
        let io_after = read_proc_write_bytes();
        let dir_after = dir_size_bytes(&dir.path().join("db"));
        m.disk_bytes_written = io_after
            .saturating_sub(io_before)
            .max(dir_after.saturating_sub(dir_before));
        m.warm_read_us = measure_read_latency(&db, read_probe_addrs);

        drop(provider);
        drop(factory);
        drop(db);
        let db2 = open_mdbx(&dir.path().join("db"));
        m.cold_read_us = measure_read_latency(&db2, read_probe_addrs);
        m
    };

    // ======================== ARM B: TempoDbEnv + reth MPT ========================
    let arm_b = {
        let dir = make_temp_dir(&args.base_dir);
        let db = Arc::new(TempoDbEnv::open(&dir.path().join("evmdb")).unwrap());
        let factory = make_provider_factory(db.clone(), dir.path());
        let mut parent_hash = init_genesis(&factory).unwrap();
        let provider = BlockchainProvider::new(factory.clone()).unwrap();

        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (_, h, _, _, _, _) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
                None,
            );
            parent_hash = h;
        }

        let mut m = ArmMetrics {
            name: "Arm B: TempoDbEnv + reth MPT",
            total_txs: args.blocks as usize * args.txs_per_block,
            ..Default::default()
        };

        let tel_before = db.telemetry();
        let ckpt_before = db.checkpoints();
        for (i, txs) in workload_blocks.iter().enumerate() {
            let block_num = first_measured_bn + i as u64;
            let (root, hash, e, r, c, bd) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                block_num,
                parent_hash,
                genesis_ts + block_num * 2,
                txs,
                None,
            );
            m.exec_time += e;
            m.root_time += r;
            m.commit_time += c;
            m.commit_bd.add(bd);
            m.roots.push(root);
            m.block_hashes.push(hash);
            parent_hash = hash;
        }
        db.checkpoint().unwrap();
        let tel_after = db.telemetry();
        m.disk_bytes_written = (tel_after.flush_bytes_written + tel_after.compaction_bytes_written)
            .saturating_sub(tel_before.flush_bytes_written + tel_before.compaction_bytes_written);
        m.checkpoints = db.checkpoints() - ckpt_before;
        m.warm_read_us = measure_read_latency(&*db, read_probe_addrs);

        assert!(!dir.path().join("db").join("mdbx.dat").exists());
        drop(provider);
        drop(factory);
        drop(db);
        let db2 = Arc::new(TempoDbEnv::open(&dir.path().join("evmdb")).unwrap());
        m.cold_read_us = measure_read_latency(&*db2, read_probe_addrs);
        let f2 = make_provider_factory(db2, dir.path());
        let p2 = BlockchainProvider::new(f2).unwrap();
        assert_eq!(
            p2.header_by_number(last_bn).unwrap().unwrap().inner.state_root,
            *m.roots.last().unwrap()
        );
        assert_eq!(
            p2.block_hash(last_bn).unwrap().unwrap(),
            *m.block_hashes.last().unwrap()
        );
        m
    };

    // ======================== ARM C: TempoDbEnv + ParallelR3 ========================
    let arm_c = {
        let dir = make_temp_dir(&args.base_dir);
        let db = Arc::new(TempoDbEnv::open(&dir.path().join("evmdb")).unwrap());
        let factory = make_provider_factory(db.clone(), dir.path());
        let mut parent_hash = init_genesis(&factory).unwrap();
        let provider = BlockchainProvider::new(factory.clone()).unwrap();

        let (mut pr, _) = {
            let tx = db.tx().unwrap();
            TempoDbParallelRoot::from_db_tx(&tx, threads).unwrap()
        };

        for (idx, btxs) in bloat_blocks.iter().enumerate() {
            let bn = (idx as u64) + 1;
            let (_, h, _, _, _, _) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                bn,
                parent_hash,
                genesis_ts + bn * 2,
                btxs,
                Some(&mut pr),
            );
            parent_hash = h;
        }

        let mut m = ArmMetrics {
            name: "Arm C: TempoDbEnv + ParallelR3",
            total_txs: args.blocks as usize * args.txs_per_block,
            ..Default::default()
        };

        let tel_before = db.telemetry();
        let ckpt_before = db.checkpoints();
        for (i, txs) in workload_blocks.iter().enumerate() {
            let block_num = first_measured_bn + i as u64;
            let (root, hash, e, r, c, bd) = execute_and_commit_block(
                &factory,
                &provider,
                &evm_config,
                block_num,
                parent_hash,
                genesis_ts + block_num * 2,
                txs,
                Some(&mut pr),
            );
            m.exec_time += e;
            m.root_time += r;
            m.commit_time += c;
            m.commit_bd.add(bd);
            m.roots.push(root);
            m.block_hashes.push(hash);
            parent_hash = hash;
        }
        db.checkpoint().unwrap();
        let tel_after = db.telemetry();
        m.disk_bytes_written = (tel_after.flush_bytes_written + tel_after.compaction_bytes_written)
            .saturating_sub(tel_before.flush_bytes_written + tel_before.compaction_bytes_written);
        m.checkpoints = db.checkpoints() - ckpt_before;
        m.warm_read_us = measure_read_latency(&*db, read_probe_addrs);

        assert!(!dir.path().join("db").join("mdbx.dat").exists());
        drop(provider);
        drop(factory);
        drop(db);
        let db2 = Arc::new(TempoDbEnv::open(&dir.path().join("evmdb")).unwrap());
        m.cold_read_us = measure_read_latency(&*db2, read_probe_addrs);
        let f2 = make_provider_factory(db2, dir.path());
        let p2 = BlockchainProvider::new(f2).unwrap();
        assert_eq!(
            p2.header_by_number(last_bn).unwrap().unwrap().inner.state_root,
            *m.roots.last().unwrap()
        );
        assert_eq!(
            p2.block_hash(last_bn).unwrap().unwrap(),
            *m.block_hashes.last().unwrap()
        );
        m
    };

    assert_eq!(arm_a.roots, arm_b.roots, "Arm A vs Arm B state_root mismatch!");
    assert_eq!(arm_a.roots, arm_c.roots, "Arm A vs Arm C state_root mismatch!");
    assert_eq!(arm_a.block_hashes, arm_b.block_hashes, "Arm A vs Arm B block hash mismatch!");
    assert_eq!(arm_a.block_hashes, arm_c.block_hashes, "Arm A vs Arm C block hash mismatch!");

    println!(
        "BIT-EXACT VERIFIED: All {} blocks produced identical state_root & block_hash across Arms A, B, C!",
        args.blocks
    );
    println!("Final block state_root: {:?}", arm_a.roots.last().unwrap());
    println!();
    println!(
        "{:<32} | {:>10} | {:>9} | {:>9} | {:>9} | {:>9} | {:>8} | {:>8} | {:>10}",
        "Arm", "E2E TPS", "Total ms", "Exec ms", "Root ms", "Commit ms", "Warm us", "Cold us", "WA (B/tx)"
    );
    println!("{}", "-".repeat(126));
    for m in [&arm_a, &arm_b, &arm_c] {
        println!(
            "{:<32} | {:>10.1} | {:>9.2} | {:>9.2} | {:>9.2} | {:>9.2} | {:>8.2} | {:>8.2} | {:>10.1}",
            m.name,
            m.e2e_tps(),
            m.total_time().as_secs_f64() * 1000.0,
            m.exec_time.as_secs_f64() * 1000.0,
            m.root_time.as_secs_f64() * 1000.0,
            m.commit_time.as_secs_f64() * 1000.0,
            m.warm_read_us,
            m.cold_read_us,
            m.write_amp_b_per_tx(),
        );
    }
    println!();
    println!("Commit sub-phase breakdown (ms):");
    println!(
        "{:<32} | {:>8} | {:>8} | {:>9} | {:>9} | {:>9} | {:>9} | {:>5}",
        "Arm", "seal", "ins_blk", "wr_state", "wr_hash", "wr_trie", "wal_cmt", "ckpts"
    );
    println!("{}", "-".repeat(106));
    for m in [&arm_a, &arm_b, &arm_c] {
        let b = m.commit_bd;
        println!(
            "{:<32} | {:>8.2} | {:>8.2} | {:>9.2} | {:>9.2} | {:>9.2} | {:>9.2} | {:>5}",
            m.name,
            b.seal.as_secs_f64() * 1000.0,
            b.insert_block.as_secs_f64() * 1000.0,
            b.write_state.as_secs_f64() * 1000.0,
            b.write_hashed.as_secs_f64() * 1000.0,
            b.write_trie.as_secs_f64() * 1000.0,
            b.tx_commit.as_secs_f64() * 1000.0,
            m.checkpoints,
        );
    }
    println!();
    println!(
        "Speedup Arm B vs Arm A (E2E TPS): {:.2}x | Arm C vs Arm A (E2E TPS): {:.2}x | State-Root Speedup C vs A: {:.2}x | Commit Speedup C vs A: {:.2}x | WA Reduction C vs A: {:.2}x",
        arm_b.e2e_tps() / arm_a.e2e_tps(),
        arm_c.e2e_tps() / arm_a.e2e_tps(),
        arm_a.root_time.as_secs_f64() / arm_c.root_time.as_secs_f64(),
        arm_a.commit_time.as_secs_f64() / arm_c.commit_time.as_secs_f64(),
        arm_a.write_amp_b_per_tx() / arm_c.write_amp_b_per_tx().max(1.0),
    );
}
