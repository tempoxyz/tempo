//! Differential parity test suite comparing `TempoDbEnv` (ZERO libmdbx) against
//! stock `reth_db::DatabaseEnv` (MDBX), plus real `TempoNode` / `BlockchainProvider`
//! genesis + EVM execution + state_root + crash/restart parity.

use std::{
    num::NonZeroU64,
    sync::Arc,
};

use alloy_consensus::{Header, transaction::SignerRecoverable};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::MnemonicBuilder;
use alloy_sol_types::SolCall;
use reth_chainspec::EthChainSpec;
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::{
    cursor::{DbCursorRO, DbCursorRW, DbDupCursorRO, DbDupCursorRW},
    database::Database,
    database_metrics::DatabaseMetrics,
    models::{BlockNumberAddress, ClientVersion},
    tables::{
        AccountsTrie, Bytecodes, HashedStorages, Headers, PlainAccountState, PlainStorageState,
        StorageChangeSets, StoragesTrie,
    },
    transaction::{DbTx, DbTxMut},
};
use reth_evm::{BlockExecutor, ConfigureEvm, database::StateProviderDatabase};
use reth_execution_types::ExecutionOutcome;
use reth_primitives_traits::{Account, Block as _, Bytecode, SealedBlock, StorageEntry};
use reth_storage_api::EvmStateProviderAdapter;
use reth_db_common::init::init_genesis;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_provider::{
    BlockHashReader, BlockWriter, HeaderProvider, OriginalValuesKnown, ProviderFactory,
    StateProviderFactory, StateRootProvider, StateWriteConfig, StateWriter, TrieWriter,
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider},
};
use reth_tasks::Runtime;
use reth_tempodb::{SUPERBLOCK_FILENAME, TempoDbConfig, TempoDbEnv, TempoDbParallelRoot};
use reth_trie_common::{BranchNodeCompact, Nibbles, StorageTrieEntry, StoredNibbles, StoredNibblesSubKey};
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

fn open_mdbx(dir: &std::path::Path) -> DatabaseEnv {
    let mut db = DatabaseEnv::open(
        dir,
        DatabaseEnvKind::RW,
        DatabaseArguments::new(ClientVersion::default()),
    )
    .expect("open mdbx");
    db.create_tables().expect("create tables");
    db
}

fn diff_normal_ops<DB: Database>(db: &DB) -> Vec<String> {
    let mut log = Vec::new();
    let tx = db.tx_mut().unwrap();

    // PlainAccountState: put, get, get_by_encoded_key, cursor ops
    for i in 1u8..=8 {
        let addr = Address::repeat_byte(i);
        let acct = Account {
            nonce: u64::from(i) * 10,
            balance: U256::from(u64::from(i) * 1000),
            bytecode_hash: None,
            ..Default::default()
        };
        tx.put::<PlainAccountState>(addr, acct).unwrap();
    }

    // Delete one, upsert one via cursor, insert duplicate check, append order check
    assert!(tx.delete::<PlainAccountState>(Address::repeat_byte(3), None).unwrap());
    assert!(!tx.delete::<PlainAccountState>(Address::repeat_byte(99), None).unwrap());

    {
        let mut cur = tx.cursor_write::<PlainAccountState>().unwrap();
        let dup_res = cur.insert(
            Address::repeat_byte(1),
            &Account {
                nonce: 999,
                ..Default::default()
            },
        );
        log.push(format!("insert_dup_err={}", dup_res.is_err()));

        let ooo_res = cur.append(
            Address::repeat_byte(2),
            &Account {
                nonce: 888,
                ..Default::default()
            },
        );
        log.push(format!("append_ooo_err={}", ooo_res.is_err()));

        cur.append(
            Address::repeat_byte(9),
            &Account {
                nonce: 90,
                balance: U256::from(9000),
                ..Default::default()
            },
        )
        .unwrap();

        let sought = cur.seek_exact(Address::repeat_byte(5)).unwrap();
        log.push(format!("seek_exact_5={}", sought.is_some()));
        cur.delete_current().unwrap();
        let after_del = cur.next().unwrap().map(|(k, v)| (k, v.nonce));
        log.push(format!("next_after_del_5={after_del:?}"));
    }

    // Bytecodes + Headers
    let code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]));
    let code_hash = keccak256([0x60, 0x00, 0x60, 0x00, 0xf3]);
    tx.put::<Bytecodes>(code_hash, code).unwrap();
    for n in 0u64..5 {
        tx.put::<Headers>(
            n,
            Header {
                number: n,
                timestamp: 1000 + n,
                ..Default::default()
            },
        )
        .unwrap();
    }
    tx.commit().unwrap();

    let ro = db.tx().unwrap();
    log.push(format!("entries_plain={}", ro.entries::<PlainAccountState>().unwrap()));
    log.push(format!(
        "get_4={:?}",
        ro.get::<PlainAccountState>(Address::repeat_byte(4))
            .unwrap()
            .map(|a| (a.nonce, a.balance))
    ));
    log.push(format!(
        "get_by_enc_4={:?}",
        ro.get_by_encoded_key::<PlainAccountState>(&Address::repeat_byte(4).into_array())
            .unwrap()
            .map(|a| a.nonce)
    ));
    log.push(format!(
        "bytecode_present={}",
        ro.get::<Bytecodes>(code_hash).unwrap().is_some()
    ));

    let mut cur = ro.cursor_read::<PlainAccountState>().unwrap();
    let walked: Vec<_> = cur
        .walk(None)
        .unwrap()
        .map(|r| {
            let (k, v) = r.unwrap();
            (k, v.nonce)
        })
        .collect();
    log.push(format!("walk_all={walked:?}"));

    let range_walked: Vec<_> = cur
        .walk_range(Address::repeat_byte(2)..=Address::repeat_byte(7))
        .unwrap()
        .map(|r| {
            let (k, v) = r.unwrap();
            (k, v.nonce)
        })
        .collect();
    log.push(format!("walk_range={range_walked:?}"));

    let rev_walked: Vec<_> = cur
        .walk_back(Some(Address::repeat_byte(6)))
        .unwrap()
        .map(|r| {
            let (k, v) = r.unwrap();
            (k, v.nonce)
        })
        .collect();
    log.push(format!("walk_back_6={rev_walked:?}"));

    let first = cur.first().unwrap().map(|(k, _)| k);
    let last = cur.last().unwrap().map(|(k, _)| k);
    let seek_3 = cur.seek(Address::repeat_byte(3)).unwrap().map(|(k, _)| k);
    log.push(format!("first={first:?} last={last:?} seek_3={seek_3:?}"));

    log
}

#[test]
fn diff_normal_tables_vs_mdbx() {
    let dir_mdbx = TempDir::new().unwrap();
    let dir_tdb = TempDir::new().unwrap();

    let mdbx = open_mdbx(dir_mdbx.path());
    let tdb = TempoDbEnv::open(dir_tdb.path()).unwrap();

    let mdbx_log = diff_normal_ops(&mdbx);
    let tdb_log = diff_normal_ops(&tdb);
    assert_eq!(mdbx_log, tdb_log, "normal table diff mismatch vs MDBX");
}

fn diff_dupsort_ops<DB: Database>(db: &DB) -> Vec<String> {
    let mut log = Vec::new();
    let a1 = Address::repeat_byte(0x11);
    let a2 = Address::repeat_byte(0x22);
    let a3 = Address::repeat_byte(0x33);

    let tx = db.tx_mut().unwrap();
    {
        let mut cur = tx.cursor_dup_write::<PlainStorageState>().unwrap();
        for &(addr, slot, val) in &[
            (a1, 1u8, 100u64),
            (a1, 3, 300),
            (a1, 5, 500),
            (a2, 2, 200),
            (a2, 4, 400),
            (a3, 1, 1000),
        ] {
            cur.append_dup(
                addr,
                StorageEntry {
                    key: B256::with_last_byte(slot),
                    value: U256::from(val),
                },
            )
            .unwrap();
        }
    }
    // Also populate HashedStorages & StorageChangeSets
    tx.put::<HashedStorages>(
        B256::repeat_byte(0xaa),
        StorageEntry {
            key: B256::with_last_byte(7),
            value: U256::from(777),
        },
    )
    .unwrap();
    tx.put::<StorageChangeSets>(
        BlockNumberAddress((1, a1)),
        StorageEntry {
            key: B256::with_last_byte(1),
            value: U256::from(99),
        },
    )
    .unwrap();
    tx.commit().unwrap();

    let ro = db.tx().unwrap();
    let mut cur = ro.cursor_dup_read::<PlainStorageState>().unwrap();

    // seek_by_key_subkey: exact, greater-than, past-end, missing key
    for &(addr, sub) in &[(a1, 1u8), (a1, 2), (a1, 5), (a1, 6), (Address::repeat_byte(0x99), 1)] {
        let r = cur
            .seek_by_key_subkey(addr, B256::with_last_byte(sub))
            .unwrap();
        log.push(format!("seek_sub({addr:?},{sub})={r:?}"));
    }

    // next_dup, prev_dup, last_dup, next_no_dup, next_dup_val
    let _ = cur.seek_exact(a1).unwrap();
    log.push(format!("next_dup_1={:?}", cur.next_dup().unwrap()));
    log.push(format!("next_dup_val={:?}", cur.next_dup_val().unwrap()));
    log.push(format!("next_dup_end={:?}", cur.next_dup().unwrap()));
    log.push(format!("prev_dup={:?}", cur.prev_dup().unwrap()));
    log.push(format!("last_dup={:?}", cur.last_dup().unwrap()));
    log.push(format!("next_no_dup={:?}", cur.next_no_dup().unwrap()));

    // walk_dup combinations
    let w1: Vec<_> = cur
        .walk_dup(Some(a1), Some(B256::with_last_byte(2)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    log.push(format!("walk_dup_some_some={w1:?}"));

    let w2: Vec<_> = cur
        .walk_dup(Some(a2), None)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    log.push(format!("walk_dup_some_none={w2:?}"));

    let w3: Vec<_> = cur
        .walk_dup(None, None)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    log.push(format!("walk_dup_none_none={w3:?}"));

    // Delete single dup value and delete_current_duplicates
    drop(ro);
    let tx2 = db.tx_mut().unwrap();
    assert!(
        tx2.delete::<PlainStorageState>(
            a1,
            Some(StorageEntry {
                key: B256::with_last_byte(3),
                value: U256::from(300),
            }),
        )
        .unwrap()
    );
    {
        let mut cw = tx2.cursor_dup_write::<PlainStorageState>().unwrap();
        assert!(cw.seek_exact(a2).unwrap().is_some());
        cw.delete_current_duplicates().unwrap();
    }
    tx2.commit().unwrap();

    let ro2 = db.tx().unwrap();
    let mut c2 = ro2.cursor_dup_read::<PlainStorageState>().unwrap();
    let remaining: Vec<_> = c2.walk(None).unwrap().map(|r| r.unwrap()).collect();
    log.push(format!("remaining={remaining:?}"));
    log.push(format!("entries={}", ro2.entries::<PlainStorageState>().unwrap()));

    log
}

#[test]
fn diff_dupsort_tables_vs_mdbx() {
    let dir_mdbx = TempDir::new().unwrap();
    let dir_tdb = TempDir::new().unwrap();

    let mdbx = open_mdbx(dir_mdbx.path());
    let tdb = TempoDbEnv::open(dir_tdb.path()).unwrap();

    let mdbx_log = diff_dupsort_ops(&mdbx);
    let tdb_log = diff_dupsort_ops(&tdb);
    assert_eq!(mdbx_log, tdb_log, "dupsort diff mismatch vs MDBX");
}

#[test]
fn mvcc_snapshot_isolation() {
    let dir = TempDir::new().unwrap();
    let db = TempoDbEnv::open(dir.path()).unwrap();
    let addr = Address::repeat_byte(0x42);

    // Commit v1
    let tx1 = db.tx_mut().unwrap();
    tx1.put::<PlainAccountState>(
        addr,
        Account {
            nonce: 1,
            balance: U256::from(100),
            ..Default::default()
        },
    )
    .unwrap();
    tx1.commit().unwrap();

    // Pin reader at v1
    let r1 = db.tx().unwrap();
    assert_eq!(
        r1.get::<PlainAccountState>(addr).unwrap().unwrap().nonce,
        1
    );

    // Writer opens tx2, writes v2 (uncommitted)
    let tx2 = db.tx_mut().unwrap();
    tx2.put::<PlainAccountState>(
        addr,
        Account {
            nonce: 2,
            balance: U256::from(200),
            ..Default::default()
        },
    )
    .unwrap();

    // Concurrent reader still sees v1 (never uncommitted!)
    let r_during = db.tx().unwrap();
    assert_eq!(
        r_during
            .get::<PlainAccountState>(addr)
            .unwrap()
            .unwrap()
            .nonce,
        1
    );

    // Commit v2
    tx2.commit().unwrap();

    // Old pinned reader STILL sees v1!
    assert_eq!(
        r1.get::<PlainAccountState>(addr).unwrap().unwrap().nonce,
        1
    );
    assert_eq!(
        r_during
            .get::<PlainAccountState>(addr)
            .unwrap()
            .unwrap()
            .nonce,
        1
    );

    // New reader sees v2!
    let r2 = db.tx().unwrap();
    assert_eq!(
        r2.get::<PlainAccountState>(addr).unwrap().unwrap().nonce,
        2
    );
}

#[test]
fn zero_wal_option_b_checkpoint_s_ge_c_and_crash_recovery() {
    let dir = TempDir::new().unwrap();
    let db = TempoDbEnv::open(dir.path()).unwrap();

    // Commit blocks 1..=3 and durably checkpoint at C = 3 (with S = 3).
    for i in 1u8..=3 {
        let tx = db.tx_mut().unwrap();
        tx.put::<PlainAccountState>(
            Address::repeat_byte(i),
            Account {
                nonce: u64::from(i) * 7,
                balance: U256::from(u64::from(i) * 1000),
                ..Default::default()
            },
        )
        .unwrap();
        tx.put::<PlainStorageState>(
            Address::repeat_byte(i),
            StorageEntry {
                key: B256::with_last_byte(i),
                value: U256::from(u64::from(i) * 42),
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }

    // Hard invariant S >= C: attempting to checkpoint C = 4 when static_file_tip S = 3 MUST fail!
    assert!(
        db.flush_checkpoint(4, B256::repeat_byte(4), B256::repeat_byte(0xaa), 3)
            .is_err(),
        "flush_checkpoint must refuse checkpoint_block > static_file_tip"
    );

    let receipt = db
        .flush_checkpoint(3, B256::repeat_byte(3), B256::repeat_byte(0x33), 3)
        .unwrap();
    assert_eq!(receipt.checkpoint_block, 3);
    assert!(receipt.flushed_slab_id.is_some());
    assert_eq!(db.telemetry().l0_bytes, 0, "L0 must be empty after checkpoint flush");

    // Commit blocks 4..=5 into L0 ONLY, then simulate abrupt SIGKILL (no drop flush).
    for i in 4u8..=5 {
        let tx = db.tx_mut().unwrap();
        tx.put::<PlainAccountState>(
            Address::repeat_byte(i),
            Account {
                nonce: u64::from(i) * 7,
                balance: U256::from(u64::from(i) * 1000),
                ..Default::default()
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }
    db.set_flush_on_drop(false);
    drop(db);

    // Verify ZERO mdbx.dat, ZERO tempodb.wal, ZERO tempodb.ckpt; ONLY evmdb.superblock + slabs!
    assert!(!dir.path().join("mdbx.dat").exists());
    assert!(!dir.path().join("tempodb.wal").exists());
    assert!(!dir.path().join("tempodb.ckpt").exists());
    assert!(dir.path().join(SUPERBLOCK_FILENAME).exists());

    // Reopen after simulated crash: durable superblock is at C = 3 while static_file_tip S = 5.
    let db2 = TempoDbEnv::open(dir.path()).unwrap();
    assert_eq!(db2.checkpoint_block(), 3);
    assert_eq!(db2.checkpoint_hash(), B256::repeat_byte(3));
    assert_eq!(db2.state_root(), B256::repeat_byte(0x33));

    // Check blocks 1..=3 survived on-disk in immutable slabs and blocks 4..=5 were lost in RAM.
    {
        let ro = db2.tx().unwrap();
        for i in 1u8..=3 {
            let acct = ro
                .get::<PlainAccountState>(Address::repeat_byte(i))
                .unwrap()
                .expect("checkpointed account must survive crash");
            assert_eq!(acct.nonce, u64::from(i) * 7);
        }
        assert!(ro.get::<PlainAccountState>(Address::repeat_byte(4)).unwrap().is_none());
    }

    // Run Option B crash recovery from C = 3 up to static_file_tip S = 5.
    let status = db2
        .recover_option_b(5, |bn| {
            let i = bn as u8;
            let tx = db2.tx_mut().unwrap();
            tx.put::<PlainAccountState>(
                Address::repeat_byte(i),
                Account {
                    nonce: u64::from(i) * 7,
                    balance: U256::from(u64::from(i) * 1000),
                    ..Default::default()
                },
            )
            .unwrap();
            tx.put::<PlainStorageState>(
                Address::repeat_byte(i),
                StorageEntry {
                    key: B256::with_last_byte(i),
                    value: U256::from(u64::from(i) * 42),
                },
            )
            .unwrap();
            tx.commit().unwrap();
            Ok((B256::repeat_byte(i), B256::repeat_byte(0x55)))
        })
        .unwrap();
    assert_eq!(status.checkpoint_block, 3);
    assert_eq!(status.static_file_tip, 5);
    assert_eq!(status.blocks_to_replay, 2);
    assert_eq!(db2.checkpoint_block(), 5);
    assert_eq!(db2.state_root(), B256::repeat_byte(0x55));

    let ro = db2.tx().unwrap();
    for i in 1u8..=5 {
        let acct = ro
            .get::<PlainAccountState>(Address::repeat_byte(i))
            .unwrap()
            .expect("recovered account");
        assert_eq!(acct.nonce, u64::from(i) * 7);
        let mut cur = ro.cursor_dup_read::<PlainStorageState>().unwrap();
        let entry = cur
            .seek_by_key_subkey(Address::repeat_byte(i), B256::with_last_byte(i))
            .unwrap()
            .expect("recovered storage");
        assert_eq!(entry.value, U256::from(u64::from(i) * 42));
    }
}

#[test]
fn storage_v3_trie_writes_are_noops() {
    let dir = TempDir::new().unwrap();
    let db = TempoDbEnv::open(dir.path()).unwrap();
    assert!(db.skip_trie_writes());

    let writes_before = db.telemetry().total_writes;
    let tx = db.tx_mut().unwrap();
    let nibbles = StoredNibbles(Nibbles::from_nibbles_unchecked([1, 2, 3]));
    let node = BranchNodeCompact::new(0, 0, 0, Vec::new(), None);
    tx.put::<AccountsTrie>(nibbles.clone(), node.clone()).unwrap();
    tx.put::<StoragesTrie>(
        B256::repeat_byte(0x11),
        StorageTrieEntry {
            nibbles: StoredNibblesSubKey(Nibbles::from_nibbles_unchecked([4, 5])),
            node: node.clone(),
        },
    )
    .unwrap();
    {
        let mut c_acct = tx.cursor_write::<AccountsTrie>().unwrap();
        c_acct.upsert(nibbles, &node).unwrap();
        let mut c_stor = tx.cursor_dup_write::<StoragesTrie>().unwrap();
        c_stor
            .upsert(
                B256::repeat_byte(0x22),
                &StorageTrieEntry {
                    nibbles: StoredNibblesSubKey(Nibbles::from_nibbles_unchecked([6, 7])),
                    node,
                },
            )
            .unwrap();
    }
    tx.commit().unwrap();

    assert_eq!(
        db.telemetry().total_writes,
        writes_before,
        "AccountsTrie and StoragesTrie writes must perform ZERO evmdb-disk writes under --storage.v3"
    );
    let ro = db.tx().unwrap();
    assert_eq!(ro.entries::<AccountsTrie>().unwrap(), 0);
    assert_eq!(ro.entries::<StoragesTrie>().unwrap(), 0);
}

#[test]
fn cold_odirect_reads_batched_prewarm_and_compaction() {
    let dir = TempDir::new().unwrap();
    let cfg = TempoDbConfig::default()
        .with_max_l0_bytes(64 * 1024)
        .with_l1_compaction_trigger(0);
    let db = TempoDbEnv::open_with_config(dir.path(), cfg).unwrap();

    let mut addrs = Vec::new();
    let mut storage_keys = Vec::new();
    for i in 0u64..200 {
        let mut raw = [0u8; 20];
        raw[12..20].copy_from_slice(&(0x1000 + i).to_be_bytes());
        let addr = Address::from(raw);
        let slot = B256::from(U256::from(i + 1));
        addrs.push(addr);
        storage_keys.push((PATH_USD_ADDRESS, slot));
    }

    // Write in 2 batches and flush to immutable 512 B O_DIRECT slabs so L0 == 0.
    {
        let tx = db.tx_mut().unwrap();
        for (i, &addr) in addrs.iter().enumerate() {
            tx.put::<PlainAccountState>(
                addr,
                Account {
                    nonce: i as u64 + 1,
                    balance: U256::from((i as u64 + 1) * 100),
                    ..Default::default()
                },
            )
            .unwrap();
            tx.put::<PlainStorageState>(
                PATH_USD_ADDRESS,
                StorageEntry {
                    key: storage_keys[i].1,
                    value: U256::from((i as u64 + 1) * 10_000),
                },
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    db.flush_checkpoint(1, B256::repeat_byte(1), B256::repeat_byte(2), 1)
        .unwrap();
    let _ = db.compact().unwrap();
    assert_eq!(db.telemetry().l0_bytes, 0);
    assert!(db.telemetry().active_slabs >= 1);

    // Cold O_DIRECT batched prewarm via io_uring.
    let before = db.telemetry();
    let (prewarm_accts, prewarm_stors) = db.prewarm_plain_state(&addrs, &storage_keys).unwrap();
    let after = db.telemetry();
    assert!(
        after.cold_reads >= before.cold_reads + 400,
        "expected >= 400 cold O_DIRECT reads, got {}",
        after.cold_reads - before.cold_reads
    );
    for i in 0..addrs.len() {
        assert_eq!(prewarm_accts[i].as_ref().unwrap().nonce, i as u64 + 1);
        assert_eq!(prewarm_stors[i].unwrap(), U256::from((i as u64 + 1) * 10_000));
    }

    // Point reads through DbTx + DbDupCursorRO also hit O_DIRECT slabs cleanly.
    let ro = db.tx().unwrap();
    let mut cur = ro.cursor_dup_read::<PlainStorageState>().unwrap();
    let e = cur
        .seek_by_key_subkey(PATH_USD_ADDRESS, storage_keys[42].1)
        .unwrap()
        .unwrap();
    assert_eq!(e.value, U256::from(43 * 10_000));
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

fn make_provider_factory<DB>(
    db: DB,
    dir: &std::path::Path,
) -> ProviderFactory<NodeTypesWithDBAdapter<TempoNode, DB>>
where
    DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
{
    let sf = StaticFileProvider::read_write(dir.join("static_files")).unwrap();
    let rocks = RocksDBProvider::builder(dir.join("rocksdb")).with_default_tables().build().unwrap();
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

#[test]
fn real_tempo_node_genesis_exec_state_root_and_restart_vs_mdbx() {
    compare_tempo_roots(TempoDbConfig::default());
}

#[test]
fn incremental_reth_roots_and_checkpoints_match_mdbx() {
    compare_tempo_roots(
        TempoDbConfig::default()
            .with_skip_trie_writes(false)
            .with_o_direct(false)
            .with_checkpoint_interval_commits(2)
            .with_l1_compaction_trigger(0),
    );
}

fn compare_tempo_roots(config: TempoDbConfig) {
    let dir_mdbx = TempDir::new().unwrap();
    let dir_tdb = TempDir::new().unwrap();

    let mdbx_db = open_mdbx(&dir_mdbx.path().join("db"));
    let tdb_env =
        Arc::new(TempoDbEnv::open_with_config(dir_tdb.path().join("db"), config.clone()).unwrap());

    let mdbx_factory = make_provider_factory(mdbx_db, dir_mdbx.path());
    let tdb_factory = make_provider_factory(tdb_env.clone(), dir_tdb.path());

    let mdbx_genesis = init_genesis(&mdbx_factory).unwrap();
    let tdb_genesis = init_genesis(&tdb_factory).unwrap();
    assert_eq!(
        mdbx_genesis, tdb_genesis,
        "genesis hash MUST be bit-exact identical between MDBX and TempoDbEnv"
    );

    let mdbx_provider = BlockchainProvider::new(mdbx_factory.clone()).unwrap();
    let tdb_provider = BlockchainProvider::new(tdb_factory.clone()).unwrap();

    // Seed TempoDbParallelRoot directly from TempoDbEnv genesis
    let (mut parallel_root, r3_genesis_root) = {
        let tx = tdb_env.tx().unwrap();
        TempoDbParallelRoot::from_db_tx(&tx, 4).unwrap()
    };
    let expected_genesis_state_root = DEV.genesis_header().inner.state_root;
    assert_eq!(
        r3_genesis_root, expected_genesis_state_root,
        "ParallelR3 genesis state_root MUST be bit-exact identical to Tempo DEV genesis"
    );

    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let signers: Vec<_> = (0u32..5)
        .map(|i| {
            MnemonicBuilder::from_phrase(TEST_MNEMONIC)
                .index(i)
                .unwrap()
                .build()
                .unwrap()
        })
        .collect();

    let mut parent_hash = mdbx_genesis;
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let mut final_roots = Vec::new();

    for block_num in 1u64..=3 {
        let ts = genesis_ts + block_num * 2;
        let txs: Vec<_> = (0..10usize)
            .map(|j| {
                let sender = &signers[j % signers.len()];
                let recipient = Address::with_last_byte(0x80 + (block_num as u8) * 16 + (j as u8));
                let input = if j % 2 == 0 {
                    ITIP20::transferCall {
                        to: recipient,
                        amount: U256::from(1_000_000u64 + j as u64),
                    }
                    .abi_encode()
                    .into()
                } else {
                    ITIP20::transferWithMemoCall {
                        to: recipient,
                        amount: U256::from(500_000u64 + j as u64),
                        memo: B256::repeat_byte(block_num as u8),
                    }
                    .abi_encode()
                    .into()
                };
                sign_tip20_tx(sender, chain_id, input, ts + 25)
            })
            .collect();

        let header_template = TempoHeader {
            inner: Header {
                parent_hash,
                number: block_num,
                timestamp: ts,
                gas_limit: 100_000_000,
                base_fee_per_gas: Some(TEMPO_T1_BASE_FEE),
                beneficiary: Address::repeat_byte(0x42),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 50_000_000,
            shared_gas_limit: 50_000_000,
            ..Default::default()
        };
        let block_for_exec = TempoBlock {
            header: header_template.clone(),
            body: Default::default(),
        }
        .seal_slow();

        // Execute on MDBX
        let (mdbx_root, mdbx_block_hash) = {
            let state = StateProviderDatabase::new(EvmStateProviderAdapter(mdbx_provider.latest().unwrap()));
            let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
            executor.apply_pre_execution_changes().unwrap();
            for tx in &txs {
                executor.execute_transaction(tx.as_recovered_ref()).unwrap();
            }
            let output = executor.finish().unwrap();
            assert!(output.result.receipts.iter().all(|r| r.success));
            let hashed = HashedPostState::from_bundle_state::<KeccakKeyHasher>(output.state.state());
            let (root, updates) = mdbx_provider
                .latest()
                .unwrap()
                .state_root_with_updates(hashed.clone())
                .unwrap();

            let mut hdr = header_template.clone();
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
            let recovered = sealed.try_recover().unwrap();
            let pw = mdbx_factory.provider_rw().unwrap();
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
            pw.write_trie_updates(updates).unwrap();
            pw.commit().unwrap();
            (root, block_hash)
        };

        // Execute on TempoDbEnv + verify BOTH reth state_root AND ParallelR3 state_root!
        let (tdb_root, r3_root, tdb_block_hash) = {
            let state = StateProviderDatabase::new(EvmStateProviderAdapter(tdb_provider.latest().unwrap()));
            let mut executor = evm_config.executor_for_block(state, &block_for_exec).unwrap();
            executor.apply_pre_execution_changes().unwrap();
            for tx in &txs {
                executor.execute_transaction(tx.as_recovered_ref()).unwrap();
            }
            let output = executor.finish().unwrap();
            assert!(output.result.receipts.iter().all(|r| r.success));
            let hashed = HashedPostState::from_bundle_state::<KeccakKeyHasher>(output.state.state());
            let (root, updates) = tdb_provider
                .latest()
                .unwrap()
                .state_root_with_updates(hashed.clone())
                .unwrap();
            let r3_root = parallel_root.apply_hashed_post_state(&hashed).unwrap();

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
            let recovered = sealed.try_recover().unwrap();
            let pw = tdb_factory.provider_rw().unwrap();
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
            pw.write_trie_updates(updates).unwrap();
            pw.commit().unwrap();
            (root, r3_root, block_hash)
        };

        assert_eq!(
            mdbx_root, tdb_root,
            "block {block_num}: MDBX vs TempoDbEnv state_root mismatch"
        );
        assert_eq!(
            mdbx_root, r3_root,
            "block {block_num}: MDBX vs ParallelR3 state_root mismatch"
        );
        assert_eq!(
            mdbx_block_hash, tdb_block_hash,
            "block {block_num}: MDBX vs TempoDbEnv block hash mismatch"
        );
        parent_hash = mdbx_block_hash;
        final_roots.push((block_num, mdbx_root, mdbx_block_hash));
    }

    // Drop and reopen TempoDbEnv from disk to verify full durable restart!
    drop(tdb_provider);
    drop(tdb_factory);
    drop(tdb_env);
    assert!(
        !dir_tdb.path().join("db").join("mdbx.dat").exists(),
        "TempoDbEnv must never create mdbx.dat"
    );

    let tdb_reopened =
        Arc::new(TempoDbEnv::open_with_config(dir_tdb.path().join("db"), config).unwrap());
    let tdb_factory2 = make_provider_factory(tdb_reopened, dir_tdb.path());
    let tdb_provider2 = BlockchainProvider::new(tdb_factory2).unwrap();

    for (block_num, expected_root, expected_hash) in final_roots {
        let hdr = tdb_provider2.header_by_number(block_num).unwrap().unwrap();
        assert_eq!(hdr.inner.state_root, expected_root);
        assert_eq!(
            tdb_provider2.block_hash(block_num).unwrap().unwrap(),
            expected_hash
        );
    }
}
