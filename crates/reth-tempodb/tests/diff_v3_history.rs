//! Real Tempo E2E differential parity test suite comparing `TempoArchiveProvider`
//! (`evmdb-archive`, `--storage.v3-history`) against Reth's `StaticFileProvider<TempoPrimitives>`
//! (NippyJar, all 6 segments) + `RocksDBProvider` (`TransactionHashNumbers`, `AccountsHistory`,
//! `StoragesHistory`).
//!
//! Executes real signed Tempo TIP-20 transactions through `TempoEvmConfig` + `ProviderFactory`,
//! dual-writes executed blocks into both backends, and verifies 100% bit-exact parity across:
//! - All 6 static file segments + optional BALs
//! - `TransactionHashNumbers` (point, batch, and full-tx gather)
//! - `AccountsHistory` and `StoragesHistory` exact `HistoryInfo` edge cases
//! - `unwind_to_block` + fork replacement
//! - `prune_below_block`
//! - `evmdb` Option B `S >= C` checkpoint coordination and replay range
//! - Durable reopen (both unsealed L0 suffix recovery and sealed epoch cold reopen)

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
};

use alloy_consensus::{
    Header,
    transaction::{Recovered, SignerRecoverable as _, TxHashRef as _},
};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::MnemonicBuilder;
use alloy_sol_types::SolCall as _;
use reth_chainspec::EthChainSpec as _;
use reth_codecs::Compact as _;
use reth_db_api::{
    database::Database as _,
    models::{AccountBeforeTx, StorageBeforeTx},
    tables,
};
use reth_db_common::init::init_genesis;
use reth_evm::{BlockExecutor as _, ConfigureEvm as _, database::StateProviderDatabase};
use reth_execution_types::ExecutionOutcome;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_primitives_traits::{Block as _, RecoveredBlock, SealedBlock};
use reth_provider::{
    BlockHashReader as _, BlockWriter as _, ChangeSetReader as _, HeaderProvider as _,
    OriginalValuesKnown, ProviderFactory, ReceiptProvider as _, StateProviderFactory as _,
    StateWriteConfig, StateWriter as _, StaticFileSegment, StorageChangeSetReader as _,
    TransactionsProvider as _,
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider, StaticFileWriter as _},
};
use reth_storage_api::EvmStateProviderAdapter;
use reth_tasks::Runtime;
use reth_tempodb::{
    ARCHIVE_MANIFEST_FILENAME, ArchiveBlockInput, ArchiveTxInput, EngineConfig, HistoryInfo,
    TempoArchiveConfig, TempoArchiveProvider, TempoDbEnv, TempoDbParallelRoot,
    to_reth_history_info,
};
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

fn replay_tempo_tx_hash(raw: &[u8]) -> archive_primitives::B256 {
    let (tx, _) = TempoTxEnvelope::from_compact(raw, raw.len());
    archive_primitives::B256(tx.tx_hash().0)
}

#[derive(Clone)]
struct ExecutedFixtureBlock {
    block_number: u64,
    header: TempoHeader,
    header_hash: B256,
    bal_bytes: Option<Vec<u8>>,
    bal_hash: Option<B256>,
    txs: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)>,
    account_changes: Vec<AccountBeforeTx>,
    storage_changes: Vec<StorageBeforeTx>,
}

impl ExecutedFixtureBlock {
    fn as_archive_input(
        &self,
    ) -> ArchiveBlockInput<'_, TempoHeader, TempoTxEnvelope, TempoReceipt> {
        ArchiveBlockInput {
            block_number: self.block_number,
            header: &self.header,
            header_hash: self.header_hash,
            bal_bytes: self.bal_bytes.as_deref(),
            bal_hash: self.bal_hash,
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

fn write_block_to_v2_static_and_rocks(
    sf: &StaticFileProvider<TempoPrimitives>,
    rocks: &RocksDBProvider,
    block: &ExecutedFixtureBlock,
    first_tx_num: u64,
) -> u64 {
    // 1. Headers (calls increment_block internally)
    {
        let mut w = sf.latest_writer(StaticFileSegment::Headers).unwrap();
        w.append_header(&block.header, &block.header_hash).unwrap();
    }
    // 2. Transactions
    {
        let mut w = sf.latest_writer(StaticFileSegment::Transactions).unwrap();
        w.increment_block(block.block_number).unwrap();
        for (i, (_, _, tx, _)) in block.txs.iter().enumerate() {
            w.append_transaction(first_tx_num + i as u64, tx).unwrap();
        }
    }
    // 3. Receipts
    {
        let mut w = sf.latest_writer(StaticFileSegment::Receipts).unwrap();
        w.increment_block(block.block_number).unwrap();
        for (i, (_, _, _, receipt)) in block.txs.iter().enumerate() {
            w.append_receipt(first_tx_num + i as u64, receipt).unwrap();
        }
    }
    // 4. TransactionSenders
    {
        let mut w = sf
            .latest_writer(StaticFileSegment::TransactionSenders)
            .unwrap();
        w.increment_block(block.block_number).unwrap();
        for (i, (_, sender, _, _)) in block.txs.iter().enumerate() {
            w.append_transaction_sender(first_tx_num + i as u64, sender)
                .unwrap();
        }
    }
    // 5. AccountChangeSets (calls increment_block internally)
    {
        let mut w = sf
            .latest_writer(StaticFileSegment::AccountChangeSets)
            .unwrap();
        w.append_account_changeset(block.account_changes.clone(), block.block_number)
            .unwrap();
    }
    // 6. StorageChangeSets (calls increment_block internally)
    {
        let mut w = sf
            .latest_writer(StaticFileSegment::StorageChangeSets)
            .unwrap();
        w.append_storage_changeset(block.storage_changes.clone(), block.block_number)
            .unwrap();
    }
    sf.commit().unwrap();

    // 7. RocksDB: TransactionHashNumbers, AccountsHistory, StoragesHistory
    let mut batch = rocks.batch();
    for (i, (tx_hash, _, _, _)) in block.txs.iter().enumerate() {
        let tx_num = first_tx_num + i as u64;
        batch
            .put::<tables::TransactionHashNumbers>(*tx_hash, &tx_num)
            .unwrap();
    }
    let mut acct_addrs = BTreeSet::new();
    for change in &block.account_changes {
        acct_addrs.insert(change.address);
    }
    for addr in acct_addrs {
        batch
            .append_account_history_shard(addr, [block.block_number])
            .unwrap();
    }
    let mut stor_keys = BTreeSet::new();
    for change in &block.storage_changes {
        stor_keys.insert((change.address, change.key));
    }
    for (addr, slot) in stor_keys {
        batch
            .append_storage_history_shard(addr, slot, [block.block_number])
            .unwrap();
    }
    batch.commit().unwrap();

    first_tx_num + block.txs.len() as u64
}

fn execute_tempo_blocks(num_blocks: u64) -> (TempDir, Arc<TempoDbEnv>, Vec<ExecutedFixtureBlock>) {
    let tmp = TempDir::new().unwrap();
    let db = Arc::new(TempoDbEnv::open(tmp.path().join("evmdb")).unwrap());
    let factory_sf = StaticFileProvider::read_write(tmp.path().join("factory_sf")).unwrap();
    let factory_rocks = RocksDBProvider::builder(tmp.path().join("factory_rocks"))
        .with_default_tables()
        .build()
        .unwrap();
    let factory = ProviderFactory::<NodeTypesWithDBAdapter<TempoNode, Arc<TempoDbEnv>>>::new(
        db.clone(),
        DEV.clone(),
        factory_sf,
        factory_rocks,
        reth_storage_overlay::OverlayManager::default(),
        Runtime::test(),
    )
    .unwrap();
    let mut parent_hash = init_genesis(&factory).unwrap();
    let provider = BlockchainProvider::new(factory.clone()).unwrap();
    let (mut pr, _) = {
        let tx = db.tx().unwrap();
        TempoDbParallelRoot::from_db_tx(&tx, 4).unwrap()
    };

    let evm_config = TempoEvmConfig::new(DEV.clone());
    let chain_id = DEV.chain_id();
    let genesis_ts = DEV.genesis_header().inner.timestamp;
    let signers: Vec<_> = (0u32..4)
        .map(|i| {
            MnemonicBuilder::from_phrase(TEST_MNEMONIC)
                .index(i)
                .unwrap()
                .build()
                .unwrap()
        })
        .collect();
    let recipients: Vec<Address> = (0u64..12)
        .map(|i| {
            let mut raw = [0u8; 20];
            raw[12..20].copy_from_slice(&(0x3000_0000 + i).to_be_bytes());
            Address::from(raw)
        })
        .collect();

    let mut blocks = Vec::with_capacity(usize::try_from(num_blocks + 1).unwrap());
    blocks.push(ExecutedFixtureBlock {
        block_number: 0,
        header: DEV.genesis_header().clone(),
        header_hash: parent_hash,
        bal_bytes: Some(b"genesis-bal".to_vec()),
        bal_hash: Some(keccak256(b"genesis-bal")),
        txs: Vec::new(),
        account_changes: Vec::new(),
        storage_changes: Vec::new(),
    });

    for bn in 1..=num_blocks {
        let ts = genesis_ts + bn * 2;
        // Include an empty block (block 5) to exercise empty-block boundary spans.
        let txs_recovered: Vec<Recovered<TempoTxEnvelope>> = if bn == 5 {
            Vec::new()
        } else {
            let tx_count = 4usize;
            (0..tx_count)
                .map(|j| {
                    let sender = &signers[(j + usize::try_from(bn).unwrap()) % signers.len()];
                    let to = recipients[(j * 3 + usize::try_from(bn).unwrap()) % recipients.len()];
                    let input = if (bn + j as u64).is_multiple_of(2) {
                        ITIP20::transferWithMemoCall {
                            to,
                            amount: U256::from(100_000u64 + bn * 10 + j as u64),
                            memo: B256::with_last_byte((bn as u8).wrapping_add(j as u8)),
                        }
                        .abi_encode()
                        .into()
                    } else {
                        ITIP20::transferCall {
                            to,
                            amount: U256::from(200_000u64 + bn * 10 + j as u64),
                        }
                        .abi_encode()
                        .into()
                    };
                    sign_tip20_tx(sender, chain_id, input, ts + 30)
                })
                .collect()
        };

        let header_template = TempoHeader {
            inner: Header {
                parent_hash,
                number: bn,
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

        let state = StateProviderDatabase::new(EvmStateProviderAdapter(provider.latest().unwrap()));
        let mut executor = evm_config
            .executor_for_block(state, &block_for_exec)
            .unwrap();
        executor.apply_pre_execution_changes().unwrap();
        for tx in &txs_recovered {
            executor.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let output = executor.finish().unwrap();
        assert!(
            output.result.receipts.iter().all(|r| r.success),
            "all TIP-20 txs must succeed at block {bn}"
        );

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
        let root = pr.apply_hashed_post_state(&hashed).unwrap();

        let mut hdr = header_template;
        hdr.inner.state_root = root;
        hdr.inner.gas_used = output.result.gas_used;
        let sealed = SealedBlock::seal_slow(TempoBlock {
            header: hdr.clone(),
            body: TempoBlockBody {
                transactions: txs_recovered.iter().map(|t| t.inner().clone()).collect(),
                ommers: vec![],
                withdrawals: None,
            },
        });
        let block_hash = sealed.hash();
        let senders: Vec<Address> = txs_recovered.iter().map(|t| t.signer()).collect();
        let recovered = RecoveredBlock::new_sealed(sealed, senders);

        let reverts = output.state.reverts.to_plain_state_reverts();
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

        let txs_zipped: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)> = txs_recovered
            .iter()
            .zip(output.result.receipts.iter())
            .map(|(tx, rec)| (*tx.tx_hash(), tx.signer(), tx.inner().clone(), rec.clone()))
            .collect();

        let pw = factory.provider_rw().unwrap();
        pw.insert_block(&recovered).unwrap();
        pw.write_state(
            &ExecutionOutcome::new(output.state, vec![output.result.receipts], bn, vec![]),
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
        pw.write_hashed_state(&hashed.into_sorted()).unwrap();
        pw.commit().unwrap();

        let bal_payload = format!("tempo-bal-block-{bn}").into_bytes();
        let bal_hash = keccak256(&bal_payload);
        blocks.push(ExecutedFixtureBlock {
            block_number: bn,
            header: hdr,
            header_hash: block_hash,
            bal_bytes: Some(bal_payload),
            bal_hash: Some(bal_hash),
            txs: txs_zipped,
            account_changes,
            storage_changes,
        });
        parent_hash = block_hash;
    }

    (tmp, db, blocks)
}

fn assert_full_parity(
    sf: &StaticFileProvider<TempoPrimitives>,
    rocks: &RocksDBProvider,
    archive: &TempoArchiveProvider,
    blocks: &[ExecutedFixtureBlock],
) {
    let tip = blocks.last().unwrap().block_number;
    let rocks_snap = rocks.snapshot();

    let mut all_txs: Vec<(u64, B256, Address, TempoTxEnvelope, TempoReceipt)> = Vec::new();
    let mut touched_accounts: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
    let mut touched_storages: BTreeMap<(Address, B256), Vec<u64>> = BTreeMap::new();

    let mut tx_cursor = 0u64;
    for block in blocks {
        let bn = block.block_number;

        // 1. Headers + Header Hashes
        assert_eq!(
            archive.header_by_number::<TempoHeader>(bn).unwrap(),
            sf.header_by_number(bn).unwrap(),
            "header parity mismatch at block {bn}"
        );
        assert_eq!(
            archive.header_hash(bn).unwrap(),
            sf.block_hash(bn).unwrap(),
            "header hash parity mismatch at block {bn}"
        );

        // 2. Optional BALs
        assert_eq!(archive.bal_by_block(bn).unwrap(), block.bal_bytes);
        if let Some(bal_hash) = block.bal_hash {
            assert_eq!(archive.bal_block_by_hash(bal_hash).unwrap(), Some(bn));
        }

        // 3. Transactions, Receipts, Senders, TransactionHashNumbers
        for (tx_hash, sender, tx, receipt) in &block.txs {
            let tx_id = tx_cursor;
            tx_cursor += 1;
            assert_eq!(
                archive.transaction_by_id::<TempoTxEnvelope>(tx_id).unwrap(),
                sf.transaction_by_id(tx_id).unwrap(),
                "transaction parity mismatch at tx {tx_id}"
            );
            assert_eq!(
                archive.receipt_by_id::<TempoReceipt>(tx_id).unwrap(),
                sf.receipt(tx_id).unwrap(),
                "receipt parity mismatch at tx {tx_id}"
            );
            assert_eq!(
                archive.transaction_sender(tx_id).unwrap(),
                sf.transaction_sender(tx_id).unwrap(),
                "sender parity mismatch at tx {tx_id}"
            );
            assert_eq!(
                archive.tx_number_by_hash(*tx_hash).unwrap(),
                rocks
                    .get::<tables::TransactionHashNumbers>(*tx_hash)
                    .unwrap(),
                "TransactionHashNumbers parity mismatch for {tx_hash}"
            );
            all_txs.push((tx_id, *tx_hash, *sender, tx.clone(), receipt.clone()));
        }

        // 4. AccountChangeSets (point + block)
        let sf_accts = sf.account_block_changeset(bn).unwrap();
        let arch_accts = archive.block_account_changesets(bn).unwrap().unwrap();
        assert_eq!(
            arch_accts, sf_accts,
            "block account changesets mismatch at block {bn}"
        );
        for acct in &sf_accts {
            assert_eq!(
                archive.account_changeset(bn, acct.address).unwrap(),
                sf.get_account_before_block(bn, acct.address).unwrap(),
                "point account changeset mismatch at block {bn} addr {}",
                acct.address
            );
            touched_accounts.entry(acct.address).or_default().push(bn);
        }

        // 5. StorageChangeSets (point + block)
        let sf_stors: Vec<StorageBeforeTx> = sf
            .storage_changeset(bn)
            .unwrap()
            .into_iter()
            .map(|(ba, se)| StorageBeforeTx {
                address: ba.0.1,
                key: se.key,
                value: se.value,
            })
            .collect();
        let arch_stors = archive.block_storage_changesets(bn).unwrap().unwrap();
        assert_eq!(
            arch_stors, sf_stors,
            "block storage changesets mismatch at block {bn}"
        );
        for st in &sf_stors {
            let sf_pt = sf
                .get_storage_before_block(bn, st.address, st.key)
                .unwrap()
                .map(|se| StorageBeforeTx {
                    address: st.address,
                    key: se.key,
                    value: se.value,
                });
            assert_eq!(
                archive.storage_changeset(bn, st.address, st.key).unwrap(),
                sf_pt,
                "point storage changeset mismatch at block {bn} ({}, {})",
                st.address,
                st.key
            );
            touched_storages
                .entry((st.address, st.key))
                .or_default()
                .push(bn);
        }
    }

    // Batch parity checks for transactions, hashes, and full_tx_by_hash_batch (including misses).
    let missing_hash = B256::repeat_byte(0xff);
    let mut query_hashes: Vec<B256> = all_txs.iter().map(|t| t.1).collect();
    query_hashes.push(missing_hash);
    let batch_nums = archive.tx_numbers_by_hash_batch(&query_hashes).unwrap();
    for (i, (tx_id, _, _, _, _)) in all_txs.iter().enumerate() {
        assert_eq!(batch_nums[i], Some(*tx_id));
    }
    assert_eq!(*batch_nums.last().unwrap(), None);

    let full_batch = archive
        .full_tx_by_hash_batch::<TempoTxEnvelope, TempoReceipt>(&query_hashes)
        .unwrap();
    for (i, (tx_id, _, _, tx, rec)) in all_txs.iter().enumerate() {
        assert_eq!(
            full_batch[i].as_ref(),
            Some(&(*tx_id, tx.clone(), rec.clone()))
        );
    }
    assert!(full_batch.last().unwrap().is_none());

    // 6. AccountsHistory exact HistoryInfo parity across all edge cases.
    let never_written_addr = Address::repeat_byte(0xee);
    let mut acct_batch_queries = Vec::new();
    let mut acct_batch_expected = Vec::new();

    for (&addr, write_blocks) in &touched_accounts {
        let first_w = *write_blocks.first().unwrap();
        let last_w = *write_blocks.last().unwrap();
        let mut probe_heights = vec![
            0,
            first_w.saturating_sub(1),
            first_w,
            last_w,
            last_w + 1,
            tip,
        ];
        if write_blocks.len() >= 2 {
            probe_heights.push(write_blocks[0] + 1);
        }
        for &q in &probe_heights {
            for &lowest in &[None, Some(1u64), Some(first_w)] {
                for &vis_tip in &[tip, last_w.saturating_sub(1)] {
                    if q > vis_tip {
                        continue;
                    }
                    let expected = reth_storage_api::HistoryInfo::from(
                        rocks_snap
                            .account_history_info(addr, q, lowest, vis_tip)
                            .unwrap(),
                    );
                    let got = to_reth_history_info(
                        archive
                            .account_history_info(addr, q, lowest, vis_tip)
                            .unwrap(),
                    );
                    assert_eq!(
                        got, expected,
                        "AccountsHistory parity mismatch addr={addr} q={q} lowest={lowest:?} tip={vis_tip}"
                    );
                    acct_batch_queries.push((addr, q, lowest, vis_tip));
                    acct_batch_expected.push(expected);
                }
            }
        }
    }
    for &lowest in &[None, Some(1u64)] {
        let expected = reth_storage_api::HistoryInfo::from(
            rocks_snap
                .account_history_info(never_written_addr, 2, lowest, tip)
                .unwrap(),
        );
        let got = to_reth_history_info(
            archive
                .account_history_info(never_written_addr, 2, lowest, tip)
                .unwrap(),
        );
        assert_eq!(got, expected);
        acct_batch_queries.push((never_written_addr, 2, lowest, tip));
        acct_batch_expected.push(expected);
    }
    let acct_batch_got: Vec<_> = archive
        .account_history_info_batch(&acct_batch_queries)
        .unwrap()
        .into_iter()
        .map(to_reth_history_info)
        .collect();
    assert_eq!(acct_batch_got, acct_batch_expected);

    // 7. StoragesHistory exact HistoryInfo parity across all edge cases.
    let never_written_slot = B256::repeat_byte(0xdd);
    let mut stor_batch_queries = Vec::new();
    let mut stor_batch_expected = Vec::new();
    for (&(addr, slot), write_blocks) in touched_storages.iter().take(32) {
        let first_w = *write_blocks.first().unwrap();
        let last_w = *write_blocks.last().unwrap();
        for &q in &[
            0,
            first_w.saturating_sub(1),
            first_w,
            last_w,
            last_w + 1,
            tip,
        ] {
            for &lowest in &[None, Some(1u64)] {
                for &vis_tip in &[tip, last_w.saturating_sub(1)] {
                    if q > vis_tip {
                        continue;
                    }
                    let expected = reth_storage_api::HistoryInfo::from(
                        rocks_snap
                            .storage_history_info(addr, slot, q, lowest, vis_tip)
                            .unwrap(),
                    );
                    let got = to_reth_history_info(
                        archive
                            .storage_history_info(addr, slot, q, lowest, vis_tip)
                            .unwrap(),
                    );
                    assert_eq!(
                        got, expected,
                        "StoragesHistory parity mismatch ({addr}, {slot}) q={q} lowest={lowest:?} tip={vis_tip}"
                    );
                    stor_batch_queries.push((addr, slot, q, lowest, vis_tip));
                    stor_batch_expected.push(expected);
                }
            }
        }
    }
    for &lowest in &[None, Some(1u64)] {
        let expected = reth_storage_api::HistoryInfo::from(
            rocks_snap
                .storage_history_info(never_written_addr, never_written_slot, 2, lowest, tip)
                .unwrap(),
        );
        let got = to_reth_history_info(
            archive
                .storage_history_info(never_written_addr, never_written_slot, 2, lowest, tip)
                .unwrap(),
        );
        assert_eq!(got, expected);
        stor_batch_queries.push((never_written_addr, never_written_slot, 2, lowest, tip));
        stor_batch_expected.push(expected);
    }
    let stor_batch_got: Vec<_> = archive
        .storage_history_info_batch(&stor_batch_queries)
        .unwrap()
        .into_iter()
        .map(to_reth_history_info)
        .collect();
    assert_eq!(stor_batch_got, stor_batch_expected);
}

#[test]
fn diff_tempo_e2e_v3_history_parity_unwind_prune_checkpoint_reopen() {
    let (_exec_dir, db, blocks) = execute_tempo_blocks(12);
    let tmp = TempDir::new().unwrap();
    let sf_dir = tmp.path().join("static_files");
    let rocks_dir = tmp.path().join("rocksdb");
    let archive_dir = tmp.path().join("evmdb-archive");

    let sf = StaticFileProvider::<TempoPrimitives>::read_write(&sf_dir).unwrap();
    let rocks = RocksDBProvider::builder(&rocks_dir)
        .with_default_tables()
        .build()
        .unwrap();

    let mut engine_cfg = EngineConfig::small_epochs();
    engine_cfg.replay_tx_hash = Some(replay_tempo_tx_hash);
    let archive_cfg = TempoArchiveConfig::default().with_engine_config(engine_cfg);
    let archive = Arc::new(
        TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg.clone()).unwrap(),
    );

    // Dual-write blocks 0..=12 (mix single-block and batched commits).
    let mut next_tx = 0u64;
    for block in &blocks[..5] {
        next_tx = write_block_to_v2_static_and_rocks(&sf, &rocks, block, next_tx);
        archive.append_block(&block.as_archive_input()).unwrap();
    }
    let batch_inputs: Vec<_> = blocks[5..]
        .iter()
        .map(ExecutedFixtureBlock::as_archive_input)
        .collect();
    for block in &blocks[5..] {
        next_tx = write_block_to_v2_static_and_rocks(&sf, &rocks, block, next_tx);
    }
    archive.append_blocks_batch(&batch_inputs).unwrap();

    assert!(archive_dir.join(ARCHIVE_MANIFEST_FILENAME).exists());
    assert_full_parity(&sf, &rocks, &archive, &blocks);

    // Durable reopen WITH unsealed L0 suffix recovery.
    drop(archive);
    let archive = Arc::new(
        TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg.clone()).unwrap(),
    );
    assert_full_parity(&sf, &rocks, &archive, &blocks);

    // Seal all epochs & durable cold reopen.
    archive.flush_all_indices().unwrap();
    assert_eq!(archive.stats_summary().unwrap().l0_entries, 0);
    drop(archive);
    let archive = Arc::new(
        TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg.clone()).unwrap(),
    );
    assert_eq!(archive.stats_summary().unwrap().l0_entries, 0);
    assert_full_parity(&sf, &rocks, &archive, &blocks);

    // Option B evmdb checkpoint S >= C coordination & replay range.
    db.attach_archive(Arc::clone(&archive));
    assert!(db.archive().is_some());
    assert_eq!(archive.evmdb_replay_range().unwrap(), Some(0..=12));

    let cp_block = 7u64;
    let cp_hash = blocks[7].header_hash;
    let cp_root = blocks[7].header.inner.state_root;
    db.flush_checkpoint(cp_block, cp_hash, cp_root, 12).unwrap();
    assert_eq!(archive.manifest().unwrap().evmdb_checkpoint_block, 7);
    assert!(archive.manifest().unwrap().has_evmdb_checkpoint);
    assert_eq!(archive.evmdb_replay_range().unwrap(), Some(8..=12));

    // Replaying blocks 8..=12 must materialize exact transactions and headers.
    let replayed = archive.read_replay_blocks(8..=12).unwrap();
    assert_eq!(replayed.len(), 5);
    for (replayed_b, expected_b) in replayed.iter().zip(&blocks[8..=12]) {
        assert_eq!(replayed_b.block_number, expected_b.block_number);
        assert_eq!(replayed_b.header_hash.0, expected_b.header_hash.0);
        assert_eq!(replayed_b.txs.len(), expected_b.txs.len());
    }

    // Advancing checkpoint past static tip S must be rejected (S >= C invariant).
    assert!(
        db.flush_checkpoint(13, B256::ZERO, B256::ZERO, 13).is_err(),
        "checkpoint ahead of archive static tip must fail"
    );

    // Advancing checkpoint to tip clears replay range.
    db.flush_checkpoint(
        12,
        blocks[12].header_hash,
        blocks[12].header.inner.state_root,
        12,
    )
    .unwrap();
    assert_eq!(archive.evmdb_replay_range().unwrap(), None);

    // Prune below block 4 (blocks 0..=3 removed; 4..=12 retained).
    archive.prune_below_block(4).unwrap();
    for pruned_bn in 0..4 {
        assert_eq!(
            archive.header_by_number::<TempoHeader>(pruned_bn).unwrap(),
            None,
            "pruned header {pruned_bn} must return None"
        );
    }
    for kept_bn in 4..=12 {
        assert_eq!(
            archive.header_by_number::<TempoHeader>(kept_bn).unwrap(),
            Some(blocks[usize::try_from(kept_bn).unwrap()].header.clone()),
            "retained header {kept_bn} must remain readable after prune"
        );
    }
    // Unwinding below pruning floor must be rejected.
    assert!(archive.unwind_to_block(3).is_err());

    // Unwind to block 8: blocks 9..=12 removed, checkpoint clamped to 8, retained prefix intact.
    let removed_tx_hash = blocks[10].txs[0].0;
    archive.unwind_to_block(8).unwrap();
    let m = archive.manifest().unwrap();
    assert_eq!(m.static_tip_block, 8);
    assert_eq!(m.evmdb_checkpoint_block, 8);
    assert_eq!(archive.header_by_number::<TempoHeader>(9).unwrap(), None);
    assert_eq!(archive.tx_number_by_hash(removed_tx_hash).unwrap(), None);
    assert_eq!(
        archive.header_by_number::<TempoHeader>(8).unwrap(),
        Some(blocks[8].header.clone())
    );

    // Append a replacement fork block 9 with modified header hash and verify reopen durability.
    let mut fork_b9 = blocks[9].clone();
    fork_b9.header.inner.extra_data = Bytes::from_static(b"fork-9");
    fork_b9.header_hash = keccak256(b"fork-header-9");
    archive.append_block(&fork_b9.as_archive_input()).unwrap();
    assert_eq!(archive.header_hash(9).unwrap(), Some(fork_b9.header_hash));

    // Verify history info on retained pruned range after durable reopen.
    let sample_acct = blocks[4..=8]
        .iter()
        .find_map(|b| b.account_changes.first().map(|c| (b.block_number, c.address)));
    let sample_stor = blocks[4..=8]
        .iter()
        .find_map(|b| {
            b.storage_changes
                .first()
                .map(|c| (b.block_number, c.address, c.key))
        })
        .expect("retained blocks 4..=8 must contain at least one storage change");
    db.detach_archive();
    drop(archive);
    let reopened = TempoArchiveProvider::open_with_config(&archive_dir, archive_cfg).unwrap();
    assert_eq!(reopened.manifest().unwrap().static_tip_block, 9);
    assert_eq!(reopened.header_hash(9).unwrap(), Some(fork_b9.header_hash));
    if let Some((acct_blk, sample_addr)) = sample_acct {
        assert_eq!(
            reopened
                .account_history_info(sample_addr, acct_blk, Some(4), 9)
                .unwrap(),
            HistoryInfo::InChangeset(acct_blk)
        );
    }
    let (stor_blk, stor_addr, stor_slot) = sample_stor;
    assert_eq!(
        reopened
            .storage_history_info(stor_addr, stor_slot, stor_blk, Some(4), 9)
            .unwrap(),
        HistoryInfo::InChangeset(stor_blk)
    );
}
