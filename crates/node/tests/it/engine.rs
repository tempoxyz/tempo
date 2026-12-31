//! Tests of how the engine validates the blocks it receives.

use crate::utils::{LocalTestNode, TestNodeBuilder, t1_account, tempo_test_setup};
use alloy::{
    consensus::BlockHeader,
    primitives::{Address, B256, Bytes, U256, bytes, keccak256},
    providers::Provider,
    signers::SignerSync,
};
use alloy_rpc_types_engine::PayloadStatusEnum;
use reth_e2e_test_utils::wallet::Wallet;
use reth_ethereum::chainspec::EthChainSpec;
use reth_node_api::BuiltPayload;
use reth_node_metrics::recorder::{PrometheusRecorder, install_prometheus_recorder};
use reth_primitives_traits::SealedBlock;
use std::{num::NonZeroU64, sync::Arc};
use tempo_chainspec::{TempoChainSpec, spec::TEMPO_T1_BASE_FEE};
use tempo_evm::{
    alloy_eip7928::{BlockAccessIndex, BlockAccessList},
    consensus::validate_sidecar,
};
use tempo_node::node::TempoNode;
use tempo_payload_types::TempoExecutionData;
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::{
    Block, TempoHeader, TempoTransaction, TempoTxEnvelope,
    transaction::{Call, TEMPO_EXPIRING_NONCE_KEY},
};
use test_case::test_case;

/// The engine reports a block whose header is invalid as `INVALID` without executing it.
///
/// Each case takes a valid block with one transaction and makes one field of its header invalid.
///
/// One node builds the blocks and another node receives them, because an engine does not execute
/// the blocks that its own payload builder executed.
#[test_case(
    |header, _| header.general_gas_limit += 1,
    "general gas limit 30000001 does not match expected 30000000" ;
    "general gas limit"
)]
#[test_case(
    |header, _| header.shared_gas_limit += 1,
    "shared gas limit 1 does not match expected 0" ;
    "shared gas limit"
)]
#[test_case(
    |header, parent| header.inner.timestamp = parent.inner.timestamp - 1,
    "block timestamp 1710338135000 is in the past compared to the parent timestamp 1710338136000" ;
    "timestamp before the parent"
)]
#[tokio::test(flavor = "multi_thread")]
async fn rejects_invalid_header_without_execution(
    invalidate: fn(&mut TempoHeader, &TempoHeader),
    validation_error: &str,
) -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new()
        .with_node_count(2)
        .build_multi_node()
        .await?;
    let metrics = install_prometheus_recorder();
    let mut builder = setup.nodes.remove(0);
    let receiver = setup.nodes.remove(0);
    let engine = receiver.inner.add_ons_handle.beacon_engine_handle.clone();

    // The parent is not the genesis block, so its timestamp is above zero.
    let parent = builder.advance_block().await?.block().clone();
    let status = engine
        .new_payload(TempoExecutionData {
            block_access_list: None,
            block: parent.clone().into(),
        })
        .await?;
    assert_eq!(status.status, PayloadStatusEnum::Valid);

    let chain_id = builder.rpc_provider().get_chain_id().await?;
    let raw_tx = t1_account(&Wallet::default().with_chain_id(chain_id), 0)
        .tx()
        .to(Address::ZERO)
        .await;
    builder.inject_tx(raw_tx).await?;
    let valid = builder.new_payload().await?.block().clone();
    assert_eq!(valid.body().transactions.len(), 1);

    let mut invalid = valid.clone_block();
    invalidate(&mut invalid.header, parent.header());
    let invalid = SealedBlock::seal_slow(invalid);

    let executed_before = executed_gas(metrics);
    let status = engine
        .new_payload(TempoExecutionData {
            block_access_list: None,
            block: invalid.into(),
        })
        .await?;
    assert_eq!(
        status.status,
        PayloadStatusEnum::Invalid {
            validation_error: validation_error.to_string()
        }
    );
    assert_eq!(executed_gas(metrics), executed_before);

    // The engine executes the block that the invalid block was made from.
    let status = engine
        .new_payload(TempoExecutionData {
            block_access_list: None,
            block: valid.into(),
        })
        .await?;
    assert_eq!(status.status, PayloadStatusEnum::Valid);
    assert!(executed_gas(metrics) > executed_before);

    Ok(())
}

/// Returns the gas of the blocks that the engines of this process have executed.
fn executed_gas(recorder: &PrometheusRecorder) -> u64 {
    recorder
        .handle()
        .render()
        .lines()
        .find(|line| line.starts_with("reth_sync_execution_gas_processed_total"))
        .and_then(|line| line.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

/// Submit the same forged header to independent engines. The sidecar matches the
/// header, so only execution can expose the forgery. The serial engine gets no hints.
async fn assert_rejected_by_both(
    parallel: &LocalTestNode,
    serial: &LocalTestNode,
    block: Block,
    sidecar: Bytes,
    validation_error: String,
) -> eyre::Result<()> {
    validate_sidecar(&block.header, Some(&sidecar))?;
    let block = SealedBlock::seal_slow(block);
    let expected = PayloadStatusEnum::Invalid { validation_error };
    for (node, block_access_list) in [(parallel, Some(sidecar)), (serial, None)] {
        let status = node
            .inner
            .add_ons_handle
            .beacon_engine_handle
            .new_payload(TempoExecutionData {
                block: block.clone().into(),
                block_access_list,
            })
            .await?;
        assert_eq!(status.status, expected);
    }
    Ok(())
}

/// Distinct importers must agree with a real builder on changes visible at each BAL index.
/// Slots 0–5 hold NUMBER, TIMESTAMP, BASEFEE, COINBASE, PREVRANDAO and BLOCKHASH(number-1).
/// Every call overwrites slot 6 with its first calldata word.
#[tokio::test(flavor = "multi_thread")]
async fn bal_import_matches_serial_and_detects_forged_changes() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let spec = Arc::new(TempoChainSpec::from_genesis(serde_json::from_str(
        include_str!("../assets/test-genesis.json"),
    )?));
    let wallet = Wallet::default().with_chain_id(spec.chain_id());
    let (mut nodes, _) = tempo_test_setup(4, spec.clone())
        .with_connect_nodes(false)
        .with_dev_mode(true)
        .with_node(|_| {
            TempoNode::default().map_payload_builder_builder(|mut config| {
                config.enable_bal = true;
                config
            })
        })
        .build()
        .await?;
    let mut builder = nodes.remove(0);
    let parallel = nodes.remove(0);
    let serial = nodes.remove(0);
    let disconnected = nodes.remove(0);
    let mut deployer = t1_account(&wallet, 0);
    let contract = deployer.next_contract_address();
    let code = bytes!(
        "6023600c60003960236000f34360005542600155486002554160035544600455600143034060055560003560065500"
    );
    let deploy = deployer.deploy(code).await;
    builder.rpc.inject_tx(deploy).await?;
    let parent = builder.advance_block_synced().await?;
    assert_eq!(parent.block().body().transactions.len(), 1);
    assert!(parent.block_access_list().is_some());
    assert_eq!(
        parallel.import_payload(parent.clone()).await?,
        parent.block().hash()
    );
    assert_eq!(
        serial.import_payload(parent.clone()).await?,
        parent.block().hash()
    );
    let valid_before = NonZeroU64::new(parent.block().timestamp() + 20);
    for nonce in 0..12 {
        let input = U256::from(nonce + 1).to_be_bytes::<32>();
        let unsigned = TempoTransaction {
            chain_id: spec.chain_id(),
            max_fee_per_gas: u128::from(TEMPO_T1_BASE_FEE),
            max_priority_fee_per_gas: u128::from(TEMPO_T1_BASE_FEE),
            fee_token: Some(PATH_USD_ADDRESS),
            gas_limit: 3_000_000,
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            nonce,
            valid_before,
            calls: vec![Call::new(contract, Bytes::from(input))],
            ..Default::default()
        };
        let signature = deployer
            .signer()
            .sign_hash_sync(&unsigned.signature_hash())?;
        let tx = TempoTxEnvelope::from(unsigned.into_signed(signature.into()));
        builder
            .rpc
            .inject_tx(alloy_eips::eip2718::Encodable2718::encoded_2718(&tx).into())
            .await?;
    }
    let payload = builder.new_payload().await?;
    let transactions = &payload.block().body().transactions;
    assert_eq!(transactions.len(), 12);
    let hash = payload.block().hash();
    let raw = payload.block_access_list().expect("builder omitted list");
    assert_eq!(
        Some(keccak256(raw)),
        payload.block().block_access_list_hash()
    );
    // Deliver the child first. This importer has never seen the parent and
    // cannot fetch it from peers. Connecting the parent must recover the BAL
    // without a second submission of the child.
    let metrics = install_prometheus_recorder();
    let reconnected = || {
        metrics
            .handle()
            .render()
            .lines()
            .find(|line| line.starts_with("reth_tempo_reconnected_bal_total"))
            .and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let before = reconnected();
    let disconnected_engine = &disconnected.inner.add_ons_handle.beacon_engine_handle;
    assert_eq!(
        disconnected_engine
            .new_payload(payload.clone().into_execution_data())
            .await?
            .status,
        PayloadStatusEnum::Syncing
    );
    assert_eq!(
        disconnected.import_payload(parent.clone()).await?,
        parent.block().hash()
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while reconnected() == before {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await?;
    // reorg_to only sends forkchoiceUpdated and checks the latest header. Unlike
    // import_payload it cannot rescue a failed reconnect by submitting the child again.
    disconnected.reorg_to(hash).await?;

    let mut archived = payload.clone().into_execution_data();
    archived.block_access_list = None;
    let serial_engine = &serial.inner.add_ons_handle.beacon_engine_handle;
    assert_eq!(
        serial_engine.new_payload(archived).await?.status,
        PayloadStatusEnum::Valid
    );

    let mut forged = payload.block().clone_block();
    let empty = bytes!("0xc0");
    forged.header.inner.block_access_list_hash = Some(keccak256(&empty));
    let parallel_engine = &parallel.inner.add_ons_handle.beacon_engine_handle;
    // A bad attachment must not poison the valid header that we import below.
    let mut corrupted = payload.clone().into_execution_data();
    corrupted.block_access_list = Some(empty.clone());
    let expected = validate_sidecar(payload.block().header(), Some(&empty)).unwrap_err();
    assert_eq!(
        parallel_engine.new_payload(corrupted).await?.status,
        PayloadStatusEnum::Invalid {
            validation_error: expected.to_string()
        }
    );

    // With no attachment, serial execution must still reject a forged commitment.
    let expected = validate_sidecar(&forged.header, Some(raw)).unwrap_err();
    let forged = SealedBlock::seal_slow(forged);
    let archived = TempoExecutionData {
        block: forged.clone().into(),
        block_access_list: None,
    };
    assert_eq!(
        serial_engine.new_payload(archived).await?.status,
        PayloadStatusEnum::Invalid {
            validation_error: expected.to_string()
        }
    );

    let status = parallel_engine
        .new_payload(TempoExecutionData {
            block: forged.into(),
            block_access_list: Some(empty),
        })
        .await?;
    let PayloadStatusEnum::Invalid { validation_error } = status.status else {
        panic!("forged BAL accepted: {status:?}");
    };
    assert_eq!(
        validation_error,
        format!(
            "EVM execution failed: database error: Account {} not found in BAL",
            deployer.address()
        )
    );

    // Every call writes a distinct word in 1..=12. Replacing the first with 13 keeps
    // the next SSTORE a nonzero overwrite, preserving gas, receipts and final state.
    let slot = U256::from(6);
    let mut list: BlockAccessList = alloy_rlp::decode_exact(raw)?;
    let account = list
        .iter_mut()
        .find(|account| account.address == contract)
        .unwrap();
    let writes = &mut account
        .storage_changes
        .iter_mut()
        .find(|change| change.slot == slot)
        .unwrap()
        .changes;
    assert_eq!(writes.len(), transactions.len());
    for (index, (write, tx)) in writes.iter().zip(transactions).enumerate() {
        assert_eq!(
            write.block_access_index,
            BlockAccessIndex::from_tx_index(index as u64)
        );
        assert_eq!(
            write.new_value,
            U256::from(tx.as_aa().unwrap().tx().nonce + 1)
        );
    }
    let final_value = writes.last().unwrap().new_value;
    writes[0].new_value = U256::from(13);
    let tampered = Bytes::from(alloy_rlp::encode(&list));
    let mut wrong_history = payload.block().clone_block();
    wrong_history.header.inner.block_access_list_hash = Some(keccak256(&tampered));
    let mismatch = validate_sidecar(&wrong_history.header, Some(raw)).unwrap_err();
    assert_rejected_by_both(
        &parallel,
        &serial,
        wrong_history,
        tampered,
        mismatch.to_string(),
    )
    .await?;

    // Keep the BAL and all signed transactions intact, but change the TIP-1173 commitment.
    let mut wrong_root = payload.block().clone_block();
    let root = wrong_root
        .header
        .expiring_nonce_root
        .replace(B256::ZERO)
        .unwrap();
    assert_ne!(root, B256::ZERO);
    let expected = format!(
        "expiring nonce root mismatch: header {:?}, computed {root}",
        wrong_root.header.expiring_nonce_root
    );
    assert_rejected_by_both(&parallel, &serial, wrong_root, raw.clone(), expected).await?;

    let header = payload.block().header().clone();
    assert!(
        payload
            .executed_block()
            .unwrap()
            .execution_output
            .result
            .receipts
            .iter()
            .all(|receipt| receipt.success)
    );
    serial.reorg_to(hash).await?;
    assert_eq!(parallel.import_payload(payload).await?, hash);
    for node in [&disconnected, &serial, &parallel] {
        assert_eq!(
            node.rpc_provider().get_storage_at(contract, slot).await?,
            final_value
        );
    }
    assert_eq!(
        disconnected
            .rpc_provider()
            .get_storage_at(contract, U256::ZERO)
            .await?,
        U256::from(parent.block().number() + 1)
    );
    let provider = parallel.rpc_provider();
    assert_eq!(
        provider.get_storage_at(contract, U256::ZERO).await?,
        U256::from(parent.block().number() + 1)
    );
    assert_eq!(
        provider.get_storage_at(contract, U256::ONE).await?,
        U256::from(header.timestamp())
    );
    assert_eq!(
        provider.get_storage_at(contract, U256::from(2)).await?,
        U256::from(header.base_fee_per_gas().unwrap())
    );
    assert_eq!(
        provider.get_storage_at(contract, U256::from(3)).await?,
        U256::from_be_bytes(header.beneficiary().into_word().0)
    );
    assert_eq!(
        provider.get_storage_at(contract, U256::from(4)).await?,
        U256::from_be_bytes(header.mix_hash().unwrap().0)
    );
    assert_eq!(
        provider.get_storage_at(contract, U256::from(5)).await?,
        U256::from_be_bytes(parent.block().hash().0)
    );
    Ok(())
}
