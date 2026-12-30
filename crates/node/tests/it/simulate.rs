use alloy::{
    hex,
    primitives::{Address, B256, Bytes, TxKind, U256, address},
    providers::{Provider, ProviderBuilder},
    rpc::types::{
        BlockNumberOrTag, TransactionRequest,
        simulate::{SimBlock, SimulatePayload},
    },
    sol_types::SolEvent,
};
use eyre::{OptionExt as _, WrapErr as _};
use reth_e2e_test_utils::wallet::test_signer;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tempo_alloy::{rpc::TempoTransactionRequest, test_utils::CallBuilderExt};
use tempo_chainspec::spec::{TEMPO_T1_BASE_FEE, TEMPO_T1_TX_GAS_LIMIT_CAP, TempoChainSpec};
use tempo_contracts::precompiles::ITIP20Factory;
use tempo_node::rpc::simulate::{TempoSimulateV1Response, Tip20TokenMetadata};
use tempo_precompiles::{PATH_USD_ADDRESS, TIP20_FACTORY_ADDRESS};
use tempo_primitives::transaction::tempo_transaction::Call;

use crate::utils::{TestNodeBuilder, setup_test_token, tempo_test_setup};

#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let setup = TestNodeBuilder::new().build_http_only().await?;
    let http_url = setup.http_url;

    let wallet = test_signer(0);
    let caller = wallet.address();
    let provider = ProviderBuilder::new().wallet(wallet).connect_http(http_url);

    let token = setup_test_token(provider.clone(), caller).await?;
    let token_addr = *token.address();

    let mint_amount = U256::from(1_000_000u64);
    token
        .mint(caller, mint_amount)
        .gas_price(TEMPO_T1_BASE_FEE as u128)
        .gas(1_000_000)
        .mined()
        .await?;

    // Construct a TIP20 call and insert into calls
    let recipient = Address::random();
    let calldata = token.transfer(recipient, mint_amount).calldata().clone();

    let payload = json!({
        "blockStateCalls": [{
            "calls": [{
                "from": format!("{caller:#x}"),
                "to": format!("{token_addr:#x}"),
                "input": hex::encode_prefixed(&calldata),
            }]
        }],
        "traceTransfers": true,
    });

    let response: TempoSimulateV1Response<serde_json::Value> = provider
        .raw_request("tempo_simulateV1".into(), (payload,))
        .await?;
    assert!(!response.blocks.is_empty());

    // Assert expected metadata
    let meta = response
        .token_metadata
        .get(&token_addr)
        .expect("Could not get metadata");

    assert_eq!(meta.name, "Test");
    assert_eq!(meta.symbol, "TEST");
    assert_eq!(meta.currency, "USD");

    // Construct calls that target a non-TIP20 address and an undeployed TIP20 address
    let undeployed_tip20 = address!("0x20C000000000000000000000ffffffffffffffff");
    let payload = json!({
        "blockStateCalls": [{
            "calls": [
                {
                    "from": format!("{:#x}", Address::ZERO),
                    "to": format!("{:#x}", Address::random()),
                },
                {
                    "from": format!("{:#x}", Address::ZERO),
                    "to": format!("{undeployed_tip20:#x}"),
                },
            ]
        }],
    });

    let response: TempoSimulateV1Response<serde_json::Value> = provider
        .raw_request("tempo_simulateV1".into(), (payload,))
        .await?;

    assert!(
        response.token_metadata.is_empty(),
        "expected empty token metadata for non-TIP-20 and undeployed TIP-20 targets"
    );

    Ok(())
}

/// `tempo_simulateV1` returns the name and symbol a token has at the requested block, before and
/// after a rename.
#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1_token_rename() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let setup = TestNodeBuilder::new().build_http_only().await?;
    let wallet = test_signer(0);
    let caller = wallet.address();
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(setup.http_url);

    let token = setup_test_token(provider.clone(), caller).await?;
    let payload = json!({
        "blockStateCalls": [{ "calls": [{ "from": caller, "to": token.address() }] }],
    });
    let metadata_at = async |block: BlockNumberOrTag| -> eyre::Result<Tip20TokenMetadata> {
        let mut response: TempoSimulateV1Response<serde_json::Value> = provider
            .raw_request("tempo_simulateV1".into(), (&payload, block))
            .await?;
        response
            .token_metadata
            .remove(token.address())
            .ok_or_eyre("token metadata missing")
    };
    let metadata = |name: &str, symbol: &str| Tip20TokenMetadata {
        name: name.to_string(),
        symbol: symbol.to_string(),
        currency: "USD".to_string(),
    };

    let before_rename = provider.get_block_number().await?;
    assert_eq!(
        metadata_at(BlockNumberOrTag::Latest).await?,
        metadata("Test", "TEST")
    );

    token
        .setName("Renamed".to_string())
        .gas_price(TEMPO_T1_BASE_FEE as u128)
        .gas(1_000_000)
        .mined()
        .await?;
    token
        .setSymbol("RNM".to_string())
        .gas_price(TEMPO_T1_BASE_FEE as u128)
        .gas(1_000_000)
        .mined()
        .await?;

    assert_eq!(
        metadata_at(BlockNumberOrTag::Latest).await?,
        metadata("Renamed", "RNM")
    );
    assert_eq!(
        metadata_at(before_rename.into()).await?,
        metadata("Test", "TEST")
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1_omits_oversized_token_metadata() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let setup = TestNodeBuilder::new().build_http_only().await?;
    let wallet = test_signer(0);
    let caller = wallet.address();
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(setup.http_url);
    let factory = ITIP20Factory::new(TIP20_FACTORY_ADDRESS, provider.clone());

    let create_token = async |name_len, symbol_len, currency_len| -> eyre::Result<Address> {
        let receipt = factory
            .createToken_0(
                "n".repeat(name_len),
                "s".repeat(symbol_len),
                "c".repeat(currency_len),
                PATH_USD_ADDRESS,
                caller,
                B256::random(),
            )
            .gas_price(TEMPO_T1_BASE_FEE as u128)
            .gas(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .mined()
            .await?;
        Ok(ITIP20Factory::TokenCreated::decode_log(&receipt.logs()[1].inner)?.token)
    };
    let largest = create_token(256, 256, 256).await?;
    let tokens = [
        largest,
        create_token(257, 1, 1).await?,
        create_token(1, 257, 1).await?,
        create_token(1, 1, 257).await?,
    ];

    let payload = json!({
        "blockStateCalls": [{
            "calls": tokens.map(|token| json!({ "from": caller, "to": token })),
        }],
    });
    let response: TempoSimulateV1Response<serde_json::Value> = provider
        .raw_request("tempo_simulateV1".into(), (payload,))
        .await?;
    assert_eq!(
        response.token_metadata,
        BTreeMap::from([(
            largest,
            Tip20TokenMetadata {
                name: "n".repeat(256),
                symbol: "s".repeat(256),
                currency: "c".repeat(256),
            },
        )])
    );

    Ok(())
}

/// `tempo_simulateV1` rejects a payload over the call limit before decoding its calls, like
/// `eth_simulateV1`.
#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1_bounds_calls() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let setup = TestNodeBuilder::new().build_http_only().await?;
    let provider = ProviderBuilder::new().connect_http(setup.http_url);

    let payload = json!({ "blockStateCalls": [{ "calls": vec![json!({}); 4097] }] });
    let err = provider
        .raw_request::<_, serde_json::Value>("tempo_simulateV1".into(), (payload,))
        .await
        .unwrap_err();
    let err = err.as_error_resp().expect("JSON-RPC error");
    assert_eq!(err.code, -32602);
    assert_eq!(err.message, "too many calls in simulation payload");

    Ok(())
}

/// `tempo_simulateV1` completes on a node that allows a single tracing task at a time.
#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1_single_tracing_permit() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let chain_spec = TempoChainSpec::from_genesis(serde_json::from_str(include_str!(
        "../assets/test-genesis.json"
    ))?);
    let (node, _wallet) = tempo_test_setup(1, Arc::new(chain_spec))
        .with_rpc_modifier(|mut rpc| {
            rpc.rpc_proof_permits = 1;
            rpc
        })
        .build_single()
        .await?;
    let provider = ProviderBuilder::new().connect_http(node.rpc_url());

    let payload = json!({ "blockStateCalls": [{ "calls": [] }] });
    let response: TempoSimulateV1Response<serde_json::Value> = tokio::time::timeout(
        Duration::from_secs(30),
        provider.raw_request("tempo_simulateV1".into(), (payload,)),
    )
    .await
    .wrap_err("tempo_simulateV1 did not complete")??;
    assert_eq!(response.blocks.len(), 1);

    Ok(())
}

/// Calls on a `nonceKey` lane without a nonce simulate with the lane's nonce, not the sender's
/// protocol nonce.
#[tokio::test(flavor = "multi_thread")]
async fn test_simulate_fills_nonce_key_nonces() -> eyre::Result<()> {
    let setup = TestNodeBuilder::new().build_http_only().await?;
    let wallet = test_signer(0);
    let caller = wallet.address();
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(setup.http_url);
    // Moves the protocol nonce past the lane nonce.
    setup_test_token(provider.clone(), caller).await?;

    let call = TempoTransactionRequest {
        inner: TransactionRequest {
            from: Some(caller),
            gas: Some(1_000_000),
            max_fee_per_gas: Some(TEMPO_T1_BASE_FEE as u128),
            ..Default::default()
        },
        nonce_key: Some(U256::from(42)),
        calls: vec![Call {
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Bytes::new(),
        }],
        ..Default::default()
    };
    let payload = SimulatePayload {
        block_state_calls: vec![SimBlock {
            block_overrides: None,
            state_overrides: None,
            calls: vec![call.clone(), call],
        }],
        trace_transfers: false,
        validation: true,
        return_full_transactions: true,
    };
    let response: TempoSimulateV1Response<serde_json::Value> = provider
        .raw_request("tempo_simulateV1".into(), (payload,))
        .await?;
    let txs = &response.blocks[0].inner["transactions"];
    assert_eq!(txs[0]["nonce"], "0x0");
    assert_eq!(txs[1]["nonce"], "0x1");
    Ok(())
}
