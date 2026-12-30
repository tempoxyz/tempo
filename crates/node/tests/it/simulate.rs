use alloy::{
    hex,
    primitives::{Address, B256, Bytes, TxKind, U256, address},
    providers::{Provider, ProviderBuilder},
    rpc::types::{
        TransactionRequest,
        simulate::{SimBlock, SimulatePayload},
    },
    sol_types::SolEvent,
};
use eyre::WrapErr as _;
use reth_e2e_test_utils::wallet::test_signer;
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tempo_alloy::{rpc::TempoTransactionRequest, test_utils::CallBuilderExt};
use tempo_chainspec::spec::{TEMPO_T1_BASE_FEE, TempoChainSpec};
use tempo_contracts::precompiles::{ITIP20, ITIP20Factory};
use tempo_node::rpc::simulate::{TempoSimulateV1Response, Tip20TokenMetadata};
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP20_FACTORY_ADDRESS, tip403_registry::ALLOW_ALL_POLICY_ID,
};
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
    assert_eq!(meta.decimals, 6);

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

/// The token metadata of `tempo_simulateV1` has the token's decimals, and the name and symbol it had
/// at the requested block.
#[tokio::test(flavor = "multi_thread")]
async fn test_tempo_simulate_v1_follows_token_renames() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let setup = TestNodeBuilder::new().build_http_only().await?;
    let wallet = test_signer(0);
    let caller = wallet.address();
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(setup.http_url);

    let created = ITIP20Factory::new(TIP20_FACTORY_ADDRESS, provider.clone())
        .createToken_2(
            "Acme Corp".to_string(),
            "ACME".to_string(),
            "ACME".to_string(),
            PATH_USD_ADDRESS,
            caller,
            B256::random(),
            String::new(),
            18,
            ALLOW_ALL_POLICY_ID,
        )
        .gas_price(TEMPO_T1_BASE_FEE as u128)
        .gas(5_000_000)
        .mined()
        .await?;
    let token = ITIP20Factory::TokenCreated::decode_log(&created.logs()[1].inner)?.token;
    let token = ITIP20::new(token, provider.clone());

    let metadata = async |block: u64| -> eyre::Result<_> {
        let payload = json!({
            "blockStateCalls": [{ "calls": [{ "from": caller, "to": token.address() }] }],
        });
        let mut response: TempoSimulateV1Response<serde_json::Value> = provider
            .raw_request("tempo_simulateV1".into(), (payload, format!("{block:#x}")))
            .await?;
        Ok(response
            .token_metadata
            .remove(token.address())
            .expect("metadata of the called token"))
    };
    let expected = |name: &str, symbol: &str| Tip20TokenMetadata {
        name: name.to_string(),
        symbol: symbol.to_string(),
        currency: "ACME".to_string(),
        decimals: 18,
    };
    let before = provider.get_block_number().await?;
    assert_eq!(metadata(before).await?, expected("Acme Corp", "ACME"));

    for receipt in [
        token
            .setName("Acme Holdings".to_string())
            .gas_price(TEMPO_T1_BASE_FEE as u128)
            .gas(1_000_000)
            .mined()
            .await?,
        token
            .setSymbol("ACMH".to_string())
            .gas_price(TEMPO_T1_BASE_FEE as u128)
            .gas(1_000_000)
            .mined()
            .await?,
    ] {
        assert!(receipt.status());
    }
    let after = provider.get_block_number().await?;
    assert_eq!(metadata(after).await?, expected("Acme Holdings", "ACMH"));
    assert_eq!(metadata(before).await?, expected("Acme Corp", "ACME"));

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
