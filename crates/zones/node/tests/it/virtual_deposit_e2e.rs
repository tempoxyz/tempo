//! TIP-1094 end to end: a plain TIP-20 transfer on a real L1 to a zone deposit address credits
//! the registered recipient on the zone, and a deposit to an unregistered master refunds the
//! sender on L1.

use alloy::primitives::{Address, B256, FixedBytes, U256, keccak256};
use eyre::WrapErr as _;
use futures::future::try_join_all;
use std::time::Duration;
use tempo_contracts::{
    precompiles::{IStorageCredits, ITIP20, STORAGE_CREDITS_ADDRESS},
    zones::{
        IZoneAddressRegistry, IZoneInbox, ZONE_ADDRESS_REGISTRY_ADDRESS, ZONE_TOKEN_ADDRESS,
        ZVDA_MASTER_REQUEST_DOMAIN, ZoneDepositAddress, ZonePortal,
    },
};
use tempo_precompiles::PATH_USD_ADDRESS;

use alloy::{
    providers::{DynProvider, Provider as _},
    sol_types::SolEvent as _,
};

use crate::utils::{
    L1TestNode, TIP20_TX_GAS, ZoneAccount, ZoneLaunch, ZoneTestNode, build_auth_token, signer_at,
    spawn_sequencer,
};
use zone_node::{DepositAllowlist, DepositAllowlistAdmin};

const L1_TIMEOUT: Duration = Duration::from_secs(30);
const KEY: B256 = B256::repeat_byte(0x5a);

fn deposit_address(zone_id: u32, master_id: [u8; 4], tag: u16) -> Address {
    let mut plaintext = [0u8; 6];
    plaintext[..4].copy_from_slice(&master_id);
    plaintext[4..].copy_from_slice(&tag.to_be_bytes());
    ZoneDepositAddress {
        zone_id,
        version: 1,
        ciphertext: zone_precompiles::ff1::encrypt(&KEY.0, 1, zone_id, plaintext).into(),
    }
    .encode()
}

/// Registers `recipient` and `creator` with `salt` from `registry`'s signer and returns the
/// master ID.
async fn register_master(
    registry: &IZoneAddressRegistry::IZoneAddressRegistryInstance<&DynProvider>,
    recipient: Address,
    creator: Address,
    salt: B256,
) -> eyre::Result<FixedBytes<4>> {
    let master_id = registry
        .registerMaster(recipient, creator, salt)
        .call()
        .await?;
    let receipt = registry
        .registerMaster(recipient, creator, salt)
        .gas(TIP20_TX_GAS * 10)
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(
        receipt.status(),
        "registerMaster failed (gas used: {})",
        receipt.gas_used
    );
    Ok(master_id)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_transfer_to_zone_deposit_address() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        virtual_address_keys: vec![KEY],
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;

    // The sender deposits normally first so it can pay for its zone registration.
    let mut sender = ZoneAccount::from_l1_and_zone(&l1, &zone, portal_address);
    l1.fund_user(sender.address(), 10_000_000).await?;
    sender.deposit(1_000_000, L1_TIMEOUT, &zone).await?;

    // Register a fresh recipient; the registry returns its master ID.
    let recipient = Address::repeat_byte(0xbe);
    let registry = IZoneAddressRegistry::new(ZONE_ADDRESS_REGISTRY_ADDRESS, sender.l2_provider());
    let master_id =
        register_master(&registry, recipient, Address::ZERO, B256::repeat_byte(1)).await?;

    // A plain TIP-20 transfer on L1 to the recipient's deposit address.
    let amount = 2_000_000u128;
    let fee = ZonePortal::new(portal_address, l1.provider())
        .calculateDepositFee()
        .call()
        .await?;
    let l1_token = ITIP20::new(PATH_USD_ADDRESS, sender.l1_provider());
    let receipt = l1_token
        .transfer(deposit_address(zone_id, master_id.0, 7), U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(receipt.status(), "transfer to deposit address failed");
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient,
        U256::from(amount - fee),
        L1_TIMEOUT,
    )
    .await?;

    // A deposit to an unregistered master refunds the sender on L1 once the batch settles.
    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    let receipt = l1_token
        .transfer(deposit_address(zone_id, [0xff; 4], 0), U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(
        receipt.status(),
        "transfer to unregistered deposit address failed"
    );
    // Measured after the transfer, so the pathUSD the sender paid for gas doesn't count. The
    // refund returns the net amount minus the portal's bounce-back fee.
    let before = l1.balance_of(PATH_USD_ADDRESS, sender.address()).await?;
    let bounceback_fee = ZonePortal::new(portal_address, l1.provider())
        .calculateBouncebackFee()
        .call()
        .await?;
    l1.wait_for_balance(
        PATH_USD_ADDRESS,
        sender.address(),
        before + U256::from(amount - fee - bounceback_fee),
        Duration::from_secs(60),
    )
    .await?;
    assert_eq!(
        zone.balance_of(ZONE_TOKEN_ADDRESS, Address::repeat_byte(0xff))
            .await?,
        U256::ZERO
    );

    Ok(())
}

/// A transfer to a zone deposit address pays the TIP-1171 deposit gas floor and fits the
/// 1,500,000 gas limit TIP-1094 recommends, including when it completes a bucket. A fresh portal
/// has cleared no slots, so it holds no TIP-1060 storage credits and pays for that checkpoint in
/// full, which the floor absorbs. The L1 cost doesn't depend on the zone, so no zone node runs.
#[tokio::test(flavor = "multi_thread")]
async fn test_transfer_to_zone_deposit_address_fits_recommended_gas_limit() -> eyre::Result<()> {
    const GAS_LIMIT: u64 = 1_500_000;
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let portal = ZonePortal::new(portal_address, l1.provider());
    let zone_id = portal.zoneId().call().await?;
    let floor = portal.DEPOSIT_GAS_FLOOR().call().await?;
    let per_bucket = portal.DEPOSITS_PER_BUCKET().call().await?;
    let to = deposit_address(zone_id, [0xab; 4], 1);
    let amount = U256::from(2_000_000u64);

    // The dev account is the sequencer, so a separate allowed account sends the transfers.
    let sender = l1.user_signer();
    let sender_address = sender.address();
    l1.fund_user(sender_address, 1_000_000_000).await?;
    let allowed = ZonePortal::new(portal_address, l1.admin_provider())
        .setAllowedAccount(sender_address, true)
        .send()
        .await
        .wrap_err("setAllowedAccount")?
        .get_receipt()
        .await?;
    eyre::ensure!(allowed.status(), "setAllowedAccount reverted");
    let provider = l1.provider_with_signer(sender);
    let l1_token = ITIP20::new(PATH_USD_ADDRESS, &provider);

    // The first append bootstraps the deposit checkpoints, which costs more than the floor.
    let bootstrap = l1_token
        .transfer(to, amount)
        .gas(2 * GAS_LIMIT)
        .send()
        .await
        .wrap_err("bootstrap transfer")?
        .get_receipt()
        .await?;
    eyre::ensure!(
        bootstrap.status(),
        "bootstrap transfer to deposit address failed"
    );

    let (mid_bucket_min_gas_limit, mid_bucket_gas_used) =
        send_measured_transfer(&l1_token, sender_address, to, amount, floor, GAS_LIMIT).await?;
    assert!(
        portal.depositBuckets(U256::from(1)).call().await.is_err(),
        "a mid-bucket transfer wrote a checkpoint"
    );

    // Fill the bucket up to the entry before its last.
    let last_in_bucket = portal.depositBucketBase().call().await? + per_bucket;
    let fillers = last_in_bucket - portal.depositCount().call().await? - 1;
    let nonce = provider
        .get_transaction_count(sender_address)
        .pending()
        .await?;
    // Sent in batches, so the pool never holds more transactions that wait for a nonce or the
    // base fee than its limit for the fee token.
    let nonces = nonce..nonce + fillers;
    for start in nonces.clone().step_by(32) {
        try_join_all((start..nonces.end.min(start + 32)).map(|nonce| {
            let transfer = l1_token.transfer(to, amount).gas(GAS_LIMIT).nonce(nonce);
            async move {
                let receipt = transfer.send().await?.get_receipt().await?;
                eyre::ensure!(receipt.status(), "filler transfer failed");
                Ok(())
            }
        }))
        .await?;
    }
    assert_eq!(portal.depositCount().call().await?, last_in_bucket - 1);
    let credits = IStorageCredits::new(STORAGE_CREDITS_ADDRESS, l1.provider());
    assert_eq!(credits.balanceOf(portal_address).call().await?, 0);

    let (boundary_min_gas_limit, boundary_gas_used) =
        send_measured_transfer(&l1_token, sender_address, to, amount, floor, GAS_LIMIT).await?;
    assert_eq!(
        portal.depositBuckets(U256::from(1)).call().await?,
        portal.currentDepositQueueHash().call().await?,
        "the transfer completing the bucket wrote no checkpoint"
    );
    assert_eq!(
        boundary_gas_used, mid_bucket_gas_used,
        "the floor didn't absorb the checkpoint write"
    );
    assert!(
        boundary_min_gas_limit <= mid_bucket_min_gas_limit,
        "the checkpoint write raised the gas limit needed from {mid_bucket_min_gas_limit} to \
         {boundary_min_gas_limit}"
    );

    Ok(())
}

/// Finds the smallest gas limit a transfer of `amount` to `to` succeeds with, then sends it from
/// `sender` with `gas_limit`. Returns that smallest limit and the gas the sent transfer used,
/// after checking that it succeeded, used at least `floor` and needed no more than `gas_limit`.
async fn send_measured_transfer(
    l1_token: &ITIP20::ITIP20Instance<&DynProvider>,
    sender: Address,
    to: Address,
    amount: U256,
    floor: U256,
    gas_limit: u64,
) -> eyre::Result<(u64, u64)> {
    let estimate = l1_token
        .transfer(to, amount)
        .estimate_gas()
        .await
        .wrap_err("estimate transfer gas")?;
    // `eth_estimateGas` stops within a tolerance, so search for the exact minimum gas limit.
    let (mut low, mut high) = (u64::try_from(floor)?, 2 * gas_limit);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if l1_token.transfer(to, amount).gas(mid).call().await.is_ok() {
            high = mid;
        } else {
            low = mid;
        }
    }
    let min_gas_limit = high;
    // The provider's cached nonce misses transfers sent with an explicit nonce.
    let nonce = l1_token
        .provider()
        .get_transaction_count(sender)
        .pending()
        .await?;
    let receipt = l1_token
        .transfer(to, amount)
        .gas(gas_limit)
        .nonce(nonce)
        .send()
        .await
        .wrap_err("transfer at the gas limit")?
        .get_receipt()
        .await?;
    tracing::info!(
        estimate,
        min_gas_limit,
        gas_used = receipt.gas_used,
        headroom = gas_limit.saturating_sub(min_gas_limit),
        "transfer to a zone deposit address"
    );
    eyre::ensure!(
        receipt.status(),
        "transfer with a {gas_limit} gas limit failed: estimate {estimate}, used {}",
        receipt.gas_used
    );
    assert!(
        U256::from(receipt.gas_used) >= floor,
        "used {} gas, below the {floor} floor",
        receipt.gas_used
    );
    assert!(
        min_gas_limit <= gas_limit,
        "needs a {min_gas_limit} gas limit, above {gas_limit}"
    );
    Ok((min_gas_limit, receipt.gas_used))
}

/// With the sequencer deposit allowlist written, a virtual deposit to a registered but unlisted
/// recipient is refunded to the originator on L1, and is credited once the recipient is listed.
#[tokio::test(flavor = "multi_thread")]
async fn test_deposit_allowlist_rejects_virtual_deposits_to_unlisted_recipients() -> eyre::Result<()>
{
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let receipt = ZonePortal::new(portal_address, l1.provider_with_signer(l1.admin_signer()))
        .setAccessMode(false)
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(receipt.status(), "setAccessMode failed");
    let datadir = tempfile::tempdir()?;
    // This test changes the list in process, so no admin signs RPC writes.
    let allowlist = DepositAllowlist::load(
        datadir.path().join("deposit-allowlist.json"),
        DepositAllowlistAdmin {
            address: Address::ZERO,
            zone_chain_id: 0,
        },
    )?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        virtual_address_keys: vec![KEY],
        deposit_allowlist: Some(allowlist.clone()),
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;

    let mut sender = ZoneAccount::with_signer(signer_at(3), &l1, &zone, portal_address);
    l1.fund_user(sender.address(), 10_000_000).await?;
    sender.deposit(1_000_000, L1_TIMEOUT, &zone).await?;

    let recipient = Address::repeat_byte(0xbe);
    let registry = IZoneAddressRegistry::new(ZONE_ADDRESS_REGISTRY_ADDRESS, sender.l2_provider());
    let master_id =
        register_master(&registry, recipient, Address::ZERO, B256::repeat_byte(1)).await?;

    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    allowlist.replace(vec![sender.address()])?;

    let amount = 2_000_000u128;
    let portal = ZonePortal::new(portal_address, l1.provider());
    let fee = portal.calculateDepositFee().call().await?;
    let bounceback_fee = portal.calculateBouncebackFee().call().await?;
    let l1_token = ITIP20::new(PATH_USD_ADDRESS, sender.l1_provider());
    let to = deposit_address(zone_id, master_id.0, 7);

    // The recipient is not listed: the sender is refunded on L1 and the recipient gets nothing.
    let receipt = l1_token
        .transfer(to, U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(receipt.status(), "transfer to deposit address failed");
    let before = l1.balance_of(PATH_USD_ADDRESS, sender.address()).await?;
    l1.wait_for_balance(
        PATH_USD_ADDRESS,
        sender.address(),
        before + U256::from(amount - fee - bounceback_fee),
        Duration::from_secs(60),
    )
    .await?;
    assert_eq!(
        zone.balance_of(ZONE_TOKEN_ADDRESS, recipient).await?,
        U256::ZERO
    );

    // Once the recipient is listed, the same transfer is credited.
    allowlist.set(&[recipient], true)?;
    let receipt = l1_token
        .transfer(to, U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(receipt.status(), "transfer to deposit address failed");
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient,
        U256::from(amount - fee),
        L1_TIMEOUT,
    )
    .await?;

    Ok(())
}

/// A registered recipient gets its deposit address from `zone_deriveDepositAddresses` once the
/// registration settles, and reads the credit's tag from its own `eth_getLogs`, all over the
/// authenticated zone RPC and without the address key.
#[tokio::test(flavor = "multi_thread")]
async fn test_recipient_derives_addresses_and_reads_results_over_rpc() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        virtual_address_keys: vec![KEY],
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;
    let config = zone_node::rpc::RedactedRpcConfig {
        listen_addr: ([127, 0, 0, 1], 0).into(),
        zone_id,
        chain_id: zone.provider().get_chain_id().await?,
        max_auth_token_validity: zone_node::rpc::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
        max_response_size: 16 * 1024 * 1024,
        zone_portal: portal_address,
    };
    let rpc_url = format!(
        "http://{}",
        zone_node::rpc::start_redacted_rpc(config.clone(), zone.rpc_api(config.clone()).await?)
            .await?
    );
    let recipient = alloy_signer_local::PrivateKeySigner::random();
    let token = build_auth_token(&recipient, config.zone_id, config.chain_id);
    let call = |method: &'static str, params: serde_json::Value| {
        let (rpc_url, token) = (rpc_url.clone(), token.clone());
        async move {
            let response: serde_json::Value = reqwest::Client::new()
                .post(rpc_url)
                .header("x-authorization-token", token)
                .json(&serde_json::json!({
                    "jsonrpc": "2.0", "method": method, "params": params, "id": 1
                }))
                .send()
                .await?
                .json()
                .await?;
            eyre::Ok(response)
        }
    };

    // Someone else registers the recipient and passes on the returned master ID.
    let mut sender = ZoneAccount::from_l1_and_zone(&l1, &zone, portal_address);
    l1.fund_user(sender.address(), 10_000_000).await?;
    sender.deposit(1_000_000, L1_TIMEOUT, &zone).await?;
    let registry = IZoneAddressRegistry::new(ZONE_ADDRESS_REGISTRY_ADDRESS, sender.l2_provider());
    let master_id = register_master(
        &registry,
        recipient.address(),
        Address::ZERO,
        B256::repeat_byte(2),
    )
    .await?;

    // Derivation waits for the registration to settle on Tempo.
    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    let params = serde_json::json!([{ "masterId": master_id, "userTags": [7, 8] }]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let derived = loop {
        let response = call("zone_deriveDepositAddresses", params.clone()).await?;
        if let Some(result) = response.get("result") {
            break result.clone();
        }
        eyre::ensure!(
            tokio::time::Instant::now() < deadline,
            "registration never settled: {response}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(derived["version"], 1);
    assert_eq!(
        serde_json::from_value::<Address>(derived["recipient"].clone())?,
        recipient.address()
    );
    assert_eq!(
        serde_json::from_value::<Address>(derived["creator"].clone())?,
        Address::ZERO
    );
    let addresses: Vec<Address> = serde_json::from_value(derived["addresses"].clone())?;
    assert_eq!(
        addresses,
        vec![
            deposit_address(zone_id, master_id.0, 7),
            deposit_address(zone_id, master_id.0, 8)
        ]
    );

    // Another caller can't derive the recipient's addresses.
    let other = alloy_signer_local::PrivateKeySigner::random();
    let response: serde_json::Value = reqwest::Client::new()
        .post(rpc_url.clone())
        .header(
            "x-authorization-token",
            build_auth_token(&other, config.zone_id, config.chain_id),
        )
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "method": "zone_deriveDepositAddresses", "params": params, "id": 1
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(response.get("result").is_none(), "{response}");

    // Pay the second address and read the result as the recipient.
    let amount = 2_000_000u128;
    let fee = ZonePortal::new(portal_address, l1.provider())
        .calculateDepositFee()
        .call()
        .await?;
    let receipt = ITIP20::new(PATH_USD_ADDRESS, sender.l1_provider())
        .transfer(addresses[1], U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(receipt.status(), "transfer to deposit address failed");
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient.address(),
        U256::from(amount - fee),
        L1_TIMEOUT,
    )
    .await?;
    let logs = call(
        "eth_getLogs",
        serde_json::json!([{
            "fromBlock": "0x0",
            "toBlock": "latest",
            "topics": [
                IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH,
                recipient.address().into_word(),
            ],
        }]),
    )
    .await?;
    let logs: Vec<alloy::rpc::types::Log> = serde_json::from_value(logs["result"].clone())?;
    assert_eq!(logs.len(), 1);
    let event = IZoneInbox::VirtualDepositProcessed::decode_log(&logs[0].inner)?.data;
    assert_eq!(event.to, recipient.address());
    assert_eq!(event.originator, sender.address());
    assert_eq!(event.masterId, master_id);
    assert_eq!(event.userTag, FixedBytes::from(8u16.to_be_bytes()));
    assert_eq!(event.amount, amount - fee);

    Ok(())
}

/// With two key files configured, the sequencer initializes version 1 and then version 2, and a
/// transfer to a version-2 address is credited.
#[tokio::test(flavor = "multi_thread")]
async fn test_second_key_version_is_initialized_and_used() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    const KEY_V2: B256 = B256::repeat_byte(0x6b);

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        virtual_address_keys: vec![KEY, KEY_V2],
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;

    let mut sender = ZoneAccount::from_l1_and_zone(&l1, &zone, portal_address);
    l1.fund_user(sender.address(), 10_000_000).await?;
    sender.deposit(1_000_000, L1_TIMEOUT, &zone).await?;

    let recipient = Address::repeat_byte(0xc7);
    let registry = IZoneAddressRegistry::new(ZONE_ADDRESS_REGISTRY_ADDRESS, sender.l2_provider());
    let master_id =
        register_master(&registry, recipient, Address::ZERO, B256::repeat_byte(3)).await?;

    let initialized: Vec<u8> = zone
        .provider()
        .get_logs(
            &alloy::rpc::types::Filter::new()
                .address(zone_primitives::constants::ZONE_INBOX_ADDRESS)
                .event_signature(IZoneInbox::VirtualAddressKeyInitialized::SIGNATURE_HASH)
                .from_block(0),
        )
        .await?
        .iter()
        .map(|log| {
            IZoneInbox::VirtualAddressKeyInitialized::decode_log(&log.inner)
                .map(|event| event.data.version)
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(initialized, vec![1, 2]);

    let mut plaintext = [0u8; 6];
    plaintext[..4].copy_from_slice(&master_id.0);
    plaintext[4..].copy_from_slice(&9u16.to_be_bytes());
    let to = ZoneDepositAddress {
        zone_id,
        version: 2,
        ciphertext: zone_precompiles::ff1::encrypt(&KEY_V2.0, 2, zone_id, plaintext).into(),
    }
    .encode();
    let amount = 2_000_000u128;
    let fee = ZonePortal::new(portal_address, l1.provider())
        .calculateDepositFee()
        .call()
        .await?;
    let receipt = ITIP20::new(PATH_USD_ADDRESS, sender.l1_provider())
        .transfer(to, U256::from(amount))
        .send()
        .await?
        .get_receipt()
        .await?;
    eyre::ensure!(
        receipt.status(),
        "transfer to version-2 deposit address failed"
    );
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient,
        U256::from(amount - fee),
        L1_TIMEOUT,
    )
    .await?;

    Ok(())
}

/// One authenticated redacted-RPC call as `signer`.
async fn redacted_call(
    rpc_url: &str,
    signer: &alloy_signer_local::PrivateKeySigner,
    config: &zone_node::rpc::RedactedRpcConfig,
    method: &str,
    params: serde_json::Value,
) -> eyre::Result<serde_json::Value> {
    Ok(reqwest::Client::new()
        .post(rpc_url)
        .header(
            "x-authorization-token",
            build_auth_token(signer, config.zone_id, config.chain_id),
        )
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "method": method, "params": params, "id": 1
        }))
        .send()
        .await?
        .json()
        .await?)
}

/// The logs in an `eth_getLogs` response; a refused or empty query has none.
fn response_logs(response: &serde_json::Value) -> eyre::Result<Vec<alloy::rpc::types::Log>> {
    match response.get("result") {
        Some(result) => Ok(serde_json::from_value(result.clone())?),
        None => Ok(Vec::new()),
    }
}

/// A sender registers a recipient naming itself as creator, finds the master ID in its own
/// `MasterRegistered` logs by request hash, derives and pays an address, and never sees the
/// deposit result. A recipient that names itself as creator binds no creator and keeps its
/// result logs.
#[tokio::test(flavor = "multi_thread")]
async fn test_creator_derives_addresses_without_seeing_results() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        virtual_address_keys: vec![KEY],
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;
    let config = zone_node::rpc::RedactedRpcConfig {
        listen_addr: ([127, 0, 0, 1], 0).into(),
        zone_id,
        chain_id: zone.provider().get_chain_id().await?,
        max_auth_token_validity: zone_node::rpc::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
        max_response_size: 16 * 1024 * 1024,
        zone_portal: portal_address,
    };
    let rpc_url = format!(
        "http://{}",
        zone_node::rpc::start_redacted_rpc(config.clone(), zone.rpc_api(config.clone()).await?)
            .await?
    );
    let call = |signer, method, params| redacted_call(&rpc_url, signer, &config, method, params);

    let recipient = alloy_signer_local::PrivateKeySigner::random();
    let creator = alloy_signer_local::PrivateKeySigner::random();

    // A relayer submits both registrations: one naming the creator, one where the recipient names
    // itself.
    let mut relayer = ZoneAccount::from_l1_and_zone(&l1, &zone, portal_address);
    l1.fund_user(relayer.address(), 10_000_000).await?;
    relayer.deposit(1_000_000, L1_TIMEOUT, &zone).await?;
    let registry = IZoneAddressRegistry::new(ZONE_ADDRESS_REGISTRY_ADDRESS, relayer.l2_provider());
    let created_salt = B256::repeat_byte(4);
    let created = register_master(
        &registry,
        recipient.address(),
        creator.address(),
        created_salt,
    )
    .await?;
    let own = register_master(
        &registry,
        recipient.address(),
        recipient.address(),
        B256::repeat_byte(5),
    )
    .await?;

    // The creator finds its master ID by the hash of its exact request, with a registry-only query
    // that omits topic0.
    let mut preimage = ZVDA_MASTER_REQUEST_DOMAIN.to_vec();
    preimage.extend_from_slice(&zone_id.to_be_bytes());
    preimage.extend_from_slice(recipient.address().as_slice());
    preimage.extend_from_slice(creator.address().as_slice());
    preimage.extend_from_slice(created_salt.as_slice());
    let request_hash = keccak256(&preimage);
    let registrations = response_logs(
        &call(
            &creator,
            "eth_getLogs",
            serde_json::json!([{
                "fromBlock": "0x0",
                "toBlock": "latest",
                "address": ZONE_ADDRESS_REGISTRY_ADDRESS,
                "topics": [null, null, null, creator.address().into_word()],
            }]),
        )
        .await?,
    )?;
    assert_eq!(
        registrations.len(),
        1,
        "the creator sees only its registration"
    );
    let registered =
        IZoneAddressRegistry::MasterRegistered::decode_log(&registrations[0].inner)?.data;
    assert_eq!(registered.requestHash, request_hash);
    assert_eq!(registered.masterId, created);
    assert_eq!(registered.recipient, recipient.address());
    assert_eq!(registered.creator, creator.address());

    // Both parties derive the same addresses once the registrations settle; the creator can't
    // derive the recipient's other master ID.
    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    let derive = |signer, master_id: FixedBytes<4>| {
        call(
            signer,
            "zone_deriveDepositAddresses",
            serde_json::json!([{ "masterId": master_id, "userTags": [1] }]),
        )
    };
    // The two registrations can land in different batches, so wait for both to settle.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let (by_creator, own_derived) = loop {
        let response = derive(&creator, created).await?;
        let own_response = derive(&recipient, own).await?;
        if let (Some(result), Some(_)) = (response.get("result"), own_response.get("result")) {
            break (result.clone(), own_response);
        }
        eyre::ensure!(
            tokio::time::Instant::now() < deadline,
            "registrations never settled: {response} {own_response}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(
        serde_json::from_value::<Address>(by_creator["recipient"].clone())?,
        recipient.address()
    );
    assert_eq!(
        serde_json::from_value::<Address>(by_creator["creator"].clone())?,
        creator.address()
    );
    // A later settlement can change zoneBlockHash, so compare everything else.
    let mut by_recipient = derive(&recipient, created).await?["result"].take();
    let mut expected = by_creator.clone();
    for result in [&mut by_recipient, &mut expected] {
        result.as_object_mut().unwrap().remove("zoneBlockHash");
    }
    assert_eq!(by_recipient, expected);
    assert!(derive(&creator, own).await?.get("result").is_none());

    // A self-named creator binds no creator.
    assert_eq!(
        serde_json::from_value::<Address>(own_derived["result"]["creator"].clone())?,
        Address::ZERO
    );

    // Pay one address under each master ID.
    let created_address: Vec<Address> = serde_json::from_value(by_creator["addresses"].clone())?;
    let own_address: Vec<Address> =
        serde_json::from_value(own_derived["result"]["addresses"].clone())?;
    assert_eq!(
        created_address,
        vec![deposit_address(zone_id, created.0, 1)]
    );
    assert_eq!(own_address, vec![deposit_address(zone_id, own.0, 1)]);
    let amount = 2_000_000u128;
    let fee = ZonePortal::new(portal_address, l1.provider())
        .calculateDepositFee()
        .call()
        .await?;
    for to in [created_address[0], own_address[0]] {
        let receipt = ITIP20::new(PATH_USD_ADDRESS, relayer.l1_provider())
            .transfer(to, U256::from(amount))
            .send()
            .await?
            .get_receipt()
            .await?;
        eyre::ensure!(receipt.status(), "transfer to deposit address failed");
    }
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient.address(),
        U256::from(2 * (amount - fee)),
        L1_TIMEOUT,
    )
    .await?;

    // The recipient reads both results; the creator reads neither, as itself or as the recipient.
    let results = |signer, account: Address| {
        call(
            signer,
            "eth_getLogs",
            serde_json::json!([{
                "fromBlock": "0x0",
                "toBlock": "latest",
                "topics": [
                    [
                        IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH,
                        IZoneInbox::VirtualDepositFailed::SIGNATURE_HASH,
                    ],
                    account.into_word(),
                ],
            }]),
        )
    };
    let mut credited = response_logs(&results(&recipient, recipient.address()).await?)?
        .iter()
        .map(|log| {
            let event = IZoneInbox::VirtualDepositProcessed::decode_log(&log.inner)?.data;
            eyre::Ok(event.masterId)
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    credited.sort();
    let mut expected = vec![created, own];
    expected.sort();
    assert_eq!(credited, expected);
    assert!(response_logs(&results(&creator, creator.address()).await?)?.is_empty());
    assert!(response_logs(&results(&creator, recipient.address()).await?)?.is_empty());

    Ok(())
}
