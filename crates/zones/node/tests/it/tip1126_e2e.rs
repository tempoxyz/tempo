//! TIP-1126: what the issuer of a token does on Tempo (splits, dividends, seizures, mergers) reaches
//! its holders in a zone.
//!
//! Tests with an injected L1 cover what happens inside a zone. The others run a Tempo node, and
//! settle the zone's batches where an action pays out on Tempo.

use alloy::primitives::{Address, B256, Bytes, Log, U256, address, keccak256};
use alloy_consensus::BlockHeader;
use alloy_contract::SolCallBuilder;
use alloy_network::{Ethereum, ReceiptResponse as _};
use alloy_provider::{PendingTransactionBuilder, Provider, ProviderBuilder};
use alloy_rpc_types_eth::{BlockId, BlockNumberOrTag, Filter, TransactionRequest};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, SolError, SolEvent};
use eyre::OptionExt as _;
use futures::SinkExt as _;
use reth_primitives_traits::SealedHeader;
use serde_json::{Value, json};
use std::{ops::RangeInclusive, time::Duration};
use tempo_alloy::{TempoNetwork, rpc::TempoCallBuilderExt as _, test_utils::CallBuilderExt};
use tempo_chainspec::{hardfork::TempoHardfork, spec::TEMPO_T0_BASE_FEE};
use tempo_contracts::{
    precompiles::{ITIP20, ITIP20Factory, UnknownFunctionSelector},
    zones::{
        Distribution, ForcedWithdrawal, IZoneIdentity, IZoneInbox, IZoneIssuerActions, IZoneOutbox,
        ZONE_IDENTITY_ADDRESS, ZONE_ISSUER_ACTIONS_ADDRESS, ZONE_OUTBOX_ADDRESS, ZonePortal,
    },
};
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP20_FACTORY_ADDRESS,
    storage::{Handler, Slot},
    test_util::{TIP20Setup, TIP403Setup},
    tip20::{self, BURN_AT_ROLE, PAUSE_ROLE, UNPAUSE_ROLE},
    tip20_factory::compute_tip20_address,
    tip403_registry::ALLOW_ALL_POLICY_ID,
};
use test_case::test_case;
use tokio_tungstenite::tungstenite::Message;
use zone_chainspec::test_utils::set_tempo_fork;
use zone_l1::{EnabledToken, L1Deposit, L1PortalEvents};
use zone_node::rpc::{RedactedRpcConfig, auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY};
use zone_primitives::constants::{ZONE_INBOX_ADDRESS, zone_chain_id};
use zone_rpc::{ZoneProvider, ZoneProviderConfig};
use zone_spf::{SpfConfig, prove_zone_batch};

use crate::{
    hardfork_settlement_e2e::batch_witness,
    redacted_rpc_e2e::{connect_redacted_rpc_ws, ws_next_json, ws_subscribe},
    utils::{
        ClusterConfig, DEFAULT_POLL, DEFAULT_TIMEOUT, FixtureBlock, L1_TIMEOUT, L1Fixture,
        L1TestNode, Network, RedactedRpcTestCtx, TIP20_TX_GAS, TcpChaosProxy, TestChecker,
        WITHDRAWAL_TIMEOUT, WITHDRAWAL_TX_GAS, WithdrawalArgs, ZoneAccount, ZoneGenesis, ZoneL1,
        ZoneLaunch, ZoneTestNode, assert_same_block, dev_account, now_secs, poll_until,
        seed_raw_l1_storage, signer_at, spawn_sequencer, start_local_p2p_cluster_at,
        start_local_zone_with_fixture_and_withdrawal_batch_interval,
        start_local_zone_with_fixture_at, start_real_p2p_cluster, start_redacted_rpc_url,
        wait_all_at,
    },
};

/// One share of the stock, and a UI multiplier of one. Both have 18 decimals.
const ONE: u128 = 1_000_000_000_000_000_000;

/// One pathUSD, and the rate of a distribution of one pathUSD for each share.
const USD: u128 = 1_000_000;

/// One share of a stock from before T17, which has 6 decimals like every token then.
const OLD_SHARE: u128 = 1_000_000;

/// The rate of a distribution of 80 pathUSD for each share.
const MERGER_PRICE: u128 = 80 * USD;

/// The rate of a distribution of a tenth of a share for each share.
const INTEREST: u128 = ONE / 10;

/// The stock in zones with an injected L1. Their dev org can transfer it.
const LOCAL_ACME: Address = address!("0x20C0000000000000000000000000000000AA0001");

/// Receives on Tempo what an issuer gets back or seizes. Has no role on the zone's portal.
const TREASURY: Address = Address::repeat_byte(0x7e);

/// A scheduled split changes what a zone shows for a balance at its exact second, and never the
/// balance.
#[tokio::test(flavor = "multi_thread")]
async fn test_split_reaches_the_zone() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let issuer = l1.dev_signer();
    let acme = issue_acme(l1, zone, zone.portal_address(), &issuer, &[(bob, 40 * ONE)]).await?;

    let head = l1
        .provider()
        .get_block_by_number(BlockNumberOrTag::Latest)
        .await?
        .ok_or_eyre("the L1 has no block")?;
    let effective_at = head.header.timestamp + 10;
    let receipt = ITIP20::new(acme, l1.dev_provider())
        .setUIMultiplier(U256::from(4 * ONE), U256::from(effective_at))
        // An estimate runs on the pending block, 12 seconds ahead. The split would be in its past.
        .gas(WITHDRAWAL_TX_GAS)
        .mined()
        .await?;
    assert!(receipt.status());
    let announced = receipt
        .block_number
        .ok_or_eyre("the split has no L1 block")?;
    zone.wait_for_tempo_block_number(announced, L1_TIMEOUT)
        .await?;

    let provider = zone.provider();
    let token = ITIP20::new(acme, &provider);
    let (bob, held) = (bob.address(), U256::from(40 * ONE));
    let first = provider.get_block_number().await?;
    for number in first.. {
        zone.wait_for_block_number(number, L1_TIMEOUT).await?;
        let block = BlockId::number(number);
        let time = provider
            .get_block(block)
            .await?
            .ok_or_eyre("the zone block is missing")?
            .header
            .timestamp();
        let shown = token.balanceOfUI(bob).from(bob).block(block).call().await?;
        let balance = token.balanceOf(bob).from(bob).block(block).call().await?;
        assert_eq!(balance, held);
        if time >= effective_at {
            assert_eq!(shown, held * U256::from(4));
            assert!(number > first, "the split took effect before its import");
            break;
        }
        assert_eq!(shown, held);
    }
    Ok(())
}

/// A zone applies a scheduled multiplier by the time of its own block, without a write on Tempo.
#[tokio::test(flavor = "multi_thread")]
async fn test_scheduled_split_in_one_block() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let holder = dev_account(200);
    fixture.deposit(&zone, holder, holder, 40).await?;

    // Ahead of the wall clock, so the L1 header alone sets the time of a zone block.
    let effective_at = now_secs() + 3600;
    seed_raw_l1_storage(
        &mut zone.l1_state_cache().lock(),
        fixture.next_anchor_number(),
        || {
            for (slot, value) in [
                (tip20::slots::NEW_UI_MULTIPLIER, U256::from(4 * ONE)),
                (tip20::slots::EFFECTIVE_AT, U256::from(effective_at)),
            ] {
                Slot::<U256>::new(slot, PATH_USD_ADDRESS).write(value)?;
            }
            Ok(())
        },
    )?;

    let provider = zone.provider();
    let token = ITIP20::new(PATH_USD_ADDRESS, &provider);
    for (time, factor) in [(effective_at - 1, 1), (effective_at, 4)] {
        let block = fixture.next_block_at(time);
        import(&fixture, &zone, &block, L1PortalEvents::default()).await?;
        // A call without a block runs 12 seconds ahead.
        let latest = BlockId::latest();
        assert_eq!(
            token.uiMultiplier().block(latest).call().await?,
            U256::from(factor * ONE)
        );
        let shown = token
            .balanceOfUI(holder)
            .from(holder)
            .block(latest)
            .call()
            .await?;
        assert_eq!(shown, U256::from(40 * factor));
        assert_eq!(
            zone.balance_of(PATH_USD_ADDRESS, holder).await?,
            U256::from(40)
        );
    }
    Ok(())
}

/// The portal collects a dividend for every share in the zone. Each holder claims its part without a
/// fee, and nobody else sees what it is owed or what it was paid.
#[tokio::test(flavor = "multi_thread")]
async fn test_cash_dividend_is_claimed_privately() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob, carol, dave]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let portal = zone.portal_address();
    let issuer = l1.dev_signer();
    let acme = issue_acme(
        l1,
        zone,
        portal,
        &issuer,
        &[(bob, 40 * ONE), (carol, 960 * ONE)],
    )
    .await?;

    zone.issuer_call(&issuer, dividend(acme, PATH_USD_ADDRESS))
        .await?;
    let funding = U256::from(1_000 * USD);
    assert_eq!(l1.balance_of(PATH_USD_ADDRESS, portal).await?, funding);

    let provider = zone.provider();
    let supply = async || {
        ITIP20::new(PATH_USD_ADDRESS, &provider)
            .totalSupply()
            .call()
            .await
    };
    assert_eq!(supply().await?, funding);
    let owed = U256::from(40 * USD);
    assert_eq!(pending(zone, acme, bob.address()).await?, owed);
    let refused = IZoneIssuerActions::new(ZONE_ISSUER_ACTIONS_ADDRESS, &provider)
        .pendingDistribution(acme, PATH_USD_ADDRESS, bob.address())
        .from(dave.address())
        .call()
        .await
        .expect_err("an outsider read what Bob is owed");
    assert_eq!(
        refused.as_decoded_error::<IZoneIssuerActions::Unauthorized>(),
        Some(IZoneIssuerActions::Unauthorized {})
    );

    let receipt = send_claim(zone, bob, acme).await?.get_receipt().await?;
    assert!(receipt.status());
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, bob.address()).await?,
        owed
    );
    assert_eq!(
        pending(zone, acme, bob.address()).await?,
        U256::ZERO,
        "a claim pays once"
    );
    assert_eq!(supply().await?, funding, "a claim mints nothing");

    let config = RedactedRpcConfig {
        listen_addr: ([127, 0, 0, 1], 0).into(),
        zone_id: 1,
        chain_id: provider.get_chain_id().await?,
        max_auth_token_validity: DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
        max_response_size: 160 * 1024 * 1024,
        zone_portal: portal,
    };
    let rpc_url = start_redacted_rpc_url(zone, config.clone()).await?;
    let claim = IZoneIssuerActions::DistributionClaimed {
        account: bob.address(),
        asset: acme,
        payoutToken: PATH_USD_ADDRESS,
        amount: owed,
    };
    let claims_of_bob = Filter::new()
        .address(ZONE_ISSUER_ACTIONS_ADDRESS)
        .topic1(bob.address().into_word())
        .from_block(0);
    for (reader, expected) in [(bob, vec![claim]), (carol, vec![]), (dave, vec![])] {
        let logs = ZoneProvider::new(ZoneProviderConfig {
            signer: reader.clone(),
            zone_id: config.zone_id,
            chain_id: config.chain_id,
            token_ttl: Duration::from_secs(600),
            rpc_url: rpc_url.clone(),
        })?
        .provider()
        .get_logs(&claims_of_bob)
        .await?;
        let seen = logs
            .iter()
            .map(|log| IZoneIssuerActions::DistributionClaimed::decode_log_data(log.data()))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(seen, expected, "what {} reads", reader.address());
    }
    Ok(())
}

/// Shares that are on their way out of the zone earn nothing there, so their part of the dividend
/// goes back to the issuer.
#[tokio::test(flavor = "multi_thread")]
async fn test_dividend_refunds_in_flight_withdrawals() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let portal = zone.portal_address();
    let issuer = l1.dev_signer();
    let acme = issue_acme(l1, zone, portal, &issuer, &[(bob, 1_000 * ONE)]).await?;
    zone.deposit(bob, 50 * USD).await?;

    // No sequencer settles yet, so the portal still holds these shares.
    zone.account(bob).withdraw_token(acme, 10 * ONE).await?;
    let id = zone
        .issuer_call(&issuer, dividend(acme, PATH_USD_ADDRESS))
        .await?;
    // Rounded down for the withdrawal fee, which is a part of a share.
    let held = zone.balance_of(acme, bob.address()).await?;
    assert_eq!(
        pending(zone, acme, bob.address()).await?,
        held * U256::from(USD) / U256::from(ONE)
    );

    let _sequencer = zone.spawn_sequencer().await;
    assert_issuer_payout(
        l1,
        portal,
        ZonePortal::IssuerPayout {
            id: U256::from(id),
            token: PATH_USD_ADDRESS,
            to: TREASURY,
            amount: 10 * USD,
            paid: true,
        },
    )
    .await?;
    assert_eq!(
        l1.balance_of(PATH_USD_ADDRESS, TREASURY).await?,
        U256::from(10 * USD)
    );
    // The withdrawal is older than the refund.
    assert_eq!(
        l1.balance_of(acme, bob.address()).await?,
        U256::from(10 * ONE)
    );
    Ok(())
}

/// A distribution counts the balances at its place in the deposit queue, also within one block.
#[tokio::test(flavor = "multi_thread")]
async fn test_record_point_follows_queue_order() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let (alice, bob) = (dev_account(200), dev_account(201));

    let block = fixture.next_block();
    let mut events = fixture.portal_events_from_deposits(
        &[alice, bob].map(|to| L1Fixture::make_deposit_for_block(LOCAL_ACME, to, to, 100 * ONE)),
    );
    events.enabled_tokens = vec![local_acme()];
    events.deposits.insert(1, local_dividend(100));
    import(&fixture, &zone, &block, events).await?;

    assert_eq!(
        pending(&zone, LOCAL_ACME, alice).await?,
        U256::from(100 * USD)
    );
    assert_eq!(pending(&zone, LOCAL_ACME, bob).await?, U256::ZERO);
    assert_eq!(
        zone.balance_of(LOCAL_ACME, bob).await?,
        U256::from(100 * ONE)
    );
    Ok(())
}

/// A follower checks the leader's entries against its own view of Tempo and arrives at the same block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_follower_imports_issuer_actions() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let mut cluster = start_local_p2p_cluster_at(TempoHardfork::T17, 10).await?;
    // A message to a peer that is still connecting is lost.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let [leader, follower, _] = cluster
        .nodes
        .try_into()
        .map_err(|_| eyre::eyre!("cluster must have three nodes"))?;
    let (alice, bob) = (dev_account(200), dev_account(201));

    let block = cluster.fixture.next_block();
    let mut events = cluster.fixture.portal_events_from_deposits(
        &[alice, bob].map(|to| L1Fixture::make_deposit_for_block(LOCAL_ACME, to, to, 100 * ONE)),
    );
    events.enabled_tokens = vec![local_acme()];
    events.deposits.extend([
        local_dividend(200),
        L1Deposit::ForcedWithdrawal(ForcedWithdrawal {
            asset: LOCAL_ACME,
            account: bob,
            amount: U256::from(40 * ONE),
            to: TREASURY,
        }),
    ]);
    for zone in [&leader, &follower] {
        cluster
            .fixture
            .enqueue_events(&block, zone.deposit_queue(), events.clone());
    }
    leader.wait_for_block_number(1, DEFAULT_TIMEOUT).await?;
    let anchor = SealedHeader::seal_slow(block.header).num_hash();
    follower.l1_block_tracker().record(anchor)?;
    follower.wait_for_block_number(1, DEFAULT_TIMEOUT).await?;

    for zone in [&leader, &follower] {
        let owed = pending(zone, LOCAL_ACME, alice).await?;
        assert_eq!(owed, U256::from(100 * USD));
        let left = zone.balance_of(LOCAL_ACME, bob).await?;
        assert_eq!(left, U256::from(60 * ONE));
    }
    let hash = async |zone: &ZoneTestNode| {
        let block = zone.provider().get_block_by_number(1.into()).await?;
        eyre::Ok(block.ok_or_eyre("block 1 is missing")?.header.hash)
    };
    assert_eq!(hash(&leader).await?, hash(&follower).await?);
    Ok(())
}

/// Who sells shares keeps the dividends from before the sale, and the buyer earns from then on.
#[tokio::test(flavor = "multi_thread")]
async fn test_transfer_after_record_keeps_entitlements() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let (seller, buyer) = (signer_at(200), signer_at(201));
    let [alice, bob] = [&seller, &buyer].map(|signer| signer.address());

    let block = fixture.next_block();
    let mut events = fixture.portal_events_from_deposits(&[L1Fixture::make_deposit_for_block(
        LOCAL_ACME,
        alice,
        alice,
        100 * ONE,
    )]);
    events.enabled_tokens = vec![local_acme()];
    events.deposits.push(local_dividend(100));
    import(&fixture, &zone, &block, events).await?;

    fixture.seed_transfer_recipient(bob)?;
    let provider = ProviderBuilder::new()
        .wallet(seller.clone())
        .connect_http(zone.http_url().clone());
    let sale = ITIP20::new(LOCAL_ACME, &provider)
        .transfer(bob, U256::from(60 * ONE))
        .gas_price(0)
        .gas(TIP20_TX_GAS)
        .send()
        .await?;
    fixture.inject_empty_block(zone.deposit_queue());
    assert!(sale.get_receipt().await?.status());
    let owed = async || {
        eyre::Ok([
            pending(&zone, LOCAL_ACME, alice).await?,
            pending(&zone, LOCAL_ACME, bob).await?,
        ])
    };
    assert_eq!(owed().await?, [100 * USD, 0].map(U256::from));

    let block = fixture.next_block();
    let events = L1PortalEvents::from_deposits(vec![local_dividend(100)]);
    import(&fixture, &zone, &block, events).await?;
    let expected = [140 * USD, 60 * USD].map(U256::from);
    assert_eq!(owed().await?, expected);

    let claims = [
        send_claim(&zone, &seller, LOCAL_ACME).await?,
        send_claim(&zone, &buyer, LOCAL_ACME).await?,
    ];
    fixture.inject_empty_block(zone.deposit_queue());
    for claim in claims {
        assert!(claim.get_receipt().await?.status());
    }
    for (account, amount) in [alice, bob].into_iter().zip(expected) {
        assert_eq!(zone.balance_of(PATH_USD_ADDRESS, account).await?, amount);
    }
    assert_eq!(owed().await?, [U256::ZERO; 2]);
    Ok(())
}

/// An issuer takes shares out of a zone although their holder is blocked and the token is paused.
/// Tempo pays them out, or keeps them for the recipient while it can't.
#[tokio::test(flavor = "multi_thread")]
async fn test_forced_withdrawal_while_paused_and_blocked() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob, carol]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let portal_address = zone.portal_address();
    let issuer = l1.dev_signer();
    let acme = issue_acme(
        l1,
        zone,
        portal_address,
        &issuer,
        &[(bob, 40 * ONE), (carol, 10 * ONE)],
    )
    .await?;
    zone.deposit(bob, 50 * USD).await?;
    let mut account = zone.account(bob);
    account.approve_outbox(acme).await?;

    TIP20Setup::config(acme)
        .with_admin(issuer.address())
        .with_transfer_policy(
            TIP403Setup::blacklist(issuer.address()).with_members([bob.address()]),
        )
        .apply_rpc(&l1.dev_provider())
        .await?;
    zone.wait_for_tempo_block_number(l1.provider().get_block_number().await?, L1_TIMEOUT)
        .await?;
    let blocked = account
        .simulate_withdraw_token_with(acme, WithdrawalArgs::new(ONE))
        .await
        .expect_err("a blocked holder withdrew");
    assert_eq!(
        blocked
            .downcast_ref::<alloy_contract::Error>()
            .and_then(alloy_contract::Error::as_revert_data)
            .ok_or_eyre("the withdrawal did not revert")?,
        ITIP20::PolicyForbids {}.abi_encode()
    );
    zone.l1_call(&issuer, acme, ITIP20::pauseCall {}).await?;
    assert!(ITIP20::new(acme, zone.provider()).paused().call().await?);

    let force_withdraw = |account, amount| ZonePortal::forceWithdrawCall {
        asset: acme,
        account,
        amount: U256::from(amount),
        to: TREASURY,
    };
    let id = zone
        .issuer_call(&issuer, force_withdraw(bob.address(), 100 * ONE))
        .await?;
    assert_eq!(zone.balance_of(acme, bob.address()).await?, U256::ZERO);

    let _sequencer = zone.spawn_sequencer().await;
    let seized = |id, amount, paid| ZonePortal::IssuerPayout {
        id: U256::from(id),
        token: acme,
        to: TREASURY,
        amount,
        paid,
    };
    assert_issuer_payout(l1, portal_address, seized(id, 40 * ONE, false)).await?;
    let provider = l1.dev_provider();
    let portal = ZonePortal::new(portal_address, &provider);
    let parked = async || portal.issuerPayouts(acme, TREASURY).call().await;
    assert_eq!(parked().await?, 40 * ONE);
    assert_eq!(l1.balance_of(acme, TREASURY).await?, U256::ZERO);

    zone.l1_call(&issuer, acme, ITIP20::unpauseCall {}).await?;
    let receipt = portal.claimIssuerPayout(acme, TREASURY).mined().await?;
    assert!(receipt.status());
    assert_eq!(parked().await?, 0);
    assert_eq!(l1.balance_of(acme, TREASURY).await?, U256::from(40 * ONE));

    let id = zone
        .issuer_call(&issuer, force_withdraw(carol.address(), 10 * ONE))
        .await?;
    assert_issuer_payout(l1, portal_address, seized(id, 10 * ONE, true)).await?;
    assert_eq!(l1.balance_of(acme, TREASURY).await?, U256::from(50 * ONE));
    Ok(())
}

/// A merger cancels the asset everywhere. Its holders claim the price in the zone, also those who
/// own nothing else, and the issuer gets the old shares back.
#[tokio::test(flavor = "multi_thread")]
async fn test_merger_cancels_the_asset() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let l1 = L1TestNode::start_at(TempoHardfork::T17).await?;
    let portal_address = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        // The pool then only takes transactions of accounts that hold something.
        require_enabled_token_balance: true,
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    // The dev key sequences this zone.
    let (issuer, holder) = (signer_at(100), l1.user_signer());
    let bob = holder.address();
    l1.fund_users([(issuer.address(), 10_000 * USD), (bob, 100 * USD)])
        .await?;
    let acme = issue_acme(&l1, &zone, portal_address, &issuer, &[(&holder, 40 * ONE)]).await?;

    let id = zone
        .issuer_call(
            &issuer,
            ZonePortal::distributeCall {
                rate: U256::from(MERGER_PRICE),
                cancelAsset: true,
                ..dividend(acme, PATH_USD_ADDRESS)
            },
        )
        .await?;
    let provider = zone.provider();
    let token = ITIP20::new(acme, &provider);
    assert_eq!(zone.balance_of(acme, bob).await?, U256::ZERO);
    assert_eq!(token.totalSupply().call().await?, U256::ZERO);
    let transfer = token
        .transfer(dev_account(201), U256::ONE)
        .from(bob)
        .call()
        .await
        .expect_err("a cancelled asset moved in the zone");
    assert_eq!(
        transfer.as_decoded_error::<ITIP20::AssetCancelled>(),
        Some(ITIP20::AssetCancelled {})
    );

    let portal = ZonePortal::new(portal_address, l1.provider());
    assert!(!portal.areDepositsActive(acme).call().await?);
    let (key_index, encrypted) = l1
        .encrypt_deposit_for_portal(portal_address, bob, bob, B256::ZERO)
        .await?;
    let deposit = portal
        .deposit(acme, ONE, key_index, encrypted, bob)
        .from(bob)
        .call()
        .await
        .expect_err("the portal took a cancelled asset");
    assert_eq!(
        deposit.as_decoded_error::<ZonePortal::AssetCancelled>(),
        Some(ZonePortal::AssetCancelled {})
    );

    let receipt = send_claim(&zone, &holder, acme)
        .await?
        .get_receipt()
        .await?;
    assert!(receipt.status());
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, bob).await?,
        U256::from(3_200 * USD)
    );

    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    assert_issuer_payout(
        &l1,
        portal_address,
        ZonePortal::IssuerPayout {
            id: U256::from(id),
            token: acme,
            to: TREASURY,
            amount: 40 * ONE,
            paid: true,
        },
    )
    .await?;
    assert_eq!(l1.balance_of(acme, TREASURY).await?, U256::from(40 * ONE));
    Ok(())
}

/// The rules of an organisation limit what its members send each other, not what an issuer owes them.
#[tokio::test(flavor = "multi_thread")]
async fn test_claims_pass_organization_rules() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob, carol]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let portal = zone.portal_address();
    let issuer = l1.dev_signer();
    let acme = issue_acme(l1, zone, portal, &issuer, &[(bob, 40 * ONE)]).await?;
    let beta = TIP20Setup::create("BetaUSD", "bUSD", issuer.address())
        .with_salt(B256::with_last_byte(0xbe))
        .with_mint(issuer.address(), U256::from(40 * USD))
        .with_approval(issuer.address(), portal, U256::MAX)
        .apply_rpc(&l1.dev_provider())
        .await?;
    zone.enable_token(beta).await?;
    // The members' organisation allows no transfer of this token.
    zone.enable_transfers().await?;

    zone.issuer_call(&issuer, dividend(acme, beta)).await?;
    let receipt = send_claim(zone, bob, acme).await?.get_receipt().await?;
    assert!(receipt.status());
    let (bob, carol) = (bob.address(), carol.address());
    assert_eq!(zone.balance_of(beta, bob).await?, U256::from(40 * USD));

    let transfer = ITIP20::new(beta, zone.provider())
        .transfer(carol, U256::ONE)
        .from(bob)
        .call()
        .await
        .expect_err("a member sent a token that its organisation does not allow");
    assert_eq!(
        transfer.as_decoded_error::<IZoneIdentity::OrgPolicyForbids>(),
        Some(IZoneIdentity::OrgPolicyForbids {
            token: beta,
            from: bob,
            to: carol,
        })
    );
    Ok(())
}

/// Batches with a new token, a distribution, a claim and a forced withdrawal prove to the zone's own
/// blocks from the witness that the zone collects.
#[tokio::test(flavor = "multi_thread")]
async fn test_batch_with_new_entries_proves() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], [bob]) = &Network::default()
        .fork(TempoHardfork::T17)
        .fund(100 * USD)
        .start()
        .await?;
    let portal = zone.portal_address();
    let provider = zone.provider();
    let first = provider.get_block_number().await? + 1;
    let issuer = l1.dev_signer();
    let acme = issue_acme(l1, zone, portal, &issuer, &[(bob, 40 * ONE)]).await?;
    zone.issuer_call(&issuer, dividend(acme, PATH_USD_ADDRESS))
        .await?;
    let receipt = send_claim(zone, bob, acme).await?.get_receipt().await?;
    assert!(receipt.status());
    zone.issuer_call(
        &issuer,
        ZonePortal::forceWithdrawCall {
            asset: acme,
            account: bob.address(),
            amount: U256::from(15 * ONE),
            to: TREASURY,
        },
    )
    .await?;
    assert_eq!(
        zone.balance_of(acme, bob.address()).await?,
        U256::from(25 * ONE)
    );

    let settled = provider.get_block_number().await?;
    let current = batch_index(zone, settled).await?;
    poll_until(
        L1_TIMEOUT,
        DEFAULT_POLL,
        "the batch with the forced withdrawal ends",
        || async {
            let head = provider.get_block_number().await?;
            Ok((batch_index(zone, head).await? > current).then_some(()))
        },
    )
    .await?;
    zone.stop_engine().await?;
    let batches = prove_batches(l1, zone, portal, first).await?;
    assert!(
        batches.last().is_some_and(|batch| *batch.end() >= settled),
        "the forced withdrawal was not proven"
    );
    Ok(())
}

/// The checker accounts for all that issuer actions move between Tempo and a zone. A checker that is
/// told something else about one of them reports exactly that block.
#[tokio::test(flavor = "multi_thread")]
async fn test_checker_accounts_for_issuer_actions() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let l1 = L1TestNode::start_at(TempoHardfork::T17).await?;
    let before_portal = l1.provider().get_block_number().await?;
    let portal_address = l1.deploy_zone().await?;
    let honest = TestChecker::new(None);
    let deceived = [
        overstate_interest,
        overstate_dividend,
        misstate_failed_deposit,
        understate_forced_withdrawal,
        understate_merger,
    ]
    .map(|falsify| TestChecker::new(Some(falsify)));
    let zone = ZoneTestNode::launch(ZoneLaunch {
        genesis: ZoneGenesis::L1(before_portal.into()),
        checkers: std::iter::once(&honest).chain(&deceived).cloned().collect(),
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    // The dev key sequences this zone.
    let [issuer, carol, dave] = [100, 101, 102].map(signer_at);
    let bob = l1.user_signer();
    l1.fund_users([
        (issuer.address(), 10_000 * USD),
        (bob.address(), 100 * USD),
        (carol.address(), 100 * USD),
        (dave.address(), 100 * USD),
    ])
    .await?;
    for depositor in [&carol, &dave] {
        zone.set_allowed_account(depositor.address(), true).await?;
    }
    let holders = [(&bob, 40 * ONE), (&carol, 12 * ONE)];
    let acme = issue_acme(&l1, &zone, portal_address, &issuer, &holders).await?;

    // Nobody claims the interest until the issuer takes Bob's shares, and Carol's turns into cash
    // with the merger. Until then the ledger holds shares that earn nothing.
    let approve = ITIP20::approveCall {
        spender: portal_address,
        amount: U256::MAX,
    };
    TIP20Setup::config(acme)
        .with_admin(issuer.address())
        .with_mint(issuer.address(), U256::from(52 * INTEREST))
        .apply_rpc(&l1.provider_with_signer(issuer.clone()))
        .await?;
    zone.l1_call(&issuer, acme, approve.clone()).await?;
    zone.issuer_call(
        &issuer,
        ZonePortal::distributeCall {
            rate: U256::from(INTEREST),
            ..dividend(acme, acme)
        },
    )
    .await?;

    // The shares are on their way when the issuer blocks their owners, so they come back and the
    // zone keeps them for later.
    for (holder, _) in holders {
        let mut account = ZoneAccount::with_signer(holder.clone(), &l1, &zone, portal_address);
        account.deposit(50 * USD, L1_TIMEOUT, &zone).await?;
        account.withdraw_token(acme, 2 * ONE).await?;
    }
    let dividend_id = zone
        .issuer_call(&issuer, dividend(acme, PATH_USD_ADDRESS))
        .await?;
    TIP20Setup::config(acme)
        .with_admin(issuer.address())
        .with_transfer_policy(
            TIP403Setup::blacklist(issuer.address())
                .with_members(holders.map(|(holder, _)| holder.address())),
        )
        .with_mint(dave.address(), U256::from(3 * ONE))
        .apply_rpc(&l1.provider_with_signer(issuer.clone()))
        .await?;
    zone.l1_call(&dave, acme, approve).await?;
    let (key_index, payload) = l1
        .encrypt_deposit_for_portal(portal_address, dave.address(), bob.address(), B256::ZERO)
        .await?;
    zone.issuer_call(
        &dave,
        ZonePortal::depositCall {
            token: acme,
            amount: 3 * ONE,
            keyIndex: key_index,
            encrypted: payload,
            tempoRefundRecipient: dave.address(),
        },
    )
    .await?;

    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    let provider = zone.provider();
    let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, &provider);
    let returned = inbox.WithdrawalBounceBackPending_filter().from_block(0);
    poll_until(
        WITHDRAWAL_TIMEOUT,
        DEFAULT_POLL,
        "the zone keeps the shares of both blocked holders",
        || async { Ok((returned.query().await?.len() == 2).then_some(())) },
    )
    .await?;

    zone.l1_call(&issuer, acme, ITIP20::pauseCall {}).await?;
    let seizure_id = zone
        .issuer_call(
            &issuer,
            ZonePortal::forceWithdrawCall {
                asset: acme,
                account: bob.address(),
                amount: U256::MAX,
                to: TREASURY,
            },
        )
        .await?;
    let l1_provider = l1.dev_provider();
    let portal = ZonePortal::new(portal_address, &l1_provider);
    let payouts = async |count| {
        let payouts = portal.IssuerPayout_filter().from_block(0);
        poll_until(
            WITHDRAWAL_TIMEOUT,
            DEFAULT_POLL,
            &format!("Tempo processes {count} payouts of issuer actions"),
            || async {
                let payouts = payouts.query().await?;
                Ok((payouts.len() == count).then_some(payouts))
            },
        )
        .await
    };
    payouts(2).await?;
    zone.l1_call(&issuer, acme, ITIP20::unpauseCall {}).await?;
    let receipt = portal.claimIssuerPayout(acme, TREASURY).mined().await?;
    assert!(receipt.status());

    let merger_id = zone
        .issuer_call(
            &issuer,
            ZonePortal::distributeCall {
                rate: U256::from(MERGER_PRICE),
                cancelAsset: true,
                ..dividend(acme, PATH_USD_ADDRESS)
            },
        )
        .await?;
    let claim = send_claim(&zone, &carol, acme).await?.get_receipt().await?;
    assert!(claim.status());
    // There is nothing left to take.
    let force_withdraw = ZonePortal::forceWithdrawCall {
        asset: acme,
        account: carol.address(),
        amount: U256::MAX,
        to: TREASURY,
    };
    zone.issuer_call(&issuer, force_withdraw).await?;
    let refund = IZoneInbox::claimRefundCall { token: acme };
    let receipt = SolCallBuilder::new_sol(
        ZoneAccount::with_signer(carol.clone(), &l1, &zone, portal_address).l2_provider(),
        &ZONE_INBOX_ADDRESS,
        &refund,
    )
    .mined()
    .await?;
    assert!(receipt.status());

    let processed = payouts(4)
        .await?
        .into_iter()
        .map(|(payout, _)| (payout.id, payout.token, payout.paid))
        .collect::<Vec<_>>();
    let [dividend_id, seizure_id, merger_id] = [dividend_id, seizure_id, merger_id].map(U256::from);
    assert_eq!(
        processed,
        [
            (dividend_id, PATH_USD_ADDRESS, true),
            (seizure_id, acme, false),
            (merger_id, PATH_USD_ADDRESS, true),
            (merger_id, acme, true),
        ]
    );
    // Carol is still blocked on Tempo, so the portal keeps what the zone sent her.
    let kept = portal.DepositBounceBackPending_filter().from_block(0);
    let last_event = poll_until(
        WITHDRAWAL_TIMEOUT,
        DEFAULT_POLL,
        "the portal keeps Carol's shares",
        || async { Ok(kept.query().await?.pop()) },
    )
    .await?
    .1;
    honest.assert_imports(block_number(&last_event)?).await?;

    let ledger = IZoneIssuerActions::new(ZONE_ISSUER_ACTIONS_ADDRESS, &provider);
    let distributions = ledger
        .DistributionApplied_filter()
        .from_block(0)
        .query()
        .await?;
    let [(_, interest), (_, dividend), (_, merger)] = &distributions[..] else {
        eyre::bail!("the zone applied {} distributions", distributions.len());
    };
    let seizures = ledger
        .ForcedWithdrawalApplied_filter()
        .from_block(0)
        .query()
        .await?;
    let failures = inbox.DepositFailed_filter().from_block(0).query().await?;
    let blocks = [interest, dividend, &failures[0].1, &seizures[0].1, merger];
    for (checker, log) in deceived.iter().zip(blocks) {
        checker.assert_rejects(block_number(log)?).await?;
    }
    Ok(())
}

/// Everything can happen in the block that enables the token, before the zone sees the token's
/// metadata on Tempo. From the next transaction on it does.
#[tokio::test(flavor = "multi_thread")]
async fn test_actions_in_the_block_that_enables_the_token() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let alice = dev_account(200);

    let block = fixture.next_block();
    seed_raw_l1_storage(
        &mut zone.l1_state_cache().lock(),
        block.header.inner.number,
        || Slot::<U256>::new(tip20::slots::DECIMALS, LOCAL_ACME).write(U256::from(18)),
    )?;
    let mut events = fixture.portal_events_from_deposits(&[L1Fixture::make_deposit_for_block(
        LOCAL_ACME,
        alice,
        alice,
        10 * ONE,
    )]);
    events.enabled_tokens = vec![local_acme()];
    events.deposits.extend([
        local_dividend(10),
        L1Deposit::ForcedWithdrawal(ForcedWithdrawal {
            asset: LOCAL_ACME,
            account: alice,
            amount: U256::from(4 * ONE),
            to: TREASURY,
        }),
    ]);
    import(&fixture, &zone, &block, events).await?;

    assert_eq!(
        zone.balance_of(LOCAL_ACME, alice).await?,
        U256::from(6 * ONE)
    );
    // The forced withdrawal pays out what the account earned before.
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, alice).await?,
        U256::from(10 * USD)
    );
    assert_eq!(pending(&zone, LOCAL_ACME, alice).await?, U256::ZERO);
    let provider = zone.provider();
    let requests = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, &provider)
        .WithdrawalRequested_filter()
        .from_block(0)
        .query()
        .await?;
    assert_eq!(
        requests
            .into_iter()
            .map(|(request, _)| request)
            .collect::<Vec<_>>(),
        [IZoneOutbox::WithdrawalRequested {
            withdrawalIndex: 0,
            sender: Address::ZERO,
            token: LOCAL_ACME,
            to: TREASURY,
            amount: 4 * ONE,
            fee: 0,
            // The third entry of the queue.
            memo: B256::with_last_byte(3),
            gasLimit: 0,
            fallbackNonce: 0,
            data: Default::default(),
            revealTo: Default::default(),
        }]
    );

    let token = ITIP20::new(LOCAL_ACME, &provider);
    assert_eq!(token.decimals().call().await?, 18);
    assert_eq!(token.name().call().await?, "Acme Corp");
    assert_eq!(token.symbol().call().await?, "ACME");
    assert_eq!(token.uiMultiplier().call().await?, U256::from(ONE));
    Ok(())
}

/// Until T17 a zone knows neither the token functions nor the ledger. From its first T17 block on it
/// shows what Tempo says about a token it enabled before, and pays distributions of it.
#[tokio::test(flavor = "multi_thread")]
async fn test_t15_to_t17_activation() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let activation = now_secs() + 3600;
    let mut genesis = zone_chainspec::genesis_template()?;
    set_tempo_fork(&mut genesis, TempoHardfork::T17, activation);
    genesis.config.chain_id = zone_chain_id(1_337, 1126)?;
    let (zone, mut fixture) =
        start_local_zone_with_fixture_and_withdrawal_batch_interval(1126, 4, 1, genesis).await?;
    let holder = signer_at(200);
    let alice = holder.address();

    let block = fixture.next_block_at(now_secs());
    let mut events = fixture.portal_events_from_deposits(&[L1Fixture::make_deposit_for_block(
        LOCAL_ACME,
        alice,
        alice,
        100 * ONE,
    )]);
    events.enabled_tokens = vec![local_acme()];
    import(&fixture, &zone, &block, events).await?;
    let provider = zone.provider();
    let token = ITIP20::new(LOCAL_ACME, &provider);
    assert_t17_inactive(token.uiMultiplier().call().await)?;
    assert_eq!(token.name().call().await?, "Acme Corp");
    let ledger = async || provider.get_code_at(ZONE_ISSUER_ACTIONS_ADDRESS).await;
    assert!(ledger().await?.is_empty());

    let block = fixture.next_block_at(activation);
    seed_raw_l1_storage(
        &mut zone.l1_state_cache().lock(),
        block.header.inner.number,
        || {
            Slot::<String>::new(tip20::slots::NAME, LOCAL_ACME).write("Acme Group".into())?;
            Slot::<U256>::new(tip20::slots::DECIMALS, LOCAL_ACME).write(U256::from(18))
        },
    )?;
    let events = L1PortalEvents::from_deposits(vec![local_dividend(100)]);
    import(&fixture, &zone, &block, events).await?;
    assert!(!ledger().await?.is_empty());
    assert_eq!(token.name().call().await?, "Acme Group");
    assert_eq!(token.symbol().call().await?, "ACME");
    assert_eq!(token.decimals().call().await?, 18);
    assert_eq!(token.uiMultiplier().call().await?, U256::from(ONE));

    let claim = send_claim(&zone, &holder, LOCAL_ACME).await?;
    fixture.inject_empty_block(zone.deposit_queue());
    assert!(claim.get_receipt().await?.status());
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, alice).await?,
        U256::from(100 * USD)
    );
    Ok(())
}

/// Tempo and a zone pass T17 while everything is on its way that can be: a withdrawal that waits for
/// the limit of its token, one that Tempo has yet to pay, one that the zone has yet to send, one that
/// comes back, deposits, and a token that the zone has yet to enable. The issuer's first actions
/// follow them in the same queue.
#[tokio::test(flavor = "multi_thread")]
async fn test_t17_activates_with_items_in_flight() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let activation = now_secs() + 60;
    let l1 = L1TestNode::start_before(TempoHardfork::T17, activation).await?;
    let before_portal = l1.provider().get_block_number().await?;
    let portal_address = l1.deploy_zone().await?;
    let proxy = TcpChaosProxy::start(TcpChaosProxy::upstream_addr(l1.http_url())?).await?;
    let checker = TestChecker::new(None);
    let zone = ZoneTestNode::launch(ZoneLaunch {
        l1: ZoneL1::Portal {
            url: proxy.proxy_url(l1.http_url())?.to_string(),
            portal_address,
        },
        genesis: ZoneGenesis::L1(before_portal.into()),
        checkers: vec![checker.clone()],
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    // The dev key sequences this zone.
    let [issuer, carol, dave] = [100, 101, 102].map(signer_at);
    let (bob, admin) = (l1.user_signer(), l1.admin_signer());
    l1.fund_users([&issuer, &bob, &carol, &dave].map(|account| (account.address(), 200 * USD)))
        .await?;
    for depositor in [&carol, &dave] {
        zone.set_allowed_account(depositor.address(), true).await?;
    }
    let holders = [(&bob, 40), (&carol, 12)];
    let acme = issue_old_acme(&l1, &zone, portal_address, &issuer, &holders).await?;
    let account = |signer: &PrivateKeySigner| {
        ZoneAccount::with_signer(signer.clone(), &l1, &zone, portal_address)
    };
    let mut dave_account = account(&dave);
    dave_account.deposit(20 * USD, L1_TIMEOUT, &zone).await?;

    // Tempo pays one share at once and the next one in days. Carol waits behind Bob.
    let l1_provider = l1.provider();
    let portal = ZonePortal::new(portal_address, &l1_provider);
    let limit = ZonePortal::setWithdrawalLimitCall {
        token: acme,
        maxAmount: OLD_SHARE,
        period: OLD_SHARE as u64,
    };
    tempo_call(&l1, &admin, portal_address, limit).await?;
    let sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    for (index, holder, shares, waiting) in [(0, &bob, 4, 3), (1, &carol, 2, 2)] {
        account(holder)
            .withdraw_token(acme, shares * OLD_SHARE)
            .await?;
        poll_until(
            WITHDRAWAL_TIMEOUT,
            DEFAULT_POLL,
            "a withdrawal waits for the limit of the token",
            || async {
                let record = portal
                    .queuedWithdrawalAt(acme, U256::from(index))
                    .call()
                    .await?;
                Ok((record.remaining == waiting * OLD_SHARE).then_some(()))
            },
        )
        .await?;
    }

    // Tempo knows Dave's first withdrawal but doesn't pay it, and doesn't know the second one.
    sequencer.withdrawal_handle.abort();
    dave_account.withdraw(5 * USD).await?;
    poll_until(
        WITHDRAWAL_TIMEOUT,
        DEFAULT_POLL,
        "a batch with Dave's withdrawal settles",
        || async {
            let head = portal.withdrawalQueueHead().call().await?;
            Ok((head < portal.withdrawalQueueTail().call().await?).then_some(()))
        },
    )
    .await?;
    sequencer.monitor_handle.abort();
    let settled: u64 = portal.zoneHeight().call().await?.to();
    dave_account.withdraw(6 * USD).await?;

    // The zone sees nothing of what happens on Tempo from here on.
    proxy.pause_upstream_to_client(true);
    TIP20Setup::config(acme)
        .with_admin(issuer.address())
        .with_transfer_policy(
            TIP403Setup::blacklist(issuer.address()).with_members([bob.address()]),
        )
        .apply_rpc(&l1.provider_with_signer(issuer.clone()))
        .await?;
    let pay = ZonePortal::processQueuedWithdrawalsCall {
        token: acme,
        maxEntries: U256::ONE,
    };
    tempo_call(&l1, &issuer, portal_address, pay).await?;
    let returned = portal.WithdrawalBounceBack_filter().from_block(0);
    let returned = returned.query().await?;
    assert_eq!(returned.len(), 1);
    assert_eq!(returned[0].0.amount, 3 * OLD_SHARE);
    let beta = TIP20Setup::create("BetaUSD", "bUSD", issuer.address())
        .with_salt(B256::with_last_byte(0xbe))
        .with_mint(dave.address(), U256::from(30 * USD))
        .apply_rpc(&l1.provider_with_signer(issuer.clone()))
        .await?;
    let enable = ZonePortal::enableTokenCall { token: beta };
    tempo_call(&l1, &admin, portal_address, enable).await?;
    for (token, amount) in [(PATH_USD_ADDRESS, 10 * USD), (beta, 30 * USD)] {
        tempo_deposit(&l1, portal_address, &dave, token, amount).await?;
    }
    eyre::ensure!(l1_time(&l1).await? < activation, "the setup ran into T17");
    let provider = zone.provider();
    let before = provider.get_block_number().await?;

    wait_for_l1_time(&l1, activation).await?;
    tempo_call(&l1, &issuer, portal_address, old_dividend(acme)).await?;
    let seizure = ZonePortal::forceWithdrawCall {
        asset: acme,
        account: bob.address(),
        amount: U256::from(38 * OLD_SHARE),
        to: TREASURY,
    };
    tempo_call(&l1, &issuer, portal_address, seizure).await?;
    let rename = ITIP20::setNameCall {
        newName: "Acme Group".into(),
    };
    tempo_call(&l1, &issuer, acme, rename).await?;
    proxy.pause_upstream_to_client(false);
    let entries = portal.depositCount().call().await?;
    let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, &provider);
    poll_until(
        L1_TIMEOUT,
        DEFAULT_POLL,
        "the zone applies the whole deposit queue",
        || async { Ok((inbox.processedDepositNumber().call().await? == entries).then_some(())) },
    )
    .await?;

    let token = ITIP20::new(acme, &provider);
    assert_eq!(token.name().call().await?, "Acme Group");
    assert_eq!(token.decimals().call().await?, 6);
    assert_eq!(token.uiMultiplier().call().await?, U256::from(ONE));
    let before = BlockId::number(before);
    assert_eq!(token.name().block(before).call().await?, "Acme Corp");
    assert_t17_inactive(token.uiMultiplier().block(before).call().await)?;
    assert_eq!(
        zone.balance_of(beta, dave.address()).await?,
        U256::from(30 * USD)
    );
    // Tempo blocks Bob, so his 3 shares are kept in the inbox. The seizure takes 2 of them.
    let shares = U256::from(OLD_SHARE);
    assert_eq!(zone.balance_of(acme, bob.address()).await?, U256::ZERO);
    assert_eq!(
        zone.balance_of(acme, carol.address()).await?,
        shares * U256::from(10)
    );
    let cash = zone.balance_of(PATH_USD_ADDRESS, carol.address()).await?;
    let receipt = send_claim(&zone, &carol, acme).await?.get_receipt().await?;
    assert!(receipt.status());
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, carol.address()).await?,
        cash + U256::from(10 * USD)
    );

    let cash = l1.balance_of(PATH_USD_ADDRESS, dave.address()).await?;
    let _sequencer = spawn_sequencer(&l1, &zone, portal_address, l1.dev_signer()).await;
    l1.wait_for_balance(
        PATH_USD_ADDRESS,
        dave.address(),
        cash + U256::from(11 * USD),
        WITHDRAWAL_TIMEOUT,
    )
    .await?;
    // Of 51 shares at the portal, 5 belonged to nobody in the zone.
    assert_issuer_payout(
        &l1,
        portal_address,
        ZonePortal::IssuerPayout {
            id: U256::from(entries - 1),
            token: PATH_USD_ADDRESS,
            to: TREASURY,
            amount: 5 * USD,
            paid: true,
        },
    )
    .await?;
    let no_limit = ZonePortal::setWithdrawalLimitCall {
        token: acme,
        maxAmount: 0,
        period: 0,
    };
    tempo_call(&l1, &admin, portal_address, no_limit).await?;
    assert_issuer_payout(
        &l1,
        portal_address,
        ZonePortal::IssuerPayout {
            id: U256::from(entries),
            token: acme,
            to: TREASURY,
            amount: 38 * OLD_SHARE,
            paid: true,
        },
    )
    .await?;
    assert_eq!(
        l1.balance_of(acme, carol.address()).await?,
        shares * U256::from(2)
    );

    let allow = ITIP20::changeTransferPolicyIdCall {
        newPolicyId: ALLOW_ALL_POLICY_ID,
    };
    zone.l1_call(&issuer, acme, allow).await?;
    let refund = IZoneInbox::claimRefundCall { token: acme };
    let receipt =
        SolCallBuilder::new_sol(account(&bob).l2_provider(), &ZONE_INBOX_ADDRESS, &refund)
            .mined()
            .await?;
    assert!(receipt.status());
    assert_eq!(zone.balance_of(acme, bob.address()).await?, shares);

    checker
        .assert_imports(l1_provider.get_block_number().await?)
        .await?;
    zone.stop_engine().await?;
    let batches = prove_batches(&l1, &zone, portal_address, settled + 1).await?;
    assert!(!batches.is_empty());
    Ok(())
}

/// The nodes of a running zone pass T17 on the same blocks. They settle and prove a batch with blocks
/// from both sides.
#[tokio::test(flavor = "multi_thread")]
async fn test_quorum_passes_t17() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let activation = now_secs() + 45;
    let cluster = start_real_p2p_cluster(ClusterConfig {
        activation: Some((TempoHardfork::T17, activation)),
        // Only a block with a deposit or a withdrawal ends a batch.
        withdrawal_batch_interval_blocks: u64::MAX,
        ..Default::default()
    })
    .await?;
    let (l1, portal_address, leader) = (&cluster.l1, cluster.portal_address, &cluster.nodes[0]);
    let [issuer, bob] = [100, 101].map(signer_at);
    l1.fund_users([&issuer, &bob].map(|account| (account.address(), 200 * USD)))
        .await?;
    let acme = issue_old_acme(l1, leader, portal_address, &issuer, &[(&bob, 40)]).await?;

    // Bob's transactions fill the blocks around T17.
    let mut account = ZoneAccount::with_signer(bob.clone(), l1, leader, portal_address);
    let provider = leader.provider();
    let mut last_before = 0;
    let first_after = loop {
        let receipt = ITIP20::new(acme, account.l2_provider())
            .approve(TREASURY, U256::from(last_before))
            .gas(TIP20_TX_GAS)
            .mined()
            .await?;
        assert!(receipt.status());
        let number = receipt
            .block_number
            .ok_or_eyre("the approval has no block")?;
        let block = provider.get_block_by_number(number.into()).await?;
        let header = block
            .ok_or_eyre("the block of the approval is missing")?
            .header;
        if header.timestamp() >= activation {
            break number;
        }
        last_before = number;
    };
    assert!(last_before > 0, "the setup ran into T17");

    let rename = ITIP20::setNameCall {
        newName: "Acme Group".into(),
    };
    leader.l1_call(&issuer, acme, rename).await?;
    leader.issuer_call(&issuer, old_dividend(acme)).await?;
    account.withdraw_token(acme, 3 * OLD_SHARE).await?;
    let receipt = send_claim(leader, &bob, acme).await?.get_receipt().await?;
    assert!(receipt.status());
    let seizure = ZonePortal::forceWithdrawCall {
        asset: acme,
        account: bob.address(),
        amount: U256::from(5 * OLD_SHARE),
        to: TREASURY,
    };
    let id = leader.issuer_call(&issuer, seizure).await?;
    assert_issuer_payout(
        l1,
        portal_address,
        ZonePortal::IssuerPayout {
            id: U256::from(id),
            token: acme,
            to: TREASURY,
            amount: 5 * OLD_SHARE,
            paid: true,
        },
    )
    .await?;
    assert_eq!(
        l1.balance_of(acme, bob.address()).await?,
        U256::from(3 * OLD_SHARE)
    );

    let head = provider.get_block_number().await?;
    wait_all_at(&cluster.nodes, head, L1_TIMEOUT).await?;
    for number in 1..=head {
        assert_same_block(&cluster.nodes, number).await?;
    }
    for node in &cluster.nodes {
        assert_eq!(
            ITIP20::new(acme, node.provider()).name().call().await?,
            "Acme Group"
        );
        assert_eq!(
            node.balance_of(acme, bob.address()).await?,
            U256::from(32 * OLD_SHARE)
        );
    }
    let batches = prove_batches(l1, leader, portal_address, 1).await?;
    assert!(
        batches
            .iter()
            .any(|batch| batch.contains(&last_before) && batch.contains(&first_after)),
        "no batch has blocks from both sides: {batches:?}"
    );
    Ok(())
}

/// A zone that was created before T17 and starts later applies the deposits and the enabled token
/// from before together with an issuer action. A zone that is created after T17 takes the same token.
#[tokio::test(flavor = "multi_thread")]
async fn test_zones_start_after_t17() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let activation = now_secs() + 30;
    let l1 = L1TestNode::start_before(TempoHardfork::T17, activation).await?;
    let old_portal = l1.deploy_zone().await?;
    let anchor = l1.provider().get_block_number().await?;
    let (issuer, bob, admin) = (signer_at(100), l1.user_signer(), l1.admin_signer());
    l1.fund_users([&issuer, &bob].map(|account| (account.address(), 200 * USD)))
        .await?;
    let acme = create_old_acme(&l1, &issuer, &[(&bob, 40)]).await?;
    let enable = ZonePortal::enableTokenCall { token: acme };
    tempo_call(&l1, &admin, old_portal, enable.clone()).await?;
    tempo_deposit(&l1, old_portal, &bob, acme, 30 * OLD_SHARE).await?;
    eyre::ensure!(l1_time(&l1).await? < activation, "the setup ran into T17");

    wait_for_l1_time(&l1, activation).await?;
    let new_portal = l1.deploy_zone().await?;
    tempo_call(&l1, &admin, new_portal, enable).await?;
    tempo_deposit(&l1, new_portal, &bob, acme, 10 * OLD_SHARE).await?;
    for (portal, shares) in [(old_portal, 30), (new_portal, 10)] {
        approve_portal(&l1, portal, &issuer, PATH_USD_ADDRESS).await?;
        tempo_call(&l1, &issuer, portal, old_dividend(acme)).await?;
        let zone = ZoneTestNode::launch(ZoneLaunch {
            genesis: ZoneGenesis::L1(anchor.into()),
            ..ZoneLaunch::from_l1(&l1, portal)
        })
        .await?;
        let provider = zone.provider();
        let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, &provider);
        poll_until(
            L1_TIMEOUT,
            DEFAULT_POLL,
            "the zone applies the deposit and the distribution",
            || async { Ok((inbox.processedDepositNumber().call().await? == 2).then_some(())) },
        )
        .await?;
        assert_eq!(
            zone.balance_of(acme, bob.address()).await?,
            U256::from(shares * OLD_SHARE)
        );
        let token = ITIP20::new(acme, &provider);
        assert_eq!(token.decimals().call().await?, 6);
        assert_eq!(token.uiMultiplier().call().await?, U256::from(ONE));
        let receipt = send_claim(&zone, &bob, acme).await?.get_receipt().await?;
        assert!(receipt.status());
        assert_eq!(
            zone.balance_of(PATH_USD_ADDRESS, bob.address()).await?,
            U256::from(shares * USD)
        );
    }
    Ok(())
}

/// A portal and a zone at T15 know none of the new functions.
#[tokio::test(flavor = "multi_thread")]
async fn test_t17_calls_fail_before_activation() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (l1, [zone], []) = &Network::default().fork(TempoHardfork::T15).start().await?;
    let admin = l1.admin_provider();
    let portal = ZonePortal::new(zone.portal_address(), &admin);
    for refused in [
        portal
            .distribute(
                PATH_USD_ADDRESS,
                PATH_USD_ADDRESS,
                U256::from(USD),
                false,
                TREASURY,
            )
            .call()
            .await,
        portal
            .forceWithdraw(PATH_USD_ADDRESS, TREASURY, U256::ONE, TREASURY)
            .call()
            .await,
    ] {
        // There is no such function, so the revert carries no data.
        let error = refused.expect_err("a T15 portal took an issuer action");
        assert_eq!(error.as_revert_data(), Some(Bytes::new()), "{error}");
    }

    let provider = zone.provider();
    assert_t17_inactive(
        ITIP20::new(PATH_USD_ADDRESS, l1.provider())
            .uiMultiplier()
            .call()
            .await,
    )?;
    assert_t17_inactive(
        ITIP20::new(PATH_USD_ADDRESS, &provider)
            .uiMultiplier()
            .call()
            .await,
    )?;
    assert!(
        provider
            .get_code_at(ZONE_ISSUER_ACTIONS_ADDRESS)
            .await?
            .is_empty()
    );
    Ok(())
}

/// Only an account and the readers of its org learn from the RPC what issuer actions did to it. All
/// others get the same answers as for an account that nothing happened to.
#[tokio::test(flavor = "multi_thread")]
async fn test_outsiders_learn_nothing_about_an_account() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 20).await?;
    // The first three are members of an org that the last one administers.
    let [holder, buyer, idle, admin] = [200, 201, 202, 0].map(signer_at);
    let [alice, bob, idle] = [&holder, &buyer, &idle].map(|signer| signer.address());
    let outsider = PrivateKeySigner::random();

    let block = fixture.next_block();
    let mut events = fixture.portal_events_from_deposits(
        &[alice, bob].map(|to| L1Fixture::make_deposit_for_block(LOCAL_ACME, to, to, 100 * ONE)),
    );
    events.enabled_tokens = vec![local_acme()];
    events.deposits.extend([
        local_dividend(200),
        L1Deposit::Distribution(Distribution {
            asset: LOCAL_ACME,
            payoutToken: LOCAL_ACME,
            rate: U256::from(INTEREST),
            funding: U256::from(200 * INTEREST),
            cancelAsset: false,
            refundRecipient: TREASURY,
        }),
        L1Deposit::ForcedWithdrawal(ForcedWithdrawal {
            asset: LOCAL_ACME,
            account: alice,
            amount: U256::from(40 * ONE),
            to: TREASURY,
        }),
        local_dividend(200),
    ]);
    import(&fixture, &zone, &block, events).await?;
    // The interest was paid out before the 40 shares were taken.
    assert_eq!(
        zone.balance_of(LOCAL_ACME, alice).await?,
        U256::from(70 * ONE)
    );
    assert_eq!(
        pending(&zone, LOCAL_ACME, alice).await?,
        U256::from(70 * USD)
    );

    let config = RedactedRpcConfig {
        listen_addr: ([127, 0, 0, 1], 0).into(),
        zone_id: 0,
        chain_id: zone.provider().get_chain_id().await?,
        max_auth_token_validity: DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
        max_response_size: 160 * 1024 * 1024,
        // Without a portal the RPC would serve logs of pathUSD only.
        zone_portal: Address::repeat_byte(0x42),
    };
    let redacted_rpc_url = start_redacted_rpc_url(&zone, config.clone()).await?;
    let mut ctx = RedactedRpcTestCtx {
        zone,
        redacted_rpc_url,
        sequencer_signer: admin.clone(),
        config,
        fixture,
    };
    for account in [alice, bob, idle, outsider.address(), admin.address()] {
        ctx.fixture.seed_transfer_recipient(account)?;
    }

    // Views, as the reader and as the account itself, now and in a block of the past.
    let views = |account: Address| {
        let other = outsider.address();
        let token = |call: Vec<u8>| (LOCAL_ACME, call);
        let owed = |payout_token| {
            let call = IZoneIssuerActions::pendingDistributionCall {
                asset: LOCAL_ACME,
                payoutToken: payout_token,
                account,
            };
            (ZONE_ISSUER_ACTIONS_ADDRESS, call.abi_encode())
        };
        [
            owed(PATH_USD_ADDRESS),
            owed(LOCAL_ACME),
            token(ITIP20::balanceOfCall { account }.abi_encode()),
            token(ITIP20::balanceOfUICall { account }.abi_encode()),
            token(ITIP20::getFrozenTokensCall { account }.abi_encode()),
            token(ITIP20::canSendCall { account }.abi_encode()),
            token(ITIP20::canReceiveCall { account }.abi_encode()),
            token(
                ITIP20::canTransferCall {
                    from: account,
                    to: other,
                    amount: U256::ONE,
                }
                .abi_encode(),
            ),
        ]
    };
    let unauthorized = json!(Bytes::from(
        IZoneIssuerActions::Unauthorized {}.abi_encode()
    ));
    for reader in [&buyer, &outsider] {
        for method in ["eth_call", "eth_estimateGas"] {
            for at in ["latest", "pending", "0x1"] {
                for (about_alice, about_idle) in views(alice).into_iter().zip(views(idle)) {
                    for forged in [false, true] {
                        let from = |account| forged.then_some(account);
                        let answer =
                            ask(&ctx, reader, method, from(alice), about_alice.clone(), at).await?;
                        let refusal = &answer["error"];
                        if forged {
                            assert!(refusal["data"].is_null(), "{answer}");
                        } else {
                            assert_eq!(refusal["data"], unauthorized, "{answer}");
                        }
                        assert!(refusal["code"].is_i64(), "{answer}");
                        let expected =
                            ask(&ctx, reader, method, from(idle), about_idle.clone(), at).await?;
                        assert_eq!(answer, expected, "{method} at {at}");
                    }
                }
            }
        }
    }
    let [owed, ..] = views(alice);
    let answer = ask(&ctx, &admin, "eth_call", None, owed.clone(), "latest").await?;
    assert_eq!(answer["result"], json!(B256::from(U256::from(70 * USD))));

    // A transfer to an account that has distributions to settle costs the same as any other.
    let transfer = |to| {
        let amount = U256::ONE;
        (LOCAL_ACME, ITIP20::transferCall { to, amount }.abi_encode())
    };
    let [to_alice, to_idle] = [alice, idle].map(transfer);
    let estimate = ask(&ctx, &buyer, "eth_estimateGas", None, to_alice, "latest").await?;
    assert!(estimate["result"].is_string(), "{estimate}");
    assert_eq!(
        estimate,
        ask(&ctx, &buyer, "eth_estimateGas", None, to_idle, "latest").await?
    );
    let buyer_provider = ProviderBuilder::new()
        .wallet(buyer.clone())
        .connect_http(ctx.zone.http_url().clone());
    let mut gas_used = Vec::new();
    // The first transaction of an account costs more.
    for to in [bob, alice, idle] {
        let sale = ITIP20::new(LOCAL_ACME, &buyer_provider)
            .transfer(to, U256::ONE)
            .gas_price(0)
            .gas(TIP20_TX_GAS)
            .send()
            .await?;
        ctx.fixture.inject_empty_block(ctx.zone.deposit_queue());
        let receipt = sale.get_receipt().await?;
        assert!(receipt.status());
        gas_used.push(receipt.gas_used);
    }
    assert_eq!(gas_used[1], gas_used[2]);

    // Subscriptions, before the claim that they would show.
    let claims_of = |account: Address| {
        json!({
            "address": ZONE_ISSUER_ACTIONS_ADDRESS,
            "fromBlock": "0x0",
            "topics": [IZoneIssuerActions::DistributionClaimed::SIGNATURE_HASH, account.into_word()],
        })
    };
    let mut admin_ws =
        connect_redacted_rpc_ws(&ctx.redacted_rpc_url, &ctx.user_token(&admin)).await?;
    ws_subscribe(&mut admin_ws, json!(["logs", claims_of(alice)])).await?;
    let mut outsider_ws =
        connect_redacted_rpc_ws(&ctx.redacted_rpc_url, &ctx.user_token(&outsider)).await?;
    let mut refusals = Vec::new();
    for account in [alice, idle] {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_subscribe",
            "params": ["logs", claims_of(account)],
        });
        outsider_ws
            .send(Message::Text(request.to_string().into()))
            .await?;
        refusals.push(ws_next_json(&mut outsider_ws).await?);
    }
    assert_eq!(
        refusals[0]["error"]["message"],
        "no read access to the filtered logs"
    );
    assert_eq!(refusals[0], refusals[1]);

    let claim = send_claim(&ctx.zone, &holder, LOCAL_ACME).await?;
    ctx.fixture.inject_empty_block(ctx.zone.deposit_queue());
    let receipt = claim.get_receipt().await?;
    assert!(receipt.status());
    let seen = ws_next_json(&mut admin_ws).await?;
    assert_eq!(
        seen["params"]["result"]["transactionHash"],
        json!(receipt.transaction_hash)
    );

    // Logs, for every address and event, and an account at each place where one can be.
    let addresses = [
        Value::Null,
        json!(ZONE_ISSUER_ACTIONS_ADDRESS),
        json!(ZONE_OUTBOX_ADDRESS),
        json!(ZONE_INBOX_ADDRESS),
        json!(LOCAL_ACME),
        json!(PATH_USD_ADDRESS),
    ];
    let events = [
        Value::Null,
        json!(IZoneIssuerActions::DistributionApplied::SIGNATURE_HASH),
        json!(IZoneIssuerActions::DistributionClaimed::SIGNATURE_HASH),
        json!(IZoneIssuerActions::ForcedWithdrawalApplied::SIGNATURE_HASH),
        json!(IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH),
        json!(ITIP20::Transfer::SIGNATURE_HASH),
        json!(ITIP20::Burn::SIGNATURE_HASH),
    ];
    let accounts = [
        alice,
        ZONE_ISSUER_ACTIONS_ADDRESS,
        LOCAL_ACME,
        TREASURY,
        Address::ZERO,
    ];
    let mut filters = Vec::new();
    for address in &addresses {
        for event in &events {
            filters.push(json!({"fromBlock": "0x0", "address": address, "topics": [event]}));
            for account in accounts {
                for position in 1..=3 {
                    let mut topics = [event.clone(), Value::Null, Value::Null, Value::Null];
                    topics[position] = json!(account.into_word());
                    filters.push(json!({"fromBlock": "0x0", "address": address, "topics": topics}));
                }
            }
        }
    }
    let outsider_token = ctx.user_token(&outsider);
    for filter in &filters {
        let answer = ctx
            .call("eth_getLogs", json!([filter]), &outsider_token)
            .await?;
        assert!(
            answer["error"]["code"] == -32602 || answer["result"] == json!([]),
            "{filter} shows {answer}"
        );
    }
    // Bob gets the logs of his own deposit and sales, but none that a call of his doesn't explain.
    let own = ctx
        .call_as_user("eth_getLogs", json!([claims_of(alice)]), &buyer)
        .await?;
    assert_eq!(own["result"], json!([]));
    let filter = ctx
        .call("eth_newFilter", json!([claims_of(alice)]), &outsider_token)
        .await?["result"]
        .clone();
    for method in ["eth_getFilterLogs", "eth_getFilterChanges"] {
        let answer = ctx.call(method, json!([filter]), &outsider_token).await?;
        assert_eq!(answer["result"], json!([]), "{method}");
    }
    let shown = async |topic: B256| {
        let filter = json!({"fromBlock": "0x0", "topics": [topic, alice.into_word()]});
        let answer = ctx
            .call_as_user("eth_getLogs", json!([filter]), &admin)
            .await?;
        eyre::Ok(answer["result"].as_array().map_or(0, Vec::len))
    };
    // Before the forced withdrawal she got both payouts, and now the second dividend.
    assert_eq!(
        shown(IZoneIssuerActions::DistributionClaimed::SIGNATURE_HASH).await?,
        3
    );
    assert_eq!(
        shown(IZoneIssuerActions::ForcedWithdrawalApplied::SIGNATURE_HASH).await?,
        1
    );

    // The claim, and the system transaction that applied the actions.
    let system_tx = ctx
        .zone
        .provider()
        .get_block_by_number(1.into())
        .await?
        .ok_or_eyre("block 1 is missing")?
        .transactions
        .hashes()
        .next()
        .ok_or_eyre("block 1 is empty")?;
    for method in ["eth_getTransactionReceipt", "eth_getTransactionByHash"] {
        for (reader, hash, visible) in [
            (&admin, receipt.transaction_hash, true),
            (&buyer, receipt.transaction_hash, false),
            (&outsider, receipt.transaction_hash, false),
            (&admin, system_tx, false),
            (&outsider, system_tx, false),
        ] {
            let answer = ctx.call_as_user(method, json!([hash]), reader).await?;
            assert_eq!(answer["result"].is_object(), visible, "{method}: {answer}");
        }
    }

    // Once Alice leaves the org, its admin doesn't see what she was owed as a member either.
    let past = ask(&ctx, &admin, "eth_call", None, owed.clone(), "0x1").await?;
    assert_eq!(past["result"], json!(B256::from(U256::from(70 * USD))));
    let removal = IZoneIdentity::new(
        ZONE_IDENTITY_ADDRESS,
        ProviderBuilder::new()
            .wallet(admin.clone())
            .connect_http(ctx.zone.http_url().clone()),
    )
    .removeMember(alice)
    .gas_price(0)
    .gas(WITHDRAWAL_TX_GAS)
    .send()
    .await?;
    ctx.fixture.inject_empty_block(ctx.zone.deposit_queue());
    assert!(removal.get_receipt().await?.status());
    for at in ["0x1", "latest"] {
        let answer = ask(&ctx, &admin, "eth_call", None, owed.clone(), at).await?;
        assert_eq!(answer["error"]["data"], unauthorized, "at {at}: {answer}");
    }
    let answer = ctx
        .call_as_user("eth_getLogs", json!([claims_of(alice)]), &admin)
        .await?;
    assert_eq!(answer["result"], json!([]));
    Ok(())
}

/// An issuer can take away what a waiting transaction would pay its fee with. The transaction then
/// leaves the pool, or the claim of its sender would have to wait behind it.
#[test_case(local_merger(100); "cancelled")]
#[test_case(L1Deposit::ForcedWithdrawal(ForcedWithdrawal {
    asset: LOCAL_ACME,
    account: dev_account(200),
    amount: U256::from(100 * ONE),
    to: TREASURY,
}); "forced out")]
#[tokio::test(flavor = "multi_thread")]
async fn test_waiting_transaction_loses_its_fee_token(action: L1Deposit) -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let holder = signer_at(200);
    let alice = holder.address();

    let block = fixture.next_block();
    let mut events = fixture.portal_events_from_deposits(&[L1Fixture::make_deposit_for_block(
        LOCAL_ACME,
        alice,
        alice,
        100 * ONE,
    )]);
    events.enabled_tokens = vec![local_acme()];
    events.deposits.push(local_dividend(100));
    import(&fixture, &zone, &block, events).await?;

    let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
        .wallet(holder.clone())
        .connect_http(zone.http_url().clone());
    let waiting = ITIP20::new(LOCAL_ACME, &provider)
        .approve(TREASURY, U256::ONE)
        .fee_token(LOCAL_ACME)
        .max_fee_per_gas(u128::from(TEMPO_T0_BASE_FEE))
        .max_priority_fee_per_gas(0)
        .gas(TIP20_TX_GAS)
        .send()
        .await?;
    let block = fixture.next_block();
    import(
        &fixture,
        &zone,
        &block,
        L1PortalEvents::from_deposits(vec![action]),
    )
    .await?;
    poll_until(
        DEFAULT_TIMEOUT,
        DEFAULT_POLL,
        "the pool drops the transaction",
        || async {
            let waiting = provider.get_transaction_by_hash(*waiting.tx_hash()).await?;
            Ok(waiting.is_none().then_some(()))
        },
    )
    .await?;

    let claim = send_claim(&zone, &holder, LOCAL_ACME).await?;
    fixture.inject_empty_block(zone.deposit_queue());
    assert!(claim.get_receipt().await?.status());
    assert!(zone.balance_of(PATH_USD_ADDRESS, alice).await? >= U256::from(100 * USD));
    Ok(())
}

/// A dividend leaves its asset alive, but the pool still checks the transactions again that pay their
/// fee in it. None of them may get lost.
#[tokio::test(flavor = "multi_thread")]
async fn test_waiting_transaction_outlives_a_dividend_on_its_fee_token() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let (zone, mut fixture) = start_local_zone_with_fixture_at(TempoHardfork::T17, 10).await?;
    let holder = signer_at(200);
    let alice = holder.address();

    let block = fixture.next_block();
    let mut events = fixture.portal_events_from_deposits(&[L1Fixture::make_deposit_for_block(
        LOCAL_ACME,
        alice,
        alice,
        100 * ONE,
    )]);
    events.enabled_tokens = vec![local_acme()];
    import(&fixture, &zone, &block, events).await?;

    let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
        .wallet(holder.clone())
        .connect_http(zone.http_url().clone());
    // Waits for the transaction with the nonce before its own.
    let waiting = ITIP20::new(LOCAL_ACME, &provider)
        .approve(TREASURY, U256::ONE)
        .fee_token(LOCAL_ACME)
        .max_fee_per_gas(u128::from(TEMPO_T0_BASE_FEE))
        .max_priority_fee_per_gas(0)
        .gas(TIP20_TX_GAS)
        .nonce(1)
        .send()
        .await?;
    let block = fixture.next_block();
    import(
        &fixture,
        &zone,
        &block,
        L1PortalEvents::from_deposits(vec![local_dividend(100)]),
    )
    .await?;
    let claim = send_claim(&zone, &holder, LOCAL_ACME).await?;
    // The pool may put it back only after the next block was built.
    let receipt = tokio::time::timeout(DEFAULT_TIMEOUT, async {
        loop {
            fixture.inject_empty_block(zone.deposit_queue());
            tokio::time::sleep(DEFAULT_POLL).await;
            if let Some(receipt) = provider.get_transaction_receipt(*waiting.tx_hash()).await? {
                return eyre::Ok(receipt);
            }
        }
    })
    .await??;
    assert!(receipt.status());
    assert!(claim.get_receipt().await?.status());
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, alice).await?,
        U256::from(100 * USD)
    );
    Ok(())
}

/// Issues the stock ACME on Tempo, enables it in the zone and moves the holders' shares there.
///
/// `issuer` gets every role of the token, and lets the portal collect pathUSD for distributions.
async fn issue_acme(
    l1: &L1TestNode,
    zone: &ZoneTestNode,
    portal: Address,
    issuer: &PrivateKeySigner,
    holders: &[(&PrivateKeySigner, u128)],
) -> eyre::Result<Address> {
    let admin = issuer.address();
    let provider = l1.provider_with_signer(issuer.clone());
    let receipt = ITIP20Factory::new(TIP20_FACTORY_ADDRESS, &provider)
        .createToken_2(
            "Acme Corp".into(),
            "ACME".into(),
            String::new(),
            PATH_USD_ADDRESS,
            admin,
            B256::ZERO,
            String::new(),
            18,
            ALLOW_ALL_POLICY_ID,
        )
        .mined()
        .await?;
    eyre::ensure!(receipt.status(), "the creation of ACME reverted");

    let (acme, _) = compute_tip20_address(admin, B256::ZERO);
    let mut setup = TIP20Setup::config(acme)
        .with_admin(admin)
        .with_role(admin, PAUSE_ROLE)
        .with_role(admin, UNPAUSE_ROLE)
        .with_role(admin, BURN_AT_ROLE)
        .with_role(admin, keccak256("CORPORATE_ACTION_ROLE"))
        .with_role(admin, keccak256("FORCED_TRANSFER_ROLE"));
    for (holder, amount) in holders {
        setup = setup.with_mint(holder.address(), U256::from(*amount));
    }
    setup.apply_rpc(&provider).await?;
    let receipt = ITIP20::new(PATH_USD_ADDRESS, &provider)
        .approve(portal, U256::MAX)
        .mined()
        .await?;
    eyre::ensure!(receipt.status(), "the approval of pathUSD reverted");

    zone.enable_token(acme).await?;
    for &(holder, amount) in holders {
        ZoneAccount::with_signer(holder.clone(), l1, zone, portal)
            .deposit_token(acme, acme, amount, L1_TIMEOUT, zone)
            .await?;
    }
    Ok(acme)
}

/// Issues the stock ACME on Tempo as before T17, enables it in the zone and moves the holders' shares
/// there, with 20 pathUSD each. The portal can collect pathUSD of `issuer` for distributions.
async fn issue_old_acme(
    l1: &L1TestNode,
    zone: &ZoneTestNode,
    portal: Address,
    issuer: &PrivateKeySigner,
    holders: &[(&PrivateKeySigner, u128)],
) -> eyre::Result<Address> {
    let acme = create_old_acme(l1, issuer, holders).await?;
    approve_portal(l1, portal, issuer, PATH_USD_ADDRESS).await?;
    zone.enable_token(acme).await?;
    for &(holder, shares) in holders {
        let mut account = ZoneAccount::with_signer(holder.clone(), l1, zone, portal);
        account.deposit(20 * USD, L1_TIMEOUT, zone).await?;
        account
            .deposit_token(acme, acme, shares * OLD_SHARE, L1_TIMEOUT, zone)
            .await?;
    }
    Ok(acme)
}

/// Creates the stock ACME on Tempo as before T17. `issuer` gets the roles for issuer actions.
async fn create_old_acme(
    l1: &L1TestNode,
    issuer: &PrivateKeySigner,
    holders: &[(&PrivateKeySigner, u128)],
) -> eyre::Result<Address> {
    let admin = issuer.address();
    let mut setup = TIP20Setup::create("Acme Corp", "ACME", admin)
        .with_role(admin, keccak256("CORPORATE_ACTION_ROLE"))
        .with_role(admin, keccak256("FORCED_TRANSFER_ROLE"));
    for (holder, shares) in holders {
        setup = setup.with_mint(holder.address(), U256::from(shares * OLD_SHARE));
    }
    setup
        .apply_rpc(&l1.provider_with_signer(issuer.clone()))
        .await
}

/// A distribution of one pathUSD for each share of an `asset` with 6 decimals.
fn old_dividend(asset: Address) -> ZonePortal::distributeCall {
    ZonePortal::distributeCall {
        rate: U256::from(ONE),
        ..dividend(asset, PATH_USD_ADDRESS)
    }
}

/// Sends `call` to `to` on Tempo as `sender`.
async fn tempo_call<C: SolCall + Send + Sync>(
    l1: &L1TestNode,
    sender: &PrivateKeySigner,
    to: Address,
    call: C,
) -> eyre::Result<()> {
    let provider = l1.provider_with_signer(sender.clone());
    // An estimate runs on the pending block, 12 seconds ahead, and so maybe at the next fork.
    let receipt = SolCallBuilder::new_sol(&provider, &to, &call)
        .gas(WITHDRAWAL_TX_GAS)
        .mined()
        .await?;
    eyre::ensure!(receipt.status(), "{} reverted", C::SIGNATURE);
    Ok(())
}

/// Lets `portal` collect all `token` of `owner` on Tempo.
async fn approve_portal(
    l1: &L1TestNode,
    portal: Address,
    owner: &PrivateKeySigner,
    token: Address,
) -> eyre::Result<()> {
    let approve = ITIP20::approveCall {
        spender: portal,
        amount: U256::MAX,
    };
    tempo_call(l1, owner, token, approve).await
}

/// Deposits `amount` of `token` to `depositor` in the zone of `portal`, without waiting for the zone.
async fn tempo_deposit(
    l1: &L1TestNode,
    portal: Address,
    depositor: &PrivateKeySigner,
    token: Address,
    amount: u128,
) -> eyre::Result<()> {
    approve_portal(l1, portal, depositor, token).await?;
    let account = depositor.address();
    let (key_index, encrypted) = l1
        .encrypt_deposit_for_portal(portal, account, account, B256::ZERO)
        .await?;
    let deposit = ZonePortal::depositCall {
        token,
        amount,
        keyIndex: key_index,
        encrypted,
        tempoRefundRecipient: account,
    };
    tempo_call(l1, depositor, portal, deposit).await
}

/// The timestamp of the latest Tempo block.
async fn l1_time(l1: &L1TestNode) -> eyre::Result<u64> {
    let block = l1.provider().get_block(BlockId::latest()).await?;
    Ok(block.ok_or_eyre("the L1 has no block")?.header.timestamp())
}

/// Waits until Tempo has a block at or after `timestamp`.
async fn wait_for_l1_time(l1: &L1TestNode, timestamp: u64) -> eyre::Result<()> {
    tokio::time::sleep(Duration::from_secs(timestamp.saturating_sub(now_secs()))).await;
    poll_until(
        L1_TIMEOUT,
        DEFAULT_POLL,
        "Tempo reaches the timestamp",
        || async { Ok((l1_time(l1).await? >= timestamp).then_some(())) },
    )
    .await
}

/// A distribution that pays a million base units of `payout_token` for each share of `asset`.
fn dividend(asset: Address, payout_token: Address) -> ZonePortal::distributeCall {
    ZonePortal::distributeCall {
        asset,
        payoutToken: payout_token,
        rate: U256::from(USD),
        cancelAsset: false,
        refundRecipient: TREASURY,
    }
}

/// [`LOCAL_ACME`] as an injected L1 block enables it.
fn local_acme() -> EnabledToken {
    EnabledToken {
        token: LOCAL_ACME,
        name: "Acme Corp".into(),
        symbol: "ACME".into(),
        currency: String::new(),
    }
}

/// A distribution of one pathUSD for each share of [`LOCAL_ACME`], of which the portal holds `held`.
fn local_dividend(held: u128) -> L1Deposit {
    L1Deposit::Distribution(Distribution {
        asset: LOCAL_ACME,
        payoutToken: PATH_USD_ADDRESS,
        rate: U256::from(USD),
        funding: U256::from(held * USD),
        cancelAsset: false,
        refundRecipient: TREASURY,
    })
}

/// A merger that pays [`MERGER_PRICE`] for each share of [`LOCAL_ACME`], of which the portal holds
/// `held`.
fn local_merger(held: u128) -> L1Deposit {
    L1Deposit::Distribution(Distribution {
        asset: LOCAL_ACME,
        payoutToken: PATH_USD_ADDRESS,
        rate: U256::from(MERGER_PRICE),
        funding: U256::from(held * MERGER_PRICE),
        cancelAsset: true,
        refundRecipient: TREASURY,
    })
}

/// Injects `block` with `events` and waits until the zone has imported it.
async fn import(
    fixture: &L1Fixture,
    zone: &ZoneTestNode,
    block: &FixtureBlock,
    events: L1PortalEvents,
) -> eyre::Result<()> {
    fixture.enqueue_events(block, zone.deposit_queue(), events);
    zone.wait_for_tempo_block_number(block.header.inner.number, DEFAULT_TIMEOUT)
        .await?;
    Ok(())
}

/// What `account` can claim in pathUSD for holding `asset`.
async fn pending(zone: &ZoneTestNode, asset: Address, account: Address) -> eyre::Result<U256> {
    Ok(
        IZoneIssuerActions::new(ZONE_ISSUER_ACTIONS_ADDRESS, zone.provider())
            .pendingDistribution(asset, PATH_USD_ADDRESS, account)
            .from(account)
            .call()
            .await?,
    )
}

/// Sends the claim of `holder` for `asset`. It offers no fee, because the holder may own nothing that
/// it could pay one with.
async fn send_claim(
    zone: &ZoneTestNode,
    holder: &PrivateKeySigner,
    asset: Address,
) -> eyre::Result<PendingTransactionBuilder<Ethereum>> {
    let provider = ProviderBuilder::new()
        .wallet(holder.clone())
        .connect_http(zone.http_url().clone());
    let claim = IZoneIssuerActions::new(ZONE_ISSUER_ACTIONS_ADDRESS, provider)
        .claimDistributions(asset)
        .gas_price(0)
        .gas(WITHDRAWAL_TX_GAS)
        .send()
        .await?;
    Ok(claim.with_timeout(Some(L1_TIMEOUT)))
}

/// Waits until the portal processes the payout with the ID and token of `expected`, and asserts that
/// it is the only one and equals `expected`.
async fn assert_issuer_payout(
    l1: &L1TestNode,
    portal: Address,
    expected: ZonePortal::IssuerPayout,
) -> eyre::Result<()> {
    let portal = ZonePortal::new(portal, l1.provider());
    let filter = portal
        .IssuerPayout_filter()
        .from_block(0)
        .topic1(expected.id)
        .topic2(expected.token.into_word());
    let payouts = poll_until(
        WITHDRAWAL_TIMEOUT,
        DEFAULT_POLL,
        "Tempo processes the payout of an issuer action",
        || async {
            let payouts = filter.query().await?;
            Ok((!payouts.is_empty()).then_some(payouts))
        },
    )
    .await?;
    let payouts = payouts
        .into_iter()
        .map(|(payout, _)| payout)
        .collect::<Vec<_>>();
    assert_eq!(payouts, [expected]);
    Ok(())
}

/// What the redacted RPC answers `reader` for `method` with a call of `to`, at the block `at`. The
/// call names no sender if `from` is `None`.
async fn ask(
    ctx: &RedactedRpcTestCtx,
    reader: &PrivateKeySigner,
    method: &str,
    from: Option<Address>,
    (to, input): (Address, Vec<u8>),
    at: &str,
) -> eyre::Result<Value> {
    let request = TransactionRequest {
        from,
        ..Default::default()
    }
    .to(to)
    .input(Bytes::from(input).into());
    ctx.call_as_user(method, json!([request, at]), reader).await
}

/// Asserts that a call of `uiMultiplier` failed because the token doesn't have the function yet.
fn assert_t17_inactive(result: alloy_contract::Result<U256>) -> eyre::Result<()> {
    let error = result.expect_err("the token has a multiplier before T17");
    assert_eq!(
        error
            .as_decoded_error::<UnknownFunctionSelector>()
            .ok_or_eyre("the call did not reach the token")?,
        UnknownFunctionSelector {
            selector: ITIP20::uiMultiplierCall::SELECTOR.into(),
        }
    );
    Ok(())
}

/// The number of withdrawal batches that ended up to block `number` of `zone`.
async fn batch_index(zone: &ZoneTestNode, number: u64) -> eyre::Result<u64> {
    let batch = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, zone.provider())
        .lastBatch()
        .block(BlockId::number(number))
        .call()
        .await?;
    Ok(batch.withdrawalBatchIndex)
}

/// Proves the batches of `zone` from block `first` on, which starts a batch, to the zone's own blocks.
/// Returns the blocks of each batch.
async fn prove_batches(
    l1: &L1TestNode,
    zone: &ZoneTestNode,
    portal: Address,
    first: u64,
) -> eyre::Result<Vec<RangeInclusive<u64>>> {
    let provider = zone.provider();
    let config = SpfConfig::new(zone.chain_spec());
    let mut batches = Vec::new();
    let mut from = first;
    for to in first..=provider.get_block_number().await? {
        // A batch ends at each block that finalizes withdrawals.
        if batch_index(zone, to).await? == batch_index(zone, to - 1).await? {
            continue;
        }
        let witness = batch_witness(l1, zone, portal, from, to).await?;
        let output = prove_zone_batch(&config, witness)?;
        let end = provider
            .get_block_by_number(to.into())
            .await?
            .ok_or_eyre("the last block of the batch is missing")?;
        assert_eq!(
            output.block_transition.nextBlockHash, end.header.hash,
            "blocks {from} to {to}"
        );
        batches.push(from..=to);
        from = to + 1;
    }
    Ok(batches)
}

/// The number of the block that emitted `log`.
fn block_number(log: &alloy_rpc_types_eth::Log) -> eyre::Result<u64> {
    log.block_number.ok_or_eyre("the log has no block number")
}

/// Tells the checker that the interest was one base unit more than it was.
fn overstate_interest(logs: &mut [Log]) -> bool {
    overstate_distribution(logs, INTEREST)
}

/// Tells the checker that the dividend was one base unit more than it was.
fn overstate_dividend(logs: &mut [Log]) -> bool {
    overstate_distribution(logs, USD)
}

/// Tells the checker that a distribution with this rate minted one base unit more than it did.
fn overstate_distribution(logs: &mut [Log], rate: u128) -> bool {
    logs.iter()
        .filter_map(|log| IZoneIssuerActions::DistributionApplied::decode_log(log).ok())
        .any(|event| event.rate == U256::from(rate))
        && alter::<IZoneIssuerActions::DistributionApplied>(logs, |event| {
            event.supplyAtRecord += U256::from(ONE / rate);
        })
        && alter::<ITIP20::Transfer>(logs, |mint| mint.amount += U256::ONE)
}

/// Tells the checker that the zone credited a deposit that failed.
fn misstate_failed_deposit(logs: &mut [Log]) -> bool {
    let Some((index, failed)) = logs.iter().enumerate().find_map(|(index, log)| {
        Some((index, IZoneInbox::DepositFailed::decode_log(log).ok()?.data))
    }) else {
        return false;
    };
    // The withdrawal that sends the deposit back comes right before.
    logs[index - 1] = Log {
        address: failed.token,
        data: ITIP20::Transfer {
            from: Address::ZERO,
            to: TREASURY,
            amount: U256::from(failed.amount),
        }
        .encode_log_data(),
    };
    logs[index].data = IZoneInbox::DepositProcessed {
        depositHash: failed.depositHash,
        sender: failed.sender,
        to: TREASURY,
        token: failed.token,
        amount: failed.amount,
        memo: B256::ZERO,
    }
    .encode_log_data();
    true
}

/// Tells the checker that a forced withdrawal took one base unit less than it did.
fn understate_forced_withdrawal(logs: &mut [Log]) -> bool {
    alter::<IZoneIssuerActions::ForcedWithdrawalApplied>(logs, |event| event.debited -= U256::ONE)
        && alter::<IZoneOutbox::WithdrawalRequested>(logs, |payout| payout.amount -= 1)
        && alter::<ITIP20::Burn>(logs, |burn| burn.amount -= U256::ONE)
        && alter::<ITIP20::Transfer>(logs, |burn| burn.amount -= U256::ONE)
}

/// Tells the checker that an asset had one base unit less than it had when a merger cancelled it.
fn understate_merger(logs: &mut [Log]) -> bool {
    logs.iter()
        .filter_map(|log| IZoneIssuerActions::DistributionApplied::decode_log(log).ok())
        .any(|event| event.rate == U256::from(MERGER_PRICE))
        && alter::<IZoneIssuerActions::DistributionApplied>(logs, |event| {
            event.supplyAtRecord -= U256::ONE;
        })
        && alter::<IZoneOutbox::WithdrawalRequested>(logs, |payout| payout.amount -= 1)
}

/// Applies `change` to the last event of type `E` in `logs`. Returns `false` if there is none.
fn alter<E: SolEvent>(logs: &mut [Log], change: impl FnOnce(&mut E)) -> bool {
    for log in logs.iter_mut().rev() {
        if let Ok(mut event) = E::decode_log(log) {
            change(&mut event.data);
            log.data = event.encode_log_data();
            return true;
        }
    }
    false
}
