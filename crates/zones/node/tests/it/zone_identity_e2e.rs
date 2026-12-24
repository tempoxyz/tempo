//! ZoneIdentity policy across the T14 to T15 transition and through settlement on a local L1.

use alloy::network::{
    Ethereum, EthereumWallet, NetworkTransactionBuilder as _, TransactionBuilder as _,
};
use alloy_consensus::BlockHeader as _;
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_provider::{DynProvider, PendingTransactionBuilder, Provider, ProviderBuilder};
use alloy_rpc_types_eth::{Log, TransactionRequest};
use alloy_sol_types::{SolCall, SolError, SolEvent, SolInterface};
use eyre::OptionExt;
use futures::{SinkExt as _, StreamExt as _};
use tempo_chainspec::{
    hardfork::TempoHardfork,
    spec::{TEMPO_T0_BASE_FEE, TempoHardforks},
};
use tempo_contracts::{
    precompiles::ITIP20,
    zones::{
        IZoneIdentity, IZoneOutbox, Unauthorized, ZONE_IDENTITY_ADDRESS, ZONE_OUTBOX_ADDRESS,
        ZoneIdentityError, ZonePortal,
    },
};
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::transaction::calc_gas_balance_spending;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};
use zone_chainspec::{ZoneChainSpec, test_utils::set_tempo_fork};

use crate::utils::{
    DEFAULT_TIMEOUT, L1_TIMEOUT, L1Fixture, L1TestNode, WITHDRAWAL_TX_GAS, ZoneAccount, ZoneLaunch,
    ZoneTestNode, build_auth_token, now_secs, signer_at, spawn_sequencer,
    start_local_zone_with_fixture_and_withdrawal_batch_interval, start_redacted_rpc_url,
};

/// A WebSocket connection to the redacted RPC.
type RedactedWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// pathUSD used to fund an account for fees and transfers.
const FUNDING: u128 = 100_000_000;

/// A zone account with a provider that signs as it.
struct Party {
    address: Address,
    provider: DynProvider,
}

impl Party {
    fn new(zone: &ZoneTestNode, index: u32) -> Self {
        let signer = signer_at(index);
        Self {
            address: signer.address(),
            provider: ProviderBuilder::new()
                .wallet(signer)
                .connect_http(zone.http_url().clone())
                .erased(),
        }
    }

    fn identity(&self) -> IZoneIdentity::IZoneIdentityInstance<DynProvider> {
        IZoneIdentity::new(ZONE_IDENTITY_ADDRESS, self.provider.clone())
    }

    /// Sends `call` to `to`. New ZoneIdentity storage slots cost far more than a TIP-20 transfer's
    /// usual limit, so every transaction gets the withdrawal limit.
    async fn send(
        &self,
        to: Address,
        call: impl SolCall,
    ) -> eyre::Result<PendingTransactionBuilder<Ethereum>> {
        let request = TransactionRequest::default()
            .to(to)
            .input(Bytes::from(call.abi_encode()).into())
            .gas_limit(WITHDRAWAL_TX_GAS)
            .gas_price(u128::from(TEMPO_T0_BASE_FEE));
        Ok(self.provider.send_transaction(request).await?)
    }

    /// Waits for the live zone to mine the call and returns the pathUSD spent on gas.
    async fn execute(&self, to: Address, call: impl SolCall) -> eyre::Result<U256> {
        let receipt = self
            .send(to, call)
            .await?
            .with_timeout(Some(L1_TIMEOUT))
            .get_receipt()
            .await?;
        eyre::ensure!(
            receipt.status(),
            "zone call to {to} reverted: {:?}",
            receipt.transaction_hash
        );
        Ok(calc_gas_balance_spending(
            receipt.gas_used,
            receipt.effective_gas_price,
        ))
    }

    async fn transfer(
        &self,
        to: Address,
        amount: u64,
    ) -> eyre::Result<PendingTransactionBuilder<Ethereum>> {
        self.send(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to,
                amount: U256::from(amount),
            },
        )
        .await
    }
}

/// Produces one zone block holding `pending` and returns each transaction's status.
async fn mine(
    fixture: &mut L1Fixture,
    zone: &ZoneTestNode,
    pending: Vec<PendingTransactionBuilder<Ethereum>>,
) -> eyre::Result<Vec<bool>> {
    fixture.inject_empty_block(zone.deposit_queue());
    let mut statuses = Vec::with_capacity(pending.len());
    for tx in pending {
        statuses.push(tx.get_receipt().await?.status());
    }
    Ok(statuses)
}

/// Revert data of an `eth_call` from `from`, or `None` when it succeeds.
async fn revert_of(
    zone: &ZoneTestNode,
    from: Address,
    to: Address,
    call: impl SolCall,
) -> eyre::Result<Option<Bytes>> {
    let request = TransactionRequest::default()
        .from(from)
        .to(to)
        .input(Bytes::from(call.abi_encode()).into());
    match zone.provider().call(request.into()).await {
        Ok(_) => Ok(None),
        Err(error) => Ok(Some(
            error
                .as_error_resp()
                .and_then(|response| response.as_revert_data())
                .ok_or_eyre("call failed without revert data")?,
        )),
    }
}

fn forbids(from: Address, to: Address) -> Bytes {
    ZoneIdentityError::org_policy_forbids(PATH_USD_ADDRESS, from, to)
        .abi_encode()
        .into()
}

/// Asserts a pathUSD transfer from `from` to `to` succeeds, or reverts with `OrgPolicyForbids`.
async fn assert_transfer(
    zone: &ZoneTestNode,
    from: Address,
    to: Address,
    allowed: bool,
) -> eyre::Result<()> {
    let call = ITIP20::transferCall {
        to,
        amount: U256::ONE,
    };
    assert_eq!(
        revert_of(zone, from, PATH_USD_ADDRESS, call).await?,
        (!allowed).then(|| forbids(from, to)),
        "transfer {from} -> {to}"
    );
    Ok(())
}

/// Asserts a transfer reverts with `Unauthorized`, as every transfer does while the portal does
/// not enforce ZoneIdentity.
async fn assert_transfers_disabled(
    zone: &ZoneTestNode,
    from: Address,
    to: Address,
) -> eyre::Result<()> {
    let call = ITIP20::transferCall {
        to,
        amount: U256::ONE,
    };
    assert_eq!(
        revert_of(zone, from, PATH_USD_ADDRESS, call).await?,
        Some(Unauthorized {}.abi_encode().into()),
        "transfer {from} -> {to}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_t14_to_t15_zone_identity_orgs() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // A zone block takes the later of its L1 header's timestamp and the wall clock, so an L1 header
    // stamped at activation moves the zone to T15 without waiting for the wall clock.
    let activation = now_secs() + 3600;
    let mut genesis = zone_chainspec::genesis_template()?;
    set_tempo_fork(&mut genesis, TempoHardfork::T15, activation);
    genesis.config.chain_id = zone_primitives::constants::zone_chain_id(1_337, 1515)?;
    let spec = ZoneChainSpec::from_genesis(genesis.clone())?;
    assert_eq!(spec.tempo_hardfork_at(activation - 1), TempoHardfork::T14);
    assert_eq!(spec.tempo_hardfork_at(activation), TempoHardfork::T15);

    let (zone, mut fixture) =
        start_local_zone_with_fixture_and_withdrawal_batch_interval(1515, 4, 1, genesis).await?;
    let registrar = Party::new(&zone, 160);
    let admin_a = Party::new(&zone, 161);
    let admin_b = Party::new(&zone, 162);
    let alice = Party::new(&zone, 163);
    let bob = Party::new(&zone, 164);
    let carol = Party::new(&zone, 165);
    let dave = Party::new(&zone, 166);
    // L1-only endpoints: the depositor Tempo approves for org A, and an off-ramp.
    let bridge = signer_at(167).address();
    let offramp = signer_at(168).address();
    let stranger = signer_at(169).address();
    fixture.seed_no_commitment(ZONE_IDENTITY_ADDRESS);

    // T14: no ZoneIdentity, and deposits from any sender are credited.
    let parties = [&registrar, &admin_a, &admin_b, &alice, &bob, &carol, &dave];
    let t14 = fixture.next_block_at(now_secs());
    fixture.enqueue(
        &t14,
        zone.deposit_queue(),
        parties
            .iter()
            .map(|party| {
                L1Fixture::make_deposit_for_block(
                    PATH_USD_ADDRESS,
                    stranger,
                    party.address,
                    FUNDING,
                )
            })
            .collect(),
    );
    zone.wait_for_block_number(1, DEFAULT_TIMEOUT).await?;
    for party in parties {
        assert_eq!(
            zone.balance_of(PATH_USD_ADDRESS, party.address).await?,
            U256::from(FUNDING)
        );
    }
    let block_timestamp = async |number: u64| -> eyre::Result<u64> {
        Ok(zone
            .provider()
            .get_block_by_number(number.into())
            .await?
            .ok_or_eyre("zone block")?
            .header
            .timestamp())
    };
    assert!(
        block_timestamp(1).await? < activation,
        "block 1 must run T14"
    );
    let can_read_request = TransactionRequest::default()
        .to(ZONE_IDENTITY_ADDRESS)
        .input(
            Bytes::from(
                IZoneIdentity::canReadCall {
                    account: alice.address,
                }
                .abi_encode(),
            )
            .into(),
        );
    let before = zone
        .provider()
        .call(can_read_request.clone().into())
        .await?;
    assert!(before.is_empty(), "ZoneIdentity must not exist before T15");

    let chain_id = zone.provider().get_chain_id().await?;
    let config = zone_node::rpc::RedactedRpcConfig {
        listen_addr: ([127, 0, 0, 1], 0).into(),
        zone_id: 0,
        chain_id,
        max_auth_token_validity: zone_node::rpc::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
        max_response_size: 16 * 1024 * 1024,
        zone_portal: Address::ZERO,
    };
    let redacted = start_redacted_rpc_url(&zone, config).await?;
    let rpc = async |index: u32, method: &str, params: serde_json::Value| {
        let token = build_auth_token(&signer_at(index), 0, chain_id);
        eyre::Ok(
            reqwest::Client::new()
                .post(redacted.as_str())
                .header("x-authorization-token", token)
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": params,
                    "id": 1
                }))
                .send()
                .await?
                .json::<serde_json::Value>()
                .await?,
        )
    };
    let signed_by_alice = async || {
        let transfer = ITIP20::transferCall {
            to: carol.address,
            amount: U256::ONE,
        };
        let envelope = TransactionRequest::default()
            .to(PATH_USD_ADDRESS)
            .input(Bytes::from(transfer.abi_encode()).into())
            .nonce(
                alice
                    .provider
                    .get_transaction_count(alice.address)
                    .pending()
                    .await?,
            )
            .gas_limit(WITHDRAWAL_TX_GAS)
            .gas_price(u128::from(TEMPO_T0_BASE_FEE))
            .with_chain_id(chain_id)
            .build(&EthereumWallet::from(signer_at(163)))
            .await?;
        eyre::Ok((*envelope.tx_hash(), Bytes::from(envelope.encoded_2718())))
    };
    let assert_submit_rejected = async |index: u32, raw: &Bytes| {
        for method in ["eth_sendRawTransaction", "eth_sendRawTransactionSync"] {
            let body = rpc(index, method, serde_json::json!([raw])).await?;
            assert_eq!(body["error"]["code"], -32003, "{method} as {index}: {body}");
            assert_eq!(
                body["error"]["message"], "Transaction rejected",
                "{method} as {index}: {body}"
            );
        }
        eyre::Ok(())
    };
    // Before T15 nobody but the sender may submit.
    assert_submit_rejected(170, &signed_by_alice().await?.1).await?;

    // Approve the outbox while transfers need no edge, for the withdrawals below.
    let approve = alice
        .send(
            PATH_USD_ADDRESS,
            ITIP20::approveCall {
                spender: ZONE_OUTBOX_ADDRESS,
                amount: U256::MAX,
            },
        )
        .await?;

    // Dave, who joins no org, may spend Alice's pathUSD: transferFrom is checked from the owner.
    let approve_dave = alice
        .send(
            PATH_USD_ADDRESS,
            ITIP20::approveCall {
                spender: dave.address,
                amount: U256::MAX,
            },
        )
        .await?;

    // T15: the predeploy answers; Alice is in no org, so nobody else reads her.
    let t15 = fixture.next_block_at(activation);
    fixture.enqueue(&t15, zone.deposit_queue(), vec![]);
    zone.wait_for_block_number(2, DEFAULT_TIMEOUT).await?;
    assert!(approve.get_receipt().await?.status());
    assert!(approve_dave.get_receipt().await?.status());
    assert!(
        block_timestamp(2).await? >= activation,
        "block 2 must run T15"
    );
    let after = zone.provider().call(can_read_request.into()).await?;
    assert!(!IZoneIdentity::canReadCall::abi_decode_returns(&after)?);

    // The portal admin sets the registrar on Tempo; enforcement stays off for now.
    fixture.seed_identity_config(registrar.address, false);
    for recipient in [
        alice.address,
        bob.address,
        carol.address,
        dave.address,
        offramp,
    ] {
        fixture.seed_transfer_recipient(recipient)?;
    }

    // Orgs A and B. The depositor and the off-ramp are Tempo addresses, so they join no org.
    let (org_a, org_b) = (1, 2);
    let org_admins = [(org_a, admin_a.address), (org_b, admin_b.address)];
    for (_, admin) in org_admins {
        let pending = registrar
            .send(
                ZONE_IDENTITY_ADDRESS,
                IZoneIdentity::createOrgCall { admin },
            )
            .await?;
        assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    }
    for (org, admin) in [(org_a, &admin_a), (org_b, &admin_b)] {
        assert_eq!(admin.identity().orgAdmin(org).call().await?, admin.address);
    }
    // Only the registrar creates orgs.
    let create = IZoneIdentity::createOrgCall {
        admin: alice.address,
    };
    assert_eq!(
        revert_of(&zone, alice.address, ZONE_IDENTITY_ADDRESS, create).await?,
        Some(ZoneIdentityError::unauthorized().abi_encode().into())
    );

    // Members, added in one batch per org by its admin.
    let members = [
        (&admin_a, org_a, vec![alice.address, bob.address]),
        (&admin_b, org_b, vec![carol.address]),
    ];
    for (admin, org, accounts) in members {
        let call = IZoneIdentity::addMembersCall {
            orgId: org,
            accounts,
        };
        let pending = admin.send(ZONE_IDENTITY_ADDRESS, call).await?;
        assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    }
    assert_eq!(alice.identity().orgOf(alice.address).call().await?, org_a);
    // Membership is private to the account and its org's admin and readers.
    let org_of = IZoneIdentity::orgOfCall {
        account: alice.address,
    };
    assert_eq!(
        revert_of(&zone, dave.address, ZONE_IDENTITY_ADDRESS, org_of).await?,
        Some(ZoneIdentityError::unauthorized().abi_encode().into())
    );

    // Edges: A internally, and A offers B transfers, which B has not accepted yet. A's admin sets
    // both halves of A's edge to itself in one call.
    let usd = vec![PATH_USD_ADDRESS];
    let set_edge = |from, to| IZoneIdentity::setEdgeCall {
        fromOrg: from,
        toOrg: to,
        tokens: usd.clone(),
        allowed: true,
    };
    // Tempo targets, set by A's admin alone: deposits from the approved depositor and
    // withdrawals to the off-ramp.
    let set_target = |target, deposit_from, withdraw_to| IZoneIdentity::setL1TargetCall {
        orgId: org_a,
        target,
        tokens: usd.clone(),
        depositFrom: deposit_from,
        withdrawTo: withdraw_to,
    };
    for (from, to) in [(org_a, org_a), (org_a, org_b)] {
        let pending = admin_a
            .send(ZONE_IDENTITY_ADDRESS, set_edge(from, to))
            .await?;
        assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    }
    for (target, deposit_from, withdraw_to) in [(bridge, true, false), (offramp, false, true)] {
        let pending = admin_a
            .send(
                ZONE_IDENTITY_ADDRESS,
                set_target(target, deposit_from, withdraw_to),
            )
            .await?;
        assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    }
    let edge = async |from, to| {
        admin_a
            .identity()
            .edge(from, to, PATH_USD_ADDRESS)
            .call()
            .await
    };
    assert!(edge(org_a, org_a).await?);
    assert!(!edge(org_a, org_b).await?);

    // Until the portal enforces ZoneIdentity, no transfer is admitted, even along an open edge.
    assert_transfers_disabled(&zone, alice.address, alice.address).await?;
    assert_transfers_disabled(&zone, alice.address, carol.address).await?;

    fixture.seed_identity_config(registrar.address, true);

    // Inside an org transfers pass; A to B waits for B's half; B to A has no edge, and org 0 has
    // none.
    let to_bob = alice.transfer(bob.address, 1_000).await?;
    let to_carol = alice.transfer(carol.address, 1_000).await?;
    assert_eq!(
        mine(&mut fixture, &zone, vec![to_bob, to_carol]).await?,
        [true, false]
    );
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, carol.address).await?,
        U256::from(FUNDING)
    );
    assert_transfer(&zone, alice.address, carol.address, false).await?;
    let accept = admin_b
        .send(ZONE_IDENTITY_ADDRESS, set_edge(org_a, org_b))
        .await?;
    assert_eq!(mine(&mut fixture, &zone, vec![accept]).await?, [true]);
    let to_carol = alice.transfer(carol.address, 1_000).await?;
    let before_reader_tx = *to_carol.tx_hash();
    assert_eq!(mine(&mut fixture, &zone, vec![to_carol]).await?, [true]);
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, carol.address).await?,
        U256::from(FUNDING + 1_000)
    );
    assert_transfer(&zone, carol.address, alice.address, false).await?;
    assert_transfer(&zone, dave.address, alice.address, false).await?;
    assert_transfer(&zone, alice.address, dave.address, false).await?;
    let transfer_from = |to| ITIP20::transferFromCall {
        from: alice.address,
        to,
        amount: U256::ONE,
    };
    assert_eq!(
        revert_of(
            &zone,
            dave.address,
            PATH_USD_ADDRESS,
            transfer_from(bob.address)
        )
        .await?,
        None
    );
    assert_eq!(
        revert_of(
            &zone,
            dave.address,
            PATH_USD_ADDRESS,
            transfer_from(dave.address)
        )
        .await?,
        Some(forbids(alice.address, dave.address))
    );
    // The off-ramp is a Tempo target only, so a Zone transfer to it is refused.
    assert_transfer(&zone, alice.address, offramp, false).await?;

    // Deposits: the approved depositor reaches A; any other sender bounces.
    let alice_before = zone.balance_of(PATH_USD_ADDRESS, alice.address).await?;
    let bob_before = zone.balance_of(PATH_USD_ADDRESS, bob.address).await?;
    let deposits = fixture.next_block();
    fixture.enqueue(
        &deposits,
        zone.deposit_queue(),
        vec![
            L1Fixture::make_deposit_for_block(PATH_USD_ADDRESS, bridge, alice.address, 700),
            L1Fixture::make_deposit_for_block(PATH_USD_ADDRESS, stranger, bob.address, 500),
        ],
    );
    zone.wait_for_balance(
        PATH_USD_ADDRESS,
        alice.address,
        alice_before + U256::from(700),
        DEFAULT_TIMEOUT,
    )
    .await?;
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, bob.address).await?,
        bob_before
    );

    // Withdrawals: A reaches the off-ramp but not an address in no org.
    let withdraw = |to: Address| IZoneOutbox::requestWithdrawal_0Call {
        token: PATH_USD_ADDRESS,
        to,
        amount: 100,
        memo: B256::ZERO,
        gasLimit: 0,
        zoneFallbackRecipient: alice.address,
        data: Bytes::new(),
        revealTo: Bytes::new(),
    };
    assert_eq!(
        revert_of(
            &zone,
            alice.address,
            ZONE_OUTBOX_ADDRESS,
            withdraw(dave.address)
        )
        .await?,
        Some(forbids(alice.address, dave.address))
    );
    let pending = alice.send(ZONE_OUTBOX_ADDRESS, withdraw(offramp)).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);

    // Org 0 has no edges: A's admin can't open one toward Dave, who is in no org, in either
    // direction.
    for (from, to) in [(org_a, 0), (0, org_a)] {
        let open = admin_a
            .send(ZONE_IDENTITY_ADDRESS, set_edge(from, to))
            .await?;
        assert_eq!(mine(&mut fixture, &zone, vec![open]).await?, [false]);
    }
    assert_transfer(&zone, alice.address, dave.address, false).await?;
    assert_transfer(&zone, dave.address, alice.address, false).await?;

    // Org A's admin and reader read A's members; other admins and outsiders read no one else.
    let auditor = Party::new(&zone, 170);
    fixture.seed_no_commitment(auditor.address);
    let before_reader = format!("{:#x}", zone.provider().get_block_number().await?);
    let add_reader = IZoneIdentity::setReaderCall {
        orgId: org_a,
        readers: vec![auditor.address],
        allowed: true,
    };
    let pending = admin_a.send(ZONE_IDENTITY_ADDRESS, add_reader).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    let reads = [
        (&admin_a, alice.address, true),
        (&auditor, alice.address, true),
        (&admin_b, alice.address, false),
        (&dave, alice.address, false),
        (&admin_a, dave.address, false),
    ];
    for (reader, account, allowed) in reads {
        let balance_of = ITIP20::balanceOfCall { account };
        let revert = revert_of(&zone, reader.address, PATH_USD_ADDRESS, balance_of).await?;
        assert_eq!(
            revert.is_none(),
            allowed,
            "{} reads {account}",
            reader.address
        );
        assert_eq!(reader.identity().canRead(account).call().await?, allowed);
    }

    let read = async |index: u32, method: &str, account: Address, block: &str| {
        let body = rpc(index, method, serde_json::json!([account, block])).await?;
        eyre::Ok(serde_json::from_value::<U256>(body["result"].clone())?)
    };
    // Signers: 163 Alice herself, 161 org A's admin, 170 its reader, 162 org B's admin.
    for method in ["eth_getBalance", "eth_getTransactionCount"] {
        let own = read(163, method, alice.address, "latest").await?;
        assert_ne!(own, U256::ZERO, "{method}");
        for (index, account, expected) in [
            (161, alice.address, own),
            (170, alice.address, own),
            (162, alice.address, U256::ZERO),
            (161, dave.address, U256::ZERO),
        ] {
            assert_eq!(
                read(index, method, account, "latest").await?,
                expected,
                "{method} of {account} as signer {index}"
            );
        }
    }
    // Readers also see Alice's pool transactions.
    let pooled = alice.transfer(carol.address, 1).await?;
    let pooled_tx = *pooled.tx_hash();
    let nonce = read(163, "eth_getTransactionCount", alice.address, "pending").await?;
    assert_eq!(
        nonce,
        read(163, "eth_getTransactionCount", alice.address, "latest").await? + U256::ONE
    );
    for (index, expected) in [(161, nonce), (170, nonce), (162, U256::ZERO)] {
        assert_eq!(
            read(index, "eth_getTransactionCount", alice.address, "pending").await?,
            expected
        );
    }
    assert_eq!(mine(&mut fixture, &zone, vec![pooled]).await?, [true]);
    let assert_history = async |block: &str, reader_reads: bool| {
        let own = read(163, "eth_getBalance", alice.address, block).await?;
        assert_ne!(own, U256::ZERO);
        assert_eq!(
            read(161, "eth_getBalance", alice.address, block).await?,
            own
        );
        assert_eq!(
            read(170, "eth_getBalance", alice.address, block).await?,
            if reader_reads { own } else { U256::ZERO }
        );
        eyre::Ok(())
    };
    // A reader reads all of Alice's history, including from before it was named.
    assert_history(&before_reader, true).await?;
    let assert_tx = async |hash: B256, index: u32, readable: bool| {
        for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt"] {
            let body = rpc(index, method, serde_json::json!([hash])).await?;
            assert_eq!(
                !body["result"].is_null(),
                readable,
                "{method} of {hash} as signer {index}: {body}"
            );
        }
        // The block lists the transaction exactly when its sender's data is readable.
        let receipt = rpc(163, "eth_getTransactionReceipt", serde_json::json!([hash])).await?;
        let block_hash = &receipt["result"]["blockHash"];
        for full in [false, true] {
            let body = rpc(
                index,
                "eth_getBlockByHash",
                serde_json::json!([block_hash, full]),
            )
            .await?;
            let view: zone_rpc::block_view::RpcBlock =
                serde_json::from_value(body["result"].clone())?;
            assert_eq!(
                view.transactions.hashes().any(|listed| listed == hash),
                readable,
                "block of {hash} as signer {index}, full={full}: {body}"
            );
        }
        eyre::Ok(())
    };
    for (index, readable) in [(163, true), (161, true), (170, true), (162, false)] {
        assert_tx(before_reader_tx, index, readable).await?;
    }
    let new_filter = serde_json::json!({
        "address": PATH_USD_ADDRESS,
        "topics": [ITIP20::Transfer::SIGNATURE_HASH, alice.address.into_word()],
    });
    let mut alice_filter = new_filter.clone();
    alice_filter["fromBlock"] = "0x0".into();
    let alice_logs = async |index: u32| {
        let body = rpc(index, "eth_getLogs", serde_json::json!([alice_filter])).await?;
        eyre::Ok(serde_json::from_value::<Vec<Log>>(body["result"].clone())?)
    };
    let own_logs = alice_logs(163).await?;
    assert!(
        own_logs
            .iter()
            .any(|log| log.transaction_hash == Some(before_reader_tx))
    );
    assert_eq!(alice_logs(161).await?, own_logs);
    assert_eq!(alice_logs(170).await?, own_logs);
    assert_eq!(alice_logs(162).await?, []);
    // A's admin and reader also see A's `ZoneIdentity` events; B's admin does not.
    let org_events = async |index: u32, topics: &serde_json::Value| {
        let filter = serde_json::json!({
            "address": ZONE_IDENTITY_ADDRESS,
            "fromBlock": "0x0",
            "topics": topics,
        });
        let body = rpc(index, "eth_getLogs", serde_json::json!([filter])).await?;
        eyre::Ok(
            serde_json::from_value::<Vec<Log>>(body["result"].clone())?
                .into_iter()
                .map(|log| log.topics().to_vec())
                .collect::<Vec<_>>(),
        )
    };
    let org_a_topic = B256::from(U256::from(org_a));
    let readers_of_a =
        serde_json::json!([IZoneIdentity::ReaderUpdated::SIGNATURE_HASH, org_a_topic]);
    let members_of_a = serde_json::json!([
        IZoneIdentity::MemberAdded::SIGNATURE_HASH,
        null,
        org_a_topic
    ]);
    let auditor_updated = vec![
        IZoneIdentity::ReaderUpdated::SIGNATURE_HASH,
        org_a_topic,
        auditor.address.into_word(),
    ];
    let member_added = |account: Address| {
        vec![
            IZoneIdentity::MemberAdded::SIGNATURE_HASH,
            account.into_word(),
            org_a_topic,
        ]
    };
    for index in [161, 170] {
        assert_eq!(
            org_events(index, &readers_of_a).await?,
            std::slice::from_ref(&auditor_updated)
        );
        assert_eq!(
            org_events(index, &members_of_a).await?,
            [member_added(alice.address), member_added(bob.address)]
        );
    }
    for topics in [&readers_of_a, &members_of_a] {
        assert!(org_events(162, topics).await?.is_empty());
    }
    let filter_id =
        rpc(170, "eth_newFilter", serde_json::json!([new_filter])).await?["result"].clone();
    let filter_changes = async || {
        let body = rpc(170, "eth_getFilterChanges", serde_json::json!([filter_id])).await?;
        let mut hashes = serde_json::from_value::<Vec<Log>>(body["result"].clone())?
            .into_iter()
            .filter_map(|log| log.transaction_hash)
            .collect::<Vec<_>>();
        hashes.dedup();
        eyre::Ok(hashes)
    };
    // The first poll covers the install block.
    assert_eq!(filter_changes().await?, [pooled_tx]);
    let ws_url = {
        let mut url = redacted.clone();
        url.set_scheme("ws")
            .map_err(|_| eyre::eyre!("failed to derive websocket URL"))?;
        url
    };
    let connect_ws = async || {
        let mut request = ws_url.as_str().into_client_request()?;
        request.headers_mut().insert(
            "x-authorization-token",
            build_auth_token(&signer_at(170), 0, chain_id).parse()?,
        );
        eyre::Ok(tokio_tungstenite::connect_async(request).await?.0)
    };
    let subscribe = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "eth_subscribe",
        "params": ["logs", new_filter],
        "id": 1
    })
    .to_string();
    let next_ws_message = async |ws: &mut RedactedWs| {
        tokio::time::timeout(DEFAULT_TIMEOUT, ws.next())
            .await
            .map_err(|_| eyre::eyre!("timed out waiting for websocket message"))
    };
    let mut reader_ws = connect_ws().await?;
    reader_ws
        .send(Message::Text(subscribe.clone().into()))
        .await?;
    let Some(Ok(Message::Text(response))) = next_ws_message(&mut reader_ws).await? else {
        eyre::bail!("expected a subscription response");
    };
    let response = serde_json::from_str::<serde_json::Value>(&response)?;
    assert!(response["result"].is_string(), "{response}");
    let mut heads_ws = connect_ws().await?;
    let subscribe_heads = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "eth_subscribe",
        "params": ["newHeads"],
        "id": 1
    });
    heads_ws
        .send(Message::Text(subscribe_heads.to_string().into()))
        .await?;
    let Some(Ok(Message::Text(response))) = next_ws_message(&mut heads_ws).await? else {
        eyre::bail!("expected a subscription response");
    };
    let response = serde_json::from_str::<serde_json::Value>(&response)?;
    assert!(response["result"].is_string(), "{response}");
    // Whether `newHeads` lists `hash` in its block.
    let head_lists = async |ws: &mut RedactedWs, hash: B256| {
        let receipt = rpc(163, "eth_getTransactionReceipt", serde_json::json!([hash])).await?;
        loop {
            let Some(Ok(Message::Text(head))) = next_ws_message(ws).await? else {
                eyre::bail!("expected a newHeads notification");
            };
            let head = serde_json::from_str::<serde_json::Value>(&head)?["params"]["result"].take();
            if head["hash"] == receipt["result"]["blockHash"] {
                let listed = serde_json::from_value::<Vec<B256>>(head["transactions"].clone())?;
                return eyre::Ok(listed.contains(&hash));
            }
        }
    };
    let to_carol = alice.transfer(carol.address, 1).await?;
    let polled_tx = *to_carol.tx_hash();
    assert_eq!(mine(&mut fixture, &zone, vec![to_carol]).await?, [true]);
    assert!(head_lists(&mut heads_ws, polled_tx).await?);
    assert_eq!(filter_changes().await?, [polled_tx]);
    let Some(Ok(Message::Text(notification))) = next_ws_message(&mut reader_ws).await? else {
        eyre::bail!("expected a log notification");
    };
    let notification = serde_json::from_str::<serde_json::Value>(&notification)?;
    assert_eq!(
        notification["params"]["result"]["transactionHash"],
        serde_json::json!(polled_tx),
        "{notification}"
    );
    let balance_of_alice = ITIP20::balanceOfCall {
        account: alice.address,
    };
    let unauthorized = Bytes::from(ZoneIdentityError::unauthorized().abi_encode()).to_string();
    let balance = (PATH_USD_ADDRESS, Bytes::from(balance_of_alice.abi_encode()));
    let can_read = (
        ZONE_IDENTITY_ADDRESS,
        Bytes::from(
            IZoneIdentity::canReadCall {
                account: alice.address,
            }
            .abi_encode(),
        ),
    );
    let assert_call = async |method: &str,
                             index: u32,
                             block: &str,
                             (to, input): &(Address, Bytes),
                             allowed: bool| {
        let call = serde_json::json!({
            "from": signer_at(index).address(),
            "to": to,
            "input": input,
        });
        let body = rpc(index, method, serde_json::json!([call, block])).await?;
        if allowed {
            assert!(
                body.get("error").is_none(),
                "{method} as signer {index} at {block}: {body}"
            );
        } else {
            assert_eq!(
                body["error"]["data"].as_str(),
                Some(unauthorized.as_str()),
                "{method} as signer {index} at {block}: {body}"
            );
        }
        eyre::Ok(())
    };
    // An allowance names two parties; a reader of either reads it, at any block.
    let allowance = (
        PATH_USD_ADDRESS,
        Bytes::from(
            ITIP20::allowanceCall {
                owner: dave.address,
                spender: alice.address,
            }
            .abi_encode(),
        ),
    );
    assert_call("eth_call", 170, &before_reader, &balance, true).await?;
    for method in ["eth_call", "eth_estimateGas"] {
        assert_call(method, 170, &before_reader, &allowance, true).await?;
        assert_call(method, 170, "latest", &allowance, true).await?;
        assert_call(method, 162, &before_reader, &allowance, false).await?;
    }

    // A reader or org admin simulates as a member it can read, at latest/pending only.
    let transfer_to_carol = (
        PATH_USD_ADDRESS,
        Bytes::from(
            ITIP20::transferCall {
                to: carol.address,
                amount: U256::from(1),
            }
            .abi_encode(),
        ),
    );
    let withdraw_to_offramp = (
        ZONE_OUTBOX_ADDRESS,
        Bytes::from(withdraw(offramp).abi_encode()),
    );
    let pending_withdrawals = (
        ZONE_OUTBOX_ADDRESS,
        Bytes::from(IZoneOutbox::getPendingWithdrawalsCall {}.abi_encode()),
    );
    let simulate_as =
        async |method: &str, index: u32, from: Address, (to, input): &(Address, Bytes)| {
            let call = serde_json::json!({ "from": from, "to": to, "input": input });
            rpc(index, method, serde_json::json!([call, "latest"])).await
        };
    for method in ["eth_call", "eth_estimateGas"] {
        for call in [&balance, &transfer_to_carol, &withdraw_to_offramp] {
            for (index, code) in [(170, None), (161, None), (162, Some(-32004))] {
                let body = simulate_as(method, index, alice.address, call).await?;
                assert_eq!(
                    body["error"]["code"].as_i64(),
                    code,
                    "{method} as Alice by signer {index}: {body}"
                );
            }
        }
        // ZoneIdentity stays bound to the authenticated caller.
        let body = simulate_as(method, 170, alice.address, &can_read).await?;
        assert_eq!(
            body["error"]["code"].as_i64(),
            Some(-32004),
            "{method} ZoneIdentity as Alice: {body}"
        );
        // System-only outbox views revert inside the precompile without RPC selector matching.
        let only_sequencer = Bytes::from(IZoneOutbox::OnlySequencer::SELECTOR).to_string();
        let body = simulate_as(method, 170, alice.address, &pending_withdrawals).await?;
        assert_eq!(
            body["error"]["data"].as_str(),
            Some(only_sequencer.as_str()),
            "{method} system-only outbox view as Alice: {body}"
        );
        // A real feePayerSignature on a delegated simulation is rejected with -32004.
        let sponsored = serde_json::json!({
            "from": alice.address,
            "to": withdraw_to_offramp.0,
            "input": withdraw_to_offramp.1,
            "feePayerSignature": { "r": "0x1", "s": "0x1", "v": "0x1b" },
        });
        let body = rpc(170, method, serde_json::json!([sponsored, "latest"])).await?;
        assert_eq!(
            body["error"]["code"].as_i64(),
            Some(-32004),
            "{method} sponsored delegated simulation as Alice: {body}"
        );
        // Delegated simulations allow pending and reject earlier blocks with -32602.
        let delegated_balance = serde_json::json!({
            "from": alice.address,
            "to": balance.0,
            "input": balance.1,
        });
        let pending_body = rpc(
            170,
            method,
            serde_json::json!([delegated_balance, "pending"]),
        )
        .await?;
        assert!(
            pending_body.get("error").is_none(),
            "{method} pending delegated simulation as Alice: {pending_body}"
        );
        let historical_body = rpc(
            170,
            method,
            serde_json::json!([delegated_balance, &before_reader]),
        )
        .await?;
        assert_eq!(
            historical_body["error"]["code"].as_i64(),
            Some(-32602),
            "{method} historical delegated simulation as Alice: {historical_body}"
        );
        // Unauthorized callers still get -32004 Account mismatch at historical blocks.
        let unauth_historical = rpc(
            162,
            method,
            serde_json::json!([delegated_balance, &before_reader]),
        )
        .await?;
        assert_eq!(
            unauth_historical["error"]["code"].as_i64(),
            Some(-32004),
            "{method} unauthorized historical simulation as Alice: {unauth_historical}"
        );
    }
    // eth_fillTransaction uses the same delegated simulation policy as eth_estimateGas.
    for call in [&transfer_to_carol, &withdraw_to_offramp] {
        for (index, code) in [(170, None), (161, None), (162, Some(-32004))] {
            let body = rpc(
                index,
                "eth_fillTransaction",
                serde_json::json!([{ "from": alice.address, "to": call.0, "input": call.1 }]),
            )
            .await?;
            assert_eq!(
                body["error"]["code"].as_i64(),
                code,
                "eth_fillTransaction as Alice by signer {index}: {body}"
            );
        }
    }
    let fill_identity = rpc(
        170,
        "eth_fillTransaction",
        serde_json::json!([{ "from": alice.address, "to": can_read.0, "input": can_read.1 }]),
    )
    .await?;
    assert_eq!(fill_identity["error"]["code"].as_i64(), Some(-32004));
    let fill_sponsored = rpc(
        170,
        "eth_fillTransaction",
        serde_json::json!([{
            "from": alice.address,
            "to": withdraw_to_offramp.0,
            "input": withdraw_to_offramp.1,
            "feePayerSignature": { "r": "0x1", "s": "0x1", "v": "0x1b" },
        }]),
    )
    .await?;
    assert_eq!(fill_sponsored["error"]["code"].as_i64(), Some(-32004));

    // Simulating as Bob, admin of org C, never grants transitive read access to org C's members.
    let erin = Party::new(&zone, 171);
    fixture.seed_no_commitment(erin.address);
    let create = IZoneIdentity::createOrgCall { admin: bob.address };
    let pending = registrar.send(ZONE_IDENTITY_ADDRESS, create).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    let org_c = org_b + 1;
    let add_erin = IZoneIdentity::addMembersCall {
        orgId: org_c,
        accounts: vec![erin.address],
    };
    let pending = bob.send(ZONE_IDENTITY_ADDRESS, add_erin).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    let balance_of = |account| {
        let call = ITIP20::balanceOfCall { account };
        (PATH_USD_ADDRESS, Bytes::from(call.abi_encode()))
    };
    let balance_of_bob = balance_of(bob.address);
    let balance_of_erin = balance_of(erin.address);
    let policy_of_c = (
        ZONE_IDENTITY_ADDRESS,
        Bytes::from(
            IZoneIdentity::l1PolicyCall {
                orgId: org_c,
                token: PATH_USD_ADDRESS,
            }
            .abi_encode(),
        ),
    );
    for method in ["eth_call", "eth_estimateGas"] {
        // Bob directly reads Erin, and reader 170 reads Bob's own balance via delegated from.
        for (index, call) in [(164, &balance_of_erin), (170, &balance_of_bob)] {
            let body = simulate_as(method, index, bob.address, call).await?;
            assert!(
                body.get("error").is_none(),
                "{method} as Bob by signer {index}: {body}"
            );
        }
        // Disallowed ZoneIdentity target returns -32004.
        let body = simulate_as(method, 170, bob.address, &policy_of_c).await?;
        assert_eq!(
            body["error"]["code"].as_i64(),
            Some(-32004),
            "{method} ZoneIdentity as Bob: {body}"
        );
        // 2-hop read of Erin via Bob is rejected with Unauthorized().
        for index in [170, 161] {
            let body = simulate_as(method, index, bob.address, &balance_of_erin).await?;
            assert_eq!(
                body["error"]["data"].as_str(),
                Some(unauthorized.as_str()),
                "{method} 2-hop read as Bob by signer {index}: {body}"
            );
        }
    }
    let fill_two_hop = rpc(
        170,
        "eth_fillTransaction",
        serde_json::json!([{
            "from": bob.address,
            "to": balance_of_erin.0,
            "input": balance_of_erin.1,
        }]),
    )
    .await?;
    assert_eq!(
        fill_two_hop["error"]["data"].as_str(),
        Some(unauthorized.as_str()),
        "eth_fillTransaction 2-hop read as Bob: {fill_two_hop}"
    );

    // A reader submits a transaction its member signed; anyone else is refused.
    let (submitted_tx, raw) = signed_by_alice().await?;
    assert_submit_rejected(162, &raw).await?;
    let body = rpc(170, "eth_sendRawTransaction", serde_json::json!([raw])).await?;
    assert_eq!(body["result"], serde_json::json!(submitted_tx), "{body}");
    let submitted = PendingTransactionBuilder::new(alice.provider.root().clone(), submitted_tx);
    assert_eq!(mine(&mut fixture, &zone, vec![submitted]).await?, [true]);
    assert_eq!(filter_changes().await?, [submitted_tx]);
    // `polled_tx` emits more than one matching log, and only its first was consumed above.
    let notification = loop {
        let Some(Ok(Message::Text(notification))) = next_ws_message(&mut reader_ws).await? else {
            eyre::bail!("expected a log notification");
        };
        let notification = serde_json::from_str::<serde_json::Value>(&notification)?;
        if notification["params"]["result"]["transactionHash"] != serde_json::json!(polled_tx) {
            break notification;
        }
    };
    assert_eq!(
        notification["params"]["result"]["transactionHash"],
        serde_json::json!(submitted_tx),
        "{notification}"
    );
    // A sync submission returns the receipt once a block includes the transaction.
    let (synced_tx, raw) = signed_by_alice().await?;
    let (body, _) = tokio::try_join!(
        rpc(170, "eth_sendRawTransactionSync", serde_json::json!([raw])),
        async {
            tokio::time::timeout(DEFAULT_TIMEOUT, async {
                while zone
                    .provider()
                    .get_transaction_by_hash(synced_tx)
                    .await?
                    .is_none()
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                eyre::Ok(())
            })
            .await??;
            mine(&mut fixture, &zone, vec![]).await
        },
    )?;
    assert_eq!(
        body["result"]["transactionHash"],
        serde_json::json!(synced_tx),
        "{body}"
    );
    assert_eq!(body["result"]["status"], "0x1", "{body}");
    assert_eq!(filter_changes().await?, [synced_tx]);
    // Alice's provider caches her nonce, which the reader's submissions just used.
    let alice = Party::new(&zone, 163);

    // Removing the reader revokes its reads of every block.
    let remove_reader = IZoneIdentity::setReaderCall {
        orgId: org_a,
        readers: vec![auditor.address],
        allowed: false,
    };
    let pending = admin_a.send(ZONE_IDENTITY_ADDRESS, remove_reader).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    // The revoked reader's subscription closes its session in the revoking block, before any later
    // log matches its filter.
    loop {
        match next_ws_message(&mut reader_ws).await? {
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
            Some(Ok(_)) => {}
        }
    }
    assert_history(&before_reader, false).await?;
    let revoked = simulate_as("eth_call", 170, alice.address, &balance).await?;
    assert_eq!(revoked["error"]["code"].as_i64(), Some(-32004));
    let revoked_fill = rpc(
        170,
        "eth_fillTransaction",
        serde_json::json!([{ "from": alice.address, "to": transfer_to_carol.0, "input": transfer_to_carol.1 }]),
    )
    .await?;
    assert_eq!(revoked_fill["error"]["code"].as_i64(), Some(-32004));
    assert_tx(before_reader_tx, 170, false).await?;
    assert_tx(before_reader_tx, 161, true).await?;
    assert_eq!(alice_logs(170).await?, []);
    assert!(org_events(170, &readers_of_a).await?.is_empty());
    // It also revokes the right to submit for A's members.
    assert_submit_rejected(170, &signed_by_alice().await?.1).await?;
    assert_eq!(
        org_events(161, &readers_of_a).await?,
        [auditor_updated.clone(), auditor_updated]
    );
    let to_carol = alice.transfer(carol.address, 1).await?;
    let revoked_tx = *to_carol.tx_hash();
    assert_eq!(mine(&mut fixture, &zone, vec![to_carol]).await?, [true]);
    assert!(!head_lists(&mut heads_ws, revoked_tx).await?);
    assert_eq!(filter_changes().await?, Vec::<B256>::new());
    // A new subscription is refused.
    let mut reader_ws = connect_ws().await?;
    reader_ws.send(Message::Text(subscribe.into())).await?;
    let Some(Ok(Message::Text(response))) = next_ws_message(&mut reader_ws).await? else {
        eyre::bail!("expected a subscription response");
    };
    let response = serde_json::from_str::<serde_json::Value>(&response)?;
    assert_eq!(response["error"]["code"], -32602, "{response}");
    let before = before_reader.as_str();
    for (method, index, block, call, allowed) in [
        ("eth_call", 163, before, &balance, true),
        ("eth_call", 161, before, &balance, true),
        ("eth_call", 170, before, &balance, false),
        ("eth_call", 161, "latest", &balance, true),
        ("eth_call", 170, "latest", &balance, false),
        ("eth_estimateGas", 163, before, &balance, true),
        ("eth_estimateGas", 161, before, &balance, true),
        ("eth_estimateGas", 170, before, &balance, false),
        ("eth_call", 170, before, &allowance, false),
        ("eth_call", 161, before, &allowance, true),
        // At an earlier block, even a denied read that does not revert at `latest` fails the call.
        ("eth_call", 170, "latest", &can_read, true),
        ("eth_call", 170, before, &can_read, false),
    ] {
        assert_call(method, index, block, call, allowed).await?;
    }

    // Replacing B's admin also stops it simulating setters at blocks where it was the admin.
    let setters = [
        IZoneIdentity::addMembersCall {
            orgId: org_b,
            accounts: vec![Address::repeat_byte(0x42)],
        }
        .abi_encode(),
        IZoneIdentity::removeMemberCall {
            account: carol.address,
        }
        .abi_encode(),
        set_edge(org_a, org_b).abi_encode(),
        IZoneIdentity::setL1TargetCall {
            orgId: org_b,
            ..set_target(offramp, false, true)
        }
        .abi_encode(),
        IZoneIdentity::setL1PolicyCall {
            orgId: org_b,
            tokens: usd.clone(),
            policy: IZoneIdentity::L1Policy {
                openDeposit: false,
                openWithdrawal: false,
            },
        }
        .abi_encode(),
        IZoneIdentity::setReaderCall {
            orgId: org_b,
            readers: vec![auditor.address],
            allowed: true,
        }
        .abi_encode(),
    ]
    .map(|input| (ZONE_IDENTITY_ADDRESS, Bytes::from(input)));
    for method in ["eth_call", "eth_estimateGas"] {
        for setter in &setters {
            assert_call(method, 162, before, setter, true).await?;
        }
    }
    let replace_admin = IZoneIdentity::setOrgAdminCall {
        orgId: org_b,
        admin: dave.address,
    };
    let pending = registrar.send(ZONE_IDENTITY_ADDRESS, replace_admin).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    for method in ["eth_call", "eth_estimateGas"] {
        for setter in &setters {
            assert_call(method, 162, before, setter, false).await?;
        }
    }

    // An open `newHeads` subscription picks up a new grant.
    let add_reader = IZoneIdentity::setReaderCall {
        orgId: org_a,
        readers: vec![auditor.address],
        allowed: true,
    };
    let pending = admin_a.send(ZONE_IDENTITY_ADDRESS, add_reader).await?;
    assert_eq!(mine(&mut fixture, &zone, vec![pending]).await?, [true]);
    let to_carol = alice.transfer(carol.address, 1).await?;
    let granted_tx = *to_carol.tx_hash();
    assert_eq!(mine(&mut fixture, &zone, vec![to_carol]).await?, [true]);
    assert!(head_lists(&mut heads_ws, granted_tx).await?);

    // Turning enforcement off on Tempo disables transfers again.
    fixture.seed_identity_config(registrar.address, false);
    fixture.inject_empty_block(zone.deposit_queue());
    let height = zone.provider().get_block_number().await? + 1;
    zone.wait_for_block_number(height, DEFAULT_TIMEOUT).await?;
    assert_transfers_disabled(&zone, dave.address, alice.address).await?;
    assert_transfers_disabled(&zone, alice.address, bob.address).await?;
    // Reads do not depend on enforcement.
    assert_eq!(
        revert_of(&zone, admin_a.address, PATH_USD_ADDRESS, balance_of_alice).await?,
        None
    );
    assert_eq!(
        read(161, "eth_getBalance", alice.address, "latest").await?,
        read(163, "eth_getBalance", alice.address, "latest").await?
    );
    Ok(())
}

/// Bob starts unfunded, so his withdrawal and fees must come from the cross-org transfer.
#[tokio::test(flavor = "multi_thread")]
async fn test_cross_org_deposit_transfer_and_settlement() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let l1 = L1TestNode::start_at_t15().await?;
    let portal = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        dev_org: false,
        ..ZoneLaunch::from_l1(&l1, portal)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let registrar = Party::new(&zone, 160);
    let admin_a = Party::new(&zone, 161);
    let admin_b = Party::new(&zone, 162);
    let alice = Party::new(&zone, 163);
    let bob = Party::new(&zone, 164);
    let offramp = signer_at(168).address();
    // The closed portal and the withdrawing org must both allow the off-ramp.
    zone.set_allowed_account(offramp, true).await?;
    let mut depositor = ZoneAccount::from_l1_and_zone(&l1, &zone, portal);
    l1.fund_user(depositor.address(), 5 * FUNDING).await?;

    // Bootstrap gas before enforcing org policy, without a privileged genesis org.
    for party in [&registrar, &admin_a, &admin_b] {
        depositor
            .deposit_to(party.address, FUNDING, L1_TIMEOUT, &zone)
            .await?;
    }
    let configure = async |enforced| {
        zone.portal_admin_call(ZonePortal::setIdentityConfigCall {
            registrar: registrar.address,
            enforced,
        })
        .await
    };
    configure(false).await?;
    let (org_a, org_b) = (1, 2);
    for (org, admin, member, target, inbound) in [
        (org_a, &admin_a, alice.address, depositor.address(), true),
        (org_b, &admin_b, bob.address, offramp, false),
    ] {
        registrar
            .execute(
                ZONE_IDENTITY_ADDRESS,
                IZoneIdentity::createOrgCall {
                    admin: admin.address,
                },
            )
            .await?;
        assert_eq!(admin.identity().orgAdmin(org).call().await?, admin.address);
        admin
            .execute(
                ZONE_IDENTITY_ADDRESS,
                IZoneIdentity::addMembersCall {
                    orgId: org,
                    accounts: vec![member],
                },
            )
            .await?;
        admin
            .execute(
                ZONE_IDENTITY_ADDRESS,
                IZoneIdentity::setL1TargetCall {
                    orgId: org,
                    target,
                    tokens: vec![PATH_USD_ADDRESS],
                    depositFrom: inbound,
                    withdrawTo: !inbound,
                },
            )
            .await?;
    }
    let edge = || IZoneIdentity::setEdgeCall {
        fromOrg: org_a,
        toOrg: org_b,
        tokens: vec![PATH_USD_ADDRESS],
        allowed: true,
    };
    admin_a.execute(ZONE_IDENTITY_ADDRESS, edge()).await?;
    configure(true).await?;
    assert_eq!(
        depositor
            .deposit_to(alice.address, FUNDING, L1_TIMEOUT, &zone)
            .await?,
        U256::from(FUNDING)
    );
    assert_transfer(&zone, alice.address, bob.address, false).await?;
    admin_b.execute(ZONE_IDENTITY_ADDRESS, edge()).await?;
    let sent = U256::from(FUNDING / 2);
    let transfer_gas = alice
        .execute(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: bob.address,
                amount: sent,
            },
        )
        .await?;
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, alice.address).await?,
        U256::from(FUNDING) - sent - transfer_gas
    );
    assert_eq!(zone.balance_of(PATH_USD_ADDRESS, bob.address).await?, sent);

    let approval_gas = bob
        .execute(
            PATH_USD_ADDRESS,
            ITIP20::approveCall {
                spender: ZONE_OUTBOX_ADDRESS,
                amount: U256::MAX,
            },
        )
        .await?;
    let fee = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, zone.provider())
        .calculateWithdrawalFee(0)
        .call()
        .await?;
    let payout = FUNDING / 4;
    let before = l1.balance_of(PATH_USD_ADDRESS, offramp).await?;
    let withdrawal_gas = bob
        .execute(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::requestWithdrawal_0Call {
                token: PATH_USD_ADDRESS,
                to: offramp,
                amount: payout,
                memo: B256::ZERO,
                gasLimit: 0,
                zoneFallbackRecipient: bob.address,
                data: Bytes::new(),
                revealTo: Bytes::new(),
            },
        )
        .await?;
    let _sequencer = spawn_sequencer(&l1, &zone, portal, l1.dev_signer()).await;
    let paid = l1
        .wait_for_withdrawal_on_l1(portal, offramp, before, payout, L1_TIMEOUT)
        .await?;
    assert_eq!(paid, before + U256::from(payout));
    assert_eq!(
        zone.balance_of(PATH_USD_ADDRESS, bob.address).await?,
        sent - approval_gas - U256::from(payout + fee) - withdrawal_gas
    );
    Ok(())
}
