use std::collections::BTreeMap;

use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_eips::Encodable2718 as _;
use alloy_primitives::{
    Address, B256, Bytes, Signature, TxKind, U256, address, b256, bytes, keccak256,
};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall as _, SolEvent as _, SolValue as _};
use bincode::Options as _;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        ACCOUNT_KEYCHAIN_ADDRESS, IAccountKeychain, ISignatureVerifier, ITIP20, ITIP403Registry,
        IZoneFactory, PATH_USD_ADDRESS, SIGNATURE_VERIFIER_ADDRESS, TIP403_REGISTRY_ADDRESS,
        ZONE_FACTORY_ADDRESS,
    },
    zones::{
        DepositPayload, IZoneIdentity, IZoneOutbox, TempoAdvanced, ZONE_IDENTITY_ADDRESS,
        ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS, ZonePortal,
    },
};
use tempo_fuzz_engine::{Area, Engine, Rejection, ffi::bincode_options};
use tempo_fuzz_types::{
    AccountInput, BlockContextInput, BlockHeaderInput, ChainSpecInput, ErrorClass, FUZZ_ACCEPT,
    PreState, StateInput, TYPED_HARNESS_SCHEMA_VERSION, TempoBlock, TempoBlockchainInput,
    TempoExecutionOutcome, TempoHarnessCapabilities, TempoHarnessInput, TempoHarnessOutcome,
    TempoStateInput, TxIndex, TxOutcome, TxReceiptOutput,
};
use tempo_precompiles::{
    account_keychain::AccountKeychain,
    storage::{Handler as _, StorageCtx, StorageKey as _, hashmap::HashMapStorageProvider},
    tip20::{
        TIP20Token,
        slots::{BALANCES, TOTAL_SUPPLY},
    },
    tip403_registry::{ALLOW_ALL_POLICY_ID, TIP403Registry},
    zone_factory::{ZonePortalStorage, portal::PortalTokenConfig, portal_address},
};
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{
        Call, ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
        KeychainSignature, PrimitiveSignature, TempoSignature, TempoTransaction,
        configurable_account_digest,
    },
};
use test_case::test_case;
use zone_precompiles::{
    ecies::encrypt_deposit,
    tempo_state::TEMPO_BLOCK_NUMBER_SLOT,
    zone_identity::{L1Policy, ZoneIdentity},
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, zone_chain_id};

use crate::{
    AdvanceFault, CheckpointOnly, ForgedAdvance, L1Input, L1RecordedInput, L1StateInput,
    SEQUENCER_ENCRYPTION_KEY, Zone, ZoneHarnessInput, engine::GENESIS, run,
};

const ZONE_ID: u32 = 1;
const SENDER: Address = address!("00000000000000000000000000000000000000a1");
const RECIPIENT: Address = address!("00000000000000000000000000000000000000b2");
const FUNDS: u64 = 1_000_000;

/// The receipt of the `advanceTempo` that opens a block whose header the harness built.
const ADVANCED: (TxIndex, TxOutcome) = (TxIndex::Synthesized(0), TxOutcome::Success);
/// The receipt of the `finalizeWithdrawalBatch` that closes a block opened by [`ADVANCED`].
const FINALIZED: (TxIndex, TxOutcome) = (TxIndex::Synthesized(1), TxOutcome::Success);
/// The compressed secp256k1 generator, a key a withdrawal's sender can be revealed to.
const REVEAL_TO: Bytes =
    bytes!("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

fn chain_id() -> u64 {
    zone_chain_id(1_337, ZONE_ID).unwrap()
}

/// Every hardfork up to `fork` at genesis, the rest long after.
fn chain(fork: TempoHardfork) -> ChainSpecInput {
    let hardforks = TempoHardfork::VARIANTS
        .iter()
        .map(|&hardfork| (hardfork, if hardfork <= fork { 0 } else { u64::MAX / 2 }))
        .collect();
    ChainSpecInput {
        chain_id: chain_id(),
        hardforks,
    }
}

fn genesis_account(address: Address) -> AccountInput {
    let account = &GENESIS.alloc[&address];
    AccountInput {
        balance: account.balance,
        nonce: account.nonce.unwrap_or_default(),
        code: account.code.clone().unwrap_or_default(),
        storage: account
            .storage
            .iter()
            .flatten()
            .map(|(slot, value)| ((*slot).into(), (*value).into()))
            .collect(),
    }
}

fn pre_state() -> StateInput {
    let mut path_usd = genesis_account(PATH_USD_ADDRESS);
    path_usd
        .storage
        .insert(SENDER.mapping_slot(BALANCES), U256::from(FUNDS));
    // Mint, rather than conjure, the sender's funds, so the chain can reach the pre-state.
    *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += U256::from(FUNDS);
    StateInput {
        accounts: BTreeMap::from([
            (PATH_USD_ADDRESS, path_usd),
            (ZONE_IDENTITY_ADDRESS, zone_identity()),
        ]),
    }
}

/// The zone's ZoneIdentity, with the sender and recipient in one org whose edge to itself is open
/// for pathUSD and which accepts deposits from and withdrawals to any Tempo address.
fn zone_identity() -> AccountInput {
    let registrar = address!("00000000000000000000000000000000000000c3");
    let tokens = [PATH_USD_ADDRESS];
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let mut identity = ZoneIdentity::new();
        let org = identity.create_org(registrar, registrar, registrar)?;
        identity.add_members(registrar, org, &[SENDER, RECIPIENT])?;
        identity.set_edge(registrar, org, org, &tokens, true)?;
        identity.set_l1_policy(
            registrar,
            org,
            &tokens,
            L1Policy {
                open_deposit: true,
                open_withdrawal: true,
            },
        )
    })
    .unwrap();
    let mut account = if GENESIS.alloc.contains_key(&ZONE_IDENTITY_ADDRESS) {
        genesis_account(ZONE_IDENTITY_ADDRESS)
    } else {
        Default::default()
    };
    for (address, slot, value) in storage.into_storage() {
        assert_eq!(address, ZONE_IDENTITY_ADDRESS);
        account.storage.insert(slot, value);
    }
    account
}

/// Tempo state with the portal enforcing ZoneIdentity when `enforced`, which zone transfers need.
fn l1(enforced: bool) -> L1StateInput {
    l1_registered(enforced, Address::ZERO)
}

/// [`l1`], with `registrar` as the portal's ZoneIdentity registrar.
fn l1_registered(enforced: bool, registrar: Address) -> L1StateInput {
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let mut portal = ZonePortalStorage::new(portal_address(ZONE_ID));
        portal.identity_enforced.write(enforced)?;
        portal.identity_registrar.write(registrar)?;
        portal.token_configs[PATH_USD_ADDRESS].write(PortalTokenConfig {
            enabled: true,
            deposits_active: true,
        })
    })
    .unwrap();
    let mut l1 = L1StateInput::default();
    for (account, slot, value) in storage.into_storage() {
        l1.storage.entry(account).or_default().insert(slot, value);
    }
    l1
}

fn call(nonce: u64, to: Address, input: Vec<u8>) -> Bytes {
    TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(chain_id()),
            nonce,
            gas_price: 0,
            gas_limit: 10_000_000,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input: input.into(),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into()
}

/// A pathUSD transfer on the Tempo chain [`tempo_chain`] builds.
fn tempo_transfer(nonce: u64, to: Address, amount: u64) -> Bytes {
    TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(1_337),
            nonce,
            gas_price: 0,
            gas_limit: 10_000_000,
            to: TxKind::Call(PATH_USD_ADDRESS),
            value: U256::ZERO,
            input: ITIP20::transferCall {
                to,
                amount: U256::from(amount),
            }
            .abi_encode()
            .into(),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into()
}

fn transfer(nonce: u64, to: Address, amount: u64) -> Bytes {
    let amount = U256::from(amount);
    call(
        nonce,
        PATH_USD_ADDRESS,
        ITIP20::transferCall { to, amount }.abi_encode(),
    )
}

fn context(fork: TempoHardfork, index: u64) -> BlockContextInput {
    BlockContextInput {
        block_number: index + 1,
        timestamp: index + 1,
        hardfork: fork,
        ..Default::default()
    }
}

fn blockchain(fork: TempoHardfork, blocks: Vec<Vec<Bytes>>) -> TempoBlockchainInput {
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(index, txs)| TempoBlock {
            header: BlockHeaderInput::Context(context(fork, index as u64)),
            senders: vec![SENDER; txs.len()],
            txs,
        })
        .collect::<Vec<_>>()
        .try_into()
        .expect("at least one block");
    TempoBlockchainInput {
        chain_spec: chain(fork),
        pre_state: PreState::Genesis(pre_state()),
        blocks,
    }
}

fn execute(
    fork: TempoHardfork,
    l1: L1StateInput,
    blocks: Vec<Vec<Bytes>>,
) -> TempoExecutionOutcome {
    execute_on(fork, L1Input::State(l1), blocks)
}

fn execute_on(fork: TempoHardfork, l1: L1Input, blocks: Vec<Vec<Bytes>>) -> TempoExecutionOutcome {
    let input = TempoHarnessInput::Blockchain(blockchain(fork, blocks));
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1,
        input,
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    outcome
}

fn receipts(outcome: &TempoExecutionOutcome) -> Vec<(TxIndex, TxOutcome)> {
    let receipt = |receipt: &TxReceiptOutput| (receipt.tx, receipt.outcome.clone());
    outcome.receipts.iter().map(receipt).collect()
}

#[test]
fn empty_blocks_execute_on_every_zone_hardfork() {
    for &fork in Zone::HARDFORKS {
        let outcome = execute(fork, l1(true), vec![vec![], vec![]]);
        // Each block opens with advanceTempo, whose receipt the outcome records.
        let blocks: Vec<_> = outcome
            .receipts
            .iter()
            .map(|receipt| receipt.block_index)
            .collect();
        assert_eq!(
            (receipts(&outcome), blocks),
            (vec![ADVANCED; 2], vec![0, 1]),
            "{fork:?}"
        );
    }
}

/// A zone that runs a T14 block, then crosses into T15, ends its first T15 block with the
/// predeploys of a zone started at T15, which the boundary check compares at every predeploy.
#[test]
fn a_zone_crossing_into_t15_holds_the_predeploys_of_one_started_there() {
    let mut chain = blockchain(TempoHardfork::T14, vec![Vec::new(), Vec::new(), Vec::new()]);
    for (fork, activation) in &mut chain.chain_spec.hardforks {
        if *fork == TempoHardfork::T15 {
            *activation = 1_000;
        }
    }
    let mut blocks = chain.blocks.as_slice().to_vec();
    for (index, block) in blocks.iter_mut().enumerate().skip(1) {
        if let BlockHeaderInput::Context(context) = &mut block.header {
            context.hardfork = TempoHardfork::T15;
            context.timestamp = 1_000 + index as u64;
        }
    }
    chain.blocks = blocks.try_into().unwrap();
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1(true)),
        input: TempoHarnessInput::Blockchain(chain),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    assert_eq!(receipts(&outcome), [ADVANCED; 3]);
    // Every genesis predeploy, Permit2, Multicall3, the address registry and ZoneIdentity, at the
    // first T15 step only; the pre-state replaces ZoneIdentity, which leaves it out.
    let counts = &outcome.invariant_counts["TEMPO-ZONE-T15-BOUNDARY"];
    assert_eq!(counts.fired, 0, "{counts:?}");
    assert!(counts.armed > 4, "{counts:?}");
}

#[test]
fn t15_transfers_follow_identity_enforcement() {
    let outcome = execute(
        TempoHardfork::T15,
        l1(true),
        vec![vec![transfer(0, RECIPIENT, 100)]],
    );
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, (TxIndex::Input(0), TxOutcome::Success)]
    );
    // The Tempo protocol invariants judge zone steps, not only Tempo L1's, and the zone's own
    // protocol checks judge the transfer and the T15 predeploy removal.
    for id in [
        "TEMPO-TIP20-TRANSFER-EVENTS",
        "TEMPO-TIP20-SUPPLY-BALANCES",
        "TEMPO-ZONE-TRANSFER-ADMISSION",
        "TEMPO-ZONE-RESERVED-NO-CREDIT",
        "TEMPO-ZONE-T15-PREDEPLOYS",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed > 0, "{id} never armed: {counts:?}");
    }
    // Zones run no fee AMM, DEX, local TIP-403 registry, validator config, or L1 address registry.
    let counts = &outcome.invariant_counts;
    for area in [
        Area::FeeAmm,
        Area::Dex,
        Area::Tip403,
        Area::ValidatorConfig,
        Area::VirtualAddresses,
    ] {
        let mut ids = area.checks().into_iter().map(|check| check.id());
        assert!(
            ids.all(|id| counts.get(id).is_none_or(|counts| counts.evaluated == 0)),
            "{area:?}: {counts:?}"
        );
    }
    // The zone's TIP-1154 account checks judge every step, and replace the TIP-1107 ones, since a
    // zone mirrors Tempo's commitments rather than keeping its own.
    for id in [
        "TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR",
        "TEMPO-ZONE-ACCOUNT-ANCHOR-ADVANCE",
        "TEMPO-ZONE-ACCOUNT-NO-WRITE",
        "TEMPO-ZONE-ACCOUNT-CODE-SERVED",
        "TEMPO-ZONE-ACCOUNT-STATE-CLEAN",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed > 0, "{id} never armed: {counts:?}");
    }
    // Of the TIP-1107 checks, only those judging signatures rather than commitments run.
    let commitments: Vec<_> = Area::ConfigurableAccount
        .checks()
        .into_iter()
        .map(|check| check.id())
        .collect();
    assert!(
        !counts.keys().any(|id| commitments.contains(&id.as_str())),
        "{counts:?}"
    );

    for (fork, enabled) in [(TempoHardfork::T14, true), (TempoHardfork::T15, false)] {
        let outcome = execute(fork, l1(enabled), vec![vec![transfer(0, RECIPIENT, 100)]]);
        let reverted = [ADVANCED, (TxIndex::Input(0), TxOutcome::Revert)];
        assert_eq!(receipts(&outcome), reverted, "{fork:?} enabled={enabled}");
    }
}

#[test]
fn a_recorded_l1_is_read_at_the_tempo_block_each_zone_block_imports() {
    // Each built block imports the next Tempo block: the portal opted in to transfers at block 1
    // and out at block 2. Block 3 recorded nothing, which reads as zero, so pathUSD is not enabled
    // there and the sequencer leaves the transfer out.
    let l1 = L1RecordedInput {
        blocks: BTreeMap::from([(1, l1(true)), (2, l1(false))]),
    };
    let outcome = execute_on(
        TempoHardfork::T15,
        L1Input::Recorded(l1),
        vec![
            vec![transfer(0, RECIPIENT, 100)],
            vec![transfer(1, RECIPIENT, 100)],
            vec![transfer(1, RECIPIENT, 100)],
        ],
    );
    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Revert),
            ADVANCED,
        ]
    );
}

#[test]
fn a_withdrawal_is_finalized_with_its_sender_revealed_at_the_end_of_its_block() {
    let approve = ITIP20::approveCall {
        spender: ZONE_OUTBOX_ADDRESS,
        amount: U256::MAX,
    };
    let withdraw = IZoneOutbox::requestWithdrawal_0Call {
        token: PATH_USD_ADDRESS,
        to: SENDER,
        amount: 100,
        memo: B256::ZERO,
        gasLimit: 0,
        zoneFallbackRecipient: SENDER,
        data: Bytes::new(),
        revealTo: REVEAL_TO,
    };
    // T15 rejects `revealTo` keys (TIP-1202).
    let outcome = execute(
        TempoHardfork::T14,
        l1(true),
        vec![vec![
            call(0, PATH_USD_ADDRESS, approve.abi_encode()),
            call(1, ZONE_OUTBOX_ADDRESS, withdraw.abi_encode()),
        ]],
    );

    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            (TxIndex::Input(1), TxOutcome::Success),
            (TxIndex::Synthesized(1), TxOutcome::Success),
        ]
    );
    let steps = &outcome.state_diff.blocks[0];
    assert_eq!((steps.synthesized.len(), steps.txs.len()), (2, 2));
    // TEMPO-ZONE-WITHDRAWAL-IDENTITY applies from T15, which rejects `revealTo`.
    for id in [
        "TEMPO-ZONE-WITHDRAWAL-REQUEST",
        "TEMPO-ZONE-MINT-BURN-AUTHORITY",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed > 0, "{id} never armed: {counts:?}");
    }
}

#[test]
fn a_withdrawal_revealing_its_org_commits_the_senders_org() {
    let approve = ITIP20::approveCall {
        spender: ZONE_OUTBOX_ADDRESS,
        amount: U256::MAX,
    };
    // The sender's org opens withdrawals to any Tempo address and its edge to itself, so the
    // recipient, in the same org, may take a bounce-back.
    let withdraw = IZoneOutbox::requestWithdrawal_1Call {
        token: PATH_USD_ADDRESS,
        to: SENDER,
        amount: 100,
        memo: B256::ZERO,
        gasLimit: 100_000,
        zoneFallbackRecipient: RECIPIENT,
        data: Bytes::new(),
        revealTo: Bytes::new(),
        revealOrg: true,
    };
    let outcome = execute(
        TempoHardfork::T15,
        l1(true),
        vec![vec![
            call(0, PATH_USD_ADDRESS, approve.abi_encode()),
            call(1, ZONE_OUTBOX_ADDRESS, withdraw.abi_encode()),
        ]],
    );
    assert_eq!(
        receipts(&outcome)[..3],
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            (TxIndex::Input(1), TxOutcome::Success),
        ]
    );
    let counts = &outcome.invariant_counts["TEMPO-ZONE-WITHDRAWAL-IDENTITY"];
    assert!(counts.armed > 0, "never armed: {counts:?}");
}

#[test]
fn registry_changes_are_judged_against_the_registrar_and_org_admins() {
    let member = address!("00000000000000000000000000000000000000d4");
    let create = IZoneIdentity::createOrgCall { admin: SENDER };
    let add = IZoneIdentity::addMembersCall {
        orgId: 2,
        accounts: vec![member],
    };
    let hand_over = IZoneIdentity::setOrgAdminCall {
        orgId: 2,
        admin: RECIPIENT,
    };
    let outcome = execute(
        TempoHardfork::T15,
        l1_registered(true, SENDER),
        vec![vec![
            call(0, ZONE_IDENTITY_ADDRESS, create.abi_encode()),
            call(1, ZONE_IDENTITY_ADDRESS, add.abi_encode()),
            call(2, ZONE_IDENTITY_ADDRESS, hand_over.abi_encode()),
        ]],
    );
    let succeeded = |index| (TxIndex::Input(index), TxOutcome::Success);
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, succeeded(0), succeeded(1), succeeded(2)]
    );
    for id in [
        "TEMPO-ZONE-IDENTITY-AUTHORITY",
        "TEMPO-ZONE-IDENTITY-WELLFORMED",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed >= 3, "{id} armed too rarely: {counts:?}");
    }
}

#[test]
fn refused_registry_calls_and_transfers_are_judged_against_the_rules() {
    let outsider = address!("00000000000000000000000000000000000000e5");
    // The sender is not the registrar here, so the registry refuses it an org.
    let create = IZoneIdentity::createOrgCall { admin: SENDER };
    let outcome = execute(
        TempoHardfork::T15,
        l1_registered(true, RECIPIENT),
        vec![vec![
            call(0, ZONE_IDENTITY_ADDRESS, create.abi_encode()),
            // The outsider is in no org, so no edge reaches it.
            transfer(1, outsider, 1),
        ]],
    );
    let reverted = |index| (TxIndex::Input(index), TxOutcome::Revert);
    assert_eq!(receipts(&outcome), [ADVANCED, reverted(0), reverted(1)]);
    for id in ["TEMPO-ZONE-IDENTITY-LIVE", "TEMPO-ZONE-TRANSFER-LIVE"] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed > 0, "{id} never armed: {counts:?}");
    }
}

#[test]
fn refused_transfer_uses_the_edge_at_call_entry() {
    let admin = IZoneIdentity::setOrgAdminCall {
        orgId: 1,
        admin: SENDER,
    };
    let close = IZoneIdentity::setEdgeCall {
        fromOrg: 1,
        toOrg: 1,
        tokens: vec![PATH_USD_ADDRESS],
        allowed: false,
    };
    let send = ITIP20::transferCall {
        to: RECIPIENT,
        amount: U256::from(1),
    };
    let batch = TempoTransaction {
        chain_id: chain_id(),
        nonce: 1,
        gas_limit: 10_000_000,
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![
            Call {
                to: TxKind::Call(ZONE_IDENTITY_ADDRESS),
                value: U256::ZERO,
                input: close.abi_encode().into(),
            },
            Call {
                to: TxKind::Call(PATH_USD_ADDRESS),
                value: U256::ZERO,
                input: send.abi_encode().into(),
            },
        ],
        ..Default::default()
    };
    let signed = batch.into_signed(TempoSignature::from(Signature::test_signature()));
    let outcome = execute(
        TempoHardfork::T15,
        l1_registered(true, SENDER),
        vec![vec![
            call(0, ZONE_IDENTITY_ADDRESS, admin.abi_encode()),
            TempoTxEnvelope::AA(signed).encoded_2718().into(),
            // Reverting the batch rolls back the edge change.
            transfer(2, RECIPIENT, 1),
        ]],
    );
    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            (TxIndex::Input(1), TxOutcome::Revert),
            (TxIndex::Input(2), TxOutcome::Success),
        ]
    );
    assert_eq!(
        outcome.invariant_counts["TEMPO-ZONE-TRANSFER-LIVE"].armed,
        1
    );
}

/// An empty block on `fork`, its input edited by `edit`.
fn empty_block(
    fork: TempoHardfork,
    edit: impl FnOnce(&mut TempoBlockchainInput),
) -> TempoHarnessInput {
    let mut input = blockchain(fork, vec![vec![]]);
    edit(&mut input);
    TempoHarnessInput::Blockchain(input)
}

/// The zone genesis with TempoState at the last Tempo block number.
fn at_last_tempo_block() -> PreState {
    let mut tempo_state = genesis_account(TEMPO_STATE_ADDRESS);
    tempo_state
        .storage
        .insert(TEMPO_BLOCK_NUMBER_SLOT, U256::from(u64::MAX));
    let mut state = pre_state();
    state.accounts.insert(TEMPO_STATE_ADDRESS, tempo_state);
    PreState::Genesis(state)
}

#[test_case(empty_block(TempoHardfork::T15, |input| input.blocks.as_mut_slice()[0].header = BlockHeaderInput::Context(BlockContextInput { extra_data: Bytes::from_static(b"extra"), ..context(TempoHardfork::T15, 0) })) => (ErrorClass::Rejected, "Rejected/Other/ExtraData: zone header extra data must be empty".into()))]
#[test_case(empty_block(TempoHardfork::T15, |input| input.pre_state = at_last_tempo_block()) => (ErrorClass::Rejected, "Rejected/Other/AnyError: the next Tempo block number overflows".into()))]
#[test_case(empty_block(TempoHardfork::T12, |_| {}) => (ErrorClass::InvalidInput, "InvalidInput/UnsupportedHardfork: a block executes at unsupported hardfork T12".into()))]
fn inputs_the_zone_node_would_not_execute_are_stopped(
    input: TempoHarnessInput,
) -> (ErrorClass, String) {
    let (outcome, rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1(true)),
        input,
        forged: Vec::new(),
        checkpoints: Vec::new(),
    });
    let error = match outcome {
        TempoHarnessOutcome::Transaction(outcome) => outcome.error,
        TempoHarnessOutcome::State(outcome) | TempoHarnessOutcome::Blockchain(outcome) => {
            assert!(outcome.receipts.is_empty(), "{:?}", outcome.receipts);
            outcome.error
        }
    };
    (error, rejection.unwrap().reason().to_string())
}

#[test]
fn a_tempo_commitment_shows_on_the_zone_as_the_account_marker() {
    let mut l1 = l1(true);
    l1.commitments.insert(RECIPIENT, B256::repeat_byte(0x11));
    let outcome = execute(
        TempoHardfork::T15,
        l1,
        vec![vec![transfer(0, RECIPIENT, 100)]],
    );
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, (TxIndex::Input(0), TxOutcome::Success)]
    );
    // The committed recipient is watched: the zone reads Tempo's commitment for it, answers as the
    // account marker, and serves the marker's code for it, all without storing either.
    for id in [
        "TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR",
        "TEMPO-ZONE-ACCOUNT-MARKER-CALL",
        "TEMPO-ZONE-ACCOUNT-CODE-SERVED",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert!(counts.armed > 0, "{id} never armed: {counts:?}");
    }
}

#[test]
fn zone_account_checks_start_at_t14() {
    let outcome = execute(
        TempoHardfork::T13,
        l1(true),
        vec![vec![transfer(0, RECIPIENT, 100)]],
    );
    let judged: Vec<_> = outcome
        .invariant_counts
        .keys()
        .filter(|id| id.starts_with("TEMPO-ZONE-ACCOUNT-"))
        .collect();
    assert!(judged.is_empty(), "{judged:?}");
}

#[test]
fn the_c_abi_takes_a_zone_input_and_reports_zone_capabilities() {
    let input = ZoneHarnessInput {
        l1: L1Input::State(l1(true)),
        input: TempoHarnessInput::Blockchain(blockchain(
            TempoHardfork::T15,
            vec![vec![transfer(0, RECIPIENT, 100)]],
        )),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    };
    let bytes = bincode_options().serialize(&input).unwrap();
    let mut out = vec![0; 1 << 20];
    let mut written = 0;
    let status = unsafe {
        crate::tempo_fuzz_execute_with_result_v1(
            out.as_mut_ptr(),
            out.len(),
            &mut written,
            bytes.as_ptr(),
            bytes.len(),
        )
    };
    assert_eq!(status, FUZZ_ACCEPT);
    let outcome: TempoHarnessOutcome = bincode_options().deserialize(&out[..written]).unwrap();
    assert_eq!((outcome, None), run(input));

    let status =
        unsafe { crate::tempo_fuzz_capabilities_v1(out.as_mut_ptr(), out.len(), &mut written) };
    assert_eq!(status, FUZZ_ACCEPT);
    let capabilities: TempoHarnessCapabilities =
        bincode_options().deserialize(&out[..written]).unwrap();
    assert_eq!(capabilities.schema_version, TYPED_HARNESS_SCHEMA_VERSION);
    assert_eq!(capabilities.implementation, "tempo-zone");
    let ids: Vec<&str> = capabilities
        .invariants
        .iter()
        .map(|info| info.id.as_str())
        .collect();
    for id in [
        "TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR",
        "TEMPO-ZONE-ACCOUNT-ACCESS-KEY-TYPE",
        "TEMPO-ZONE-ACCOUNT-CODE-SERVED",
        "TEMPO-ZONE-ACCOUNT-VIEW",
        "TEMPO-TIP20-SUPPLY-BALANCES",
        "TEMPO-ACCOUNT-SENDER-QUORUM",
        "TEMPO-ACCOUNT-GRANT-TYPE",
    ] {
        assert!(ids.contains(&id), "{id} is in the catalog: {ids:?}");
    }
    // Zones run no fee AMM or DEX, and keep no configurable account commitments of their own: of
    // the account checks only those of signatures, grants and configurations run.
    let signatures: Vec<_> = Area::AccountSignatures
        .checks()
        .into_iter()
        .map(|check| check.id())
        .chain(
            tempo_invariants::configurable_account::TX_CHECKS
                .iter()
                .map(|check| check.id),
        )
        .chain([tempo_invariants::configurable_account::SIGNATURE_VIEW])
        .collect();
    for id in ["TEMPO-ACCOUNT-QUORUM-WEIGHT", "TEMPO-ACCOUNT-GRANT-SIGNER"] {
        assert!(ids.contains(&id), "{id} is in the catalog: {ids:?}");
    }
    assert!(
        ids.iter().all(|id| !id.starts_with("TEMPO-FEE-")
            && !id.starts_with("TEMPO-DEX-")
            && (!id.starts_with("TEMPO-ACCOUNT-") || signatures.contains(id))),
        "{ids:?}"
    );
    assert!(
        capabilities
            .invariants
            .iter()
            .all(|info| !info.doc.is_empty())
    );
    assert_eq!(capabilities.supported_hardforks.as_slice(), Zone::HARDFORKS);
    let listed = |id: &str| capabilities.invariants.iter().any(|info| info.id == id);
    assert!(Area::Tip20.checks().iter().all(|check| listed(check.id())));
    for area in [
        Area::FeeAmm,
        Area::Dex,
        Area::Tip403,
        Area::ValidatorConfig,
        Area::VirtualAddresses,
    ] {
        let ids = area.checks().into_iter().map(|check| check.id());
        assert!(
            !ids.chain(area.view().map(|(id, _)| id)).any(listed),
            "{area:?}"
        );
    }
    assert_eq!(
        Zone::HARDFORKS.first(),
        Some(&TempoHardfork::T13),
        "zones launched on T13"
    );
}

/// A Tempo chain of `blocks` empty blocks at `fork`, the chain the test zone belongs to.
fn tempo_chain(fork: TempoHardfork, blocks: usize) -> TempoBlockchainInput {
    TempoBlockchainInput {
        chain_spec: ChainSpecInput {
            chain_id: 1_337,
            ..chain(fork)
        },
        pre_state: PreState::Genesis(StateInput::default()),
        blocks: (0..blocks)
            .map(|index| TempoBlock {
                header: BlockHeaderInput::Context(context(fork, index as u64)),
                txs: Vec::new(),
                senders: Vec::new(),
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("at least one Tempo block"),
    }
}

/// `zone`'s blocks on the Tempo chain `tempo`.
fn on_chain(
    tempo: TempoBlockchainInput,
    zone: TempoBlockchainInput,
) -> (TempoExecutionOutcome, Option<Rejection>) {
    let input = ZoneHarnessInput {
        l1: L1Input::Chain(tempo),
        input: TempoHarnessInput::Blockchain(zone),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    };
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(input) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    (outcome, rejection)
}

#[test]
fn a_zone_on_a_tempo_chain_imports_each_tempo_block() {
    // Tempo's second block carries a transfer of its own, which Tempo's checks then judge.
    let mut tempo = tempo_chain(TempoHardfork::T15, 3);
    let mut blocks = tempo.blocks.as_slice().to_vec();
    blocks[1].txs = vec![tempo_transfer(0, RECIPIENT, 100)];
    blocks[1].senders = vec![SENDER];
    tempo.blocks = blocks.try_into().expect("Tempo keeps its blocks");
    tempo.pre_state = PreState::Genesis(pre_state());
    let (outcome, rejection) = on_chain(
        tempo,
        blockchain(
            TempoHardfork::T15,
            vec![vec![], vec![transfer(0, RECIPIENT, 100)]],
        ),
    );
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // Each zone block opens by importing the next Tempo block's real header, which advanceTempo
    // accepts only as the child of the one before.
    let receipts = receipts(&outcome);
    assert_eq!(receipts[0], ADVANCED);
    assert_eq!(receipts[1], ADVANCED);
    let number = outcome
        .final_state
        .accounts
        .get(&TEMPO_STATE_ADDRESS)
        .and_then(|account| account.storage.get(&TEMPO_BLOCK_NUMBER_SLOT))
        .copied();
    assert_eq!(
        number,
        Some(U256::from(2)),
        "the zone is anchored to Tempo block 2"
    );
    // Tempo's invariants are counted with the zone's: a zone runs no configurable account checks.
    assert!(outcome.invariant_counts["TEMPO-ACCOUNT-VIEW"].evaluated > 0);
    // The zone's account checks read Tempo at each anchor.
    assert!(outcome.invariant_counts["TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR"].armed > 0);
}

#[test]
fn a_zone_needs_a_tempo_chain_it_belongs_to_and_can_anchor_to() {
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![]]);
    let other = TempoBlockchainInput {
        chain_spec: ChainSpecInput {
            chain_id: 1_338,
            ..chain(TempoHardfork::T15)
        },
        ..tempo_chain(TempoHardfork::T15, 2)
    };
    let short = tempo_chain(TempoHardfork::T15, 1);
    let exact = TempoBlockchainInput {
        pre_state: PreState::Exact {
            state: StateInput::default(),
            block_hashes: Default::default(),
        },
        ..tempo_chain(TempoHardfork::T15, 2)
    };
    for (tempo, why) in [
        (
            other,
            "the zone chain ID is not one of the Tempo chain's zones",
        ),
        (short, "more zone blocks than Tempo blocks"),
        (
            exact,
            "an anchored chain needs a genesis pre-state and context headers",
        ),
    ] {
        let (outcome, rejection) = on_chain(tempo, zone.clone());
        assert_eq!(outcome.error, ErrorClass::InvalidInput, "{why}");
        assert!(outcome.receipts.is_empty(), "{why}");
        let reason = rejection.expect("a rejection explains the error");
        assert!(reason.reason().ends_with(why), "{}", reason.reason());
    }
}

#[test]
fn a_built_block_leaves_out_the_transactions_the_zone_rejects() {
    // Nonce 5 is invalid at its position, as is a replay of nonce 0; the sequencer leaves both out.
    let outcome = execute(
        TempoHardfork::T15,
        l1(true),
        vec![vec![
            transfer(5, RECIPIENT, 1),
            transfer(0, RECIPIENT, 100),
            transfer(0, RECIPIENT, 100),
        ]],
    );
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, (TxIndex::Input(1), TxOutcome::Success)]
    );
    // Every input transaction keeps its place in the changes, a left-out one with none.
    let txs = &outcome.state_diff.blocks[0].txs;
    assert_eq!(txs.len(), 3);
    assert_eq!(
        (txs[0].clone(), txs[2].clone()),
        (Default::default(), Default::default())
    );
    assert_ne!(txs[1], Default::default());
}

#[test]
fn signature_verifier_invariants_gate_on_zone_t14() {
    let tx = call(
        0,
        SIGNATURE_VERIFIER_ADDRESS,
        ISignatureVerifier::recoverCall {
            hash: B256::repeat_byte(0xAA),
            signature: Bytes::new(),
        }
        .abi_encode(),
    );
    let t13 = execute(TempoHardfork::T13, l1(true), vec![vec![tx.clone()]]);
    assert!(
        t13.invariant_counts
            .get("TEMPO-SV-SIZE")
            .is_none_or(|c| c.armed == 0)
    );

    let t14 = execute(TempoHardfork::T14, l1(true), vec![vec![tx]]);
    assert_eq!(t14.invariant_counts["TEMPO-SV-SIZE"].armed, 1);
}

#[test]
fn l1_mirrored_policy_and_finite_outbox_allowance_hold_on_zones() {
    // Clear zone-local transfer_policy_id (0 = reject-all) and bind ALLOW_ALL on L1 TIP-403.
    let mut state = pre_state();
    let policy_slot = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS)
        .transfer_policy_id
        .slot();
    state
        .accounts
        .get_mut(&PATH_USD_ADDRESS)
        .unwrap()
        .storage
        .insert(policy_slot, U256::ZERO);

    let mut l1_state = l1(true);
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        TIP403Registry::new().set_token_transfer_policy(PATH_USD_ADDRESS, ALLOW_ALL_POLICY_ID)
    })
    .unwrap();
    for (account, slot, value) in storage.into_storage() {
        l1_state
            .storage
            .entry(account)
            .or_default()
            .insert(slot, value);
    }

    let mut input = blockchain(
        TempoHardfork::T15,
        vec![vec![
            transfer(0, RECIPIENT, 100),
            call(
                1,
                PATH_USD_ADDRESS,
                ITIP20::approveCall {
                    spender: ZONE_OUTBOX_ADDRESS,
                    amount: U256::from(500u64),
                }
                .abi_encode(),
            ),
            call(
                2,
                ZONE_OUTBOX_ADDRESS,
                IZoneOutbox::requestWithdrawal_0Call {
                    token: PATH_USD_ADDRESS,
                    to: SENDER,
                    amount: 100,
                    memo: B256::ZERO,
                    gasLimit: 0,
                    zoneFallbackRecipient: SENDER,
                    data: Bytes::new(),
                    revealTo: Bytes::new(),
                }
                .abi_encode(),
            ),
        ]],
    );
    input.pre_state = PreState::Genesis(state);
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1_state),
        input: TempoHarnessInput::Blockchain(input),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            (TxIndex::Input(1), TxOutcome::Success),
            (TxIndex::Input(2), TxOutcome::Success),
            (TxIndex::Synthesized(1), TxOutcome::Success),
        ]
    );
    assert_eq!(outcome.invariant_failures, []);
    assert!(outcome.invariant_counts["TEMPO-TIP20-POLICY"].armed > 0);
    assert!(outcome.invariant_counts["TEMPO-TIP20-ALLOWANCE"].armed > 0);
}

#[test]
fn an_l1_commitment_on_an_address_the_zone_does_not_reserve_is_mirrored() {
    // 0x1c00..04 is no zone predeploy, and ZoneIdentity only becomes one at T15, so at T14 the
    // zone reads Tempo's commitment for both as for any account.
    let unused = address!("1c00000000000000000000000000000000000004");
    let identity = zone_primitives::constants::ZONE_IDENTITY_ADDRESS;
    for fork in [TempoHardfork::T14, TempoHardfork::T15] {
        let mut l1 = l1(true);
        l1.commitments.insert(unused, B256::repeat_byte(0x22));
        if fork == TempoHardfork::T14 {
            l1.commitments.insert(identity, B256::repeat_byte(0x33));
        }
        let outcome = execute(fork, l1, vec![vec![transfer(0, RECIPIENT, 100)]]);
        let counts = &outcome.invariant_counts["TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR"];
        assert!(counts.armed > 0, "{fork:?}: {counts:?}");
    }
}

#[test]
fn an_address_reserved_from_t15_stops_reading_its_commitment_at_the_fork() {
    // ZoneIdentity reads Tempo's commitment at T14 and becomes a precompile at T15, while the zone
    // stays at the same Tempo block.
    let mut l1 = l1(true);
    l1.commitments
        .insert(ZONE_IDENTITY_ADDRESS, B256::repeat_byte(0x33));
    let mut input = blockchain(
        TempoHardfork::T14,
        vec![
            vec![transfer(0, RECIPIENT, 100)],
            vec![transfer(1, RECIPIENT, 100)],
        ],
    );
    let t15 = context(TempoHardfork::T15, 1);
    input
        .chain_spec
        .hardforks
        .insert(TempoHardfork::T15, t15.timestamp);
    input.blocks.as_mut_slice()[1].header = BlockHeaderInput::Context(t15);
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1),
        input: TempoHarnessInput::Blockchain(input),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    let counts = &outcome.invariant_counts["TEMPO-ZONE-ACCOUNT-COMMITMENT-ANCHORED"];
    assert!(counts.armed > 0, "{counts:?}");
}

#[test]
fn a_zone_create_onto_a_committed_address_deploys_nothing() {
    // The zone deploys no code, neither by CREATE nor by delegation, so an account Tempo holds a
    // commitment for never gains zone code mid-run; the checks still skip one that does.
    let deployed = SENDER.create(0);
    let mut l1 = l1(true);
    l1.commitments.insert(deployed, B256::repeat_byte(0x44));
    // Init code returning the one-byte runtime code `STOP`.
    let create = TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(chain_id()),
            nonce: 0,
            gas_price: 0,
            gas_limit: 10_000_000,
            to: TxKind::Create,
            value: U256::ZERO,
            input: bytes!("600060005360016000f3"),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into();
    let input = TempoHarnessInput::Blockchain(blockchain(TempoHardfork::T15, vec![vec![create]]));
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1),
        input,
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    // The harness builds the block, so the zone leaves the CREATE out rather than rejecting it.
    assert_eq!(rejection, None);
    assert_eq!(receipts(&outcome), [ADVANCED]);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
}

#[test]
fn a_migrated_access_key_signs_under_its_primitive_grant_on_the_zone() {
    // A parent holds a primitive (Secp256k1) grant for an access key that later migrated on Tempo.
    // On a zone, the migrated access key signs with a 0x05 configurable-account signature, which
    // execution accepts via Tempo's mirrored commitment and TEMPO-ZONE-ACCOUNT-ACCESS-KEY-TYPE
    // judges against that same commitment.
    let key_id = address!("00000000000000000000000000000000000000c3");
    let owner = PrivateKeySigner::from_slice(&[0x42; 32]).unwrap();
    let config = ConfigurableAccountConfig {
        salt: B256::repeat_byte(0x55),
        version: 1,
        threshold: 1,
        owners: vec![ConfigurableAccountOwner {
            owner: owner.address(),
            weight: 1,
        }],
    };
    let mut l1 = l1(true);
    l1.commitments.insert(key_id, config.commitment().unwrap());

    // Seed the primitive grant as it existed before the access key migrated on Tempo.
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
    StorageCtx::enter(&mut storage, || {
        let mut keychain = AccountKeychain::new();
        keychain.set_tx_origin(SENDER)?;
        keychain.authorize_key(
            SENDER,
            key_id,
            IAccountKeychain::SignatureType::Secp256k1,
            IAccountKeychain::KeyRestrictions {
                expiry: u64::MAX,
                enforceLimits: false,
                limits: Vec::new(),
                allowAnyCalls: true,
                allowedCalls: Vec::new(),
            },
            None,
        )
    })
    .unwrap();
    let mut keychain = genesis_account(ACCOUNT_KEYCHAIN_ADDRESS);
    for (address, slot, value) in storage.into_storage() {
        assert_eq!(address, ACCOUNT_KEYCHAIN_ADDRESS);
        keychain.storage.insert(slot, value);
    }

    let aa = TempoTransaction {
        chain_id: chain_id(),
        nonce: 0,
        gas_limit: 10_000_000,
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![Call {
            to: TxKind::Call(PATH_USD_ADDRESS),
            value: U256::ZERO,
            input: ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::from(100),
            }
            .abi_encode()
            .into(),
        }],
        ..Default::default()
    };
    let keychain_digest = KeychainSignature::signing_hash(aa.signature_hash(), SENDER);
    let digest = configurable_account_digest(keychain_digest, key_id, config.version);
    let approval = PrimitiveSignature::Secp256k1(owner.sign_hash_sync(&digest).unwrap());
    let signature = TempoSignature::Keychain(KeychainSignature::new(
        SENDER,
        ConfigurableAccountSignature::try_new(key_id, config, vec![approval]).unwrap(),
    ));
    let delegated = TempoTxEnvelope::AA(aa.into_signed(signature))
        .encoded_2718()
        .into();

    let mut input = blockchain(TempoHardfork::T15, vec![vec![delegated]]);
    let PreState::Genesis(state) = &mut input.pre_state else {
        panic!("blockchain builds a genesis pre-state");
    };
    state.accounts.insert(ACCOUNT_KEYCHAIN_ADDRESS, keychain);
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1),
        input: TempoHarnessInput::Blockchain(input),
        forged: Vec::new(),
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    assert_eq!(
        receipts(&outcome),
        vec![ADVANCED, (TxIndex::Input(0), TxOutcome::Success)]
    );
    let access_key_type = &outcome.invariant_counts["TEMPO-ZONE-ACCOUNT-ACCESS-KEY-TYPE"];
    assert!(access_key_type.armed > 0, "{access_key_type:?}");
    let quorum = &outcome.invariant_counts["TEMPO-ZONE-ACCOUNT-QUORUM-COMMITMENT"];
    assert!(quorum.armed > 0, "{quorum:?}");
}

#[test]
fn the_account_checks_watch_senders_the_harness_recovers() {
    let signer = PrivateKeySigner::from_slice(&[0x42; 32]).unwrap();
    let tx = TxLegacy {
        chain_id: Some(chain_id()),
        gas_limit: 10_000_000,
        to: TxKind::Call(PATH_USD_ADDRESS),
        ..Default::default()
    };
    let signature = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
    let tx: Bytes = TempoTxEnvelope::Legacy(tx.into_signed(signature))
        .encoded_2718()
        .into();
    let mut input = blockchain(TempoHardfork::T15, vec![vec![tx.clone()]]);
    input.blocks.as_mut_slice()[0].senders.clear();
    let (senders, _) = crate::watched(&TempoHarnessInput::Blockchain(input.clone()));
    assert_eq!(senders, vec![signer.address()]);
    let state = TempoHarnessInput::State(TempoStateInput {
        chain_spec: input.chain_spec,
        pre_state: pre_state(),
        block_context: context(TempoHardfork::T15, 0),
        tx,
        sender: None,
    });
    assert_eq!(crate::watched(&state).0, vec![signer.address()]);
}

#[test]
fn the_first_step_of_a_run_is_judged_against_the_pre_state() {
    let outcome = execute(
        TempoHardfork::T15,
        l1(true),
        vec![vec![transfer(0, RECIPIENT, 100)]],
    );
    // The block's pre-execution changes, advanceTempo, the transfer and the post-execution
    // changes, the first judged against the zone the pre-state shows.
    for id in [
        "TEMPO-ZONE-ACCOUNT-ANCHOR-ADVANCE",
        "TEMPO-ZONE-ACCOUNT-NO-WRITE",
    ] {
        let counts = &outcome.invariant_counts[id];
        assert_eq!((counts.evaluated, counts.armed), (4, 4), "{id}");
    }
}

/// The zone's sequencer on the Tempo dev chain: the ZoneFactory's owner, which creates the zone.
const SEQUENCER: Address = address!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
/// What a deposit escrows on Tempo. The fresh portal charges no deposit fee.
const DEPOSIT: u64 = 100_000;

/// A transaction to `to` on the Tempo chain [`tempo_chain`] builds, with up to `gas_limit` gas.
fn tempo_call(nonce: u64, to: Address, input: Vec<u8>, gas_limit: u64) -> Bytes {
    TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(1_337),
            nonce,
            gas_price: 0,
            gas_limit,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input: input.into(),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into()
}

/// The compressed public key of the secp256k1 private key `secret`: its x coordinate and the
/// parity byte, 0x02 or 0x03.
fn public_key(secret: B256) -> (B256, u8) {
    let key = k256::ecdsa::SigningKey::from_slice(secret.as_slice()).unwrap();
    let point = key.verifying_key().to_encoded_point(true);
    let bytes = point.as_bytes();
    (B256::from_slice(&bytes[1..]), bytes[0])
}

/// `setSequencerEncryptionKey` registering `secret` on the zone's portal, with the proof of
/// possession the portal checks: a signature over `keccak256(abi.encode(portal, x, yParity))`.
fn register_encryption_key(nonce: u64, secret: B256) -> Bytes {
    let portal = portal_address(ZONE_ID);
    let (x, y_parity) = public_key(secret);
    let message = keccak256((portal, x, U256::from(y_parity)).abi_encode());
    let key = k256::ecdsa::SigningKey::from_slice(secret.as_slice()).unwrap();
    let (signature, recovery) = key.sign_prehash_recoverable(message.as_slice()).unwrap();
    let (r, s) = signature.split_bytes();
    let register = ZonePortal::setSequencerEncryptionKeyCall {
        x,
        yParity: y_parity,
        popV: 27 + recovery.to_byte(),
        popR: B256::from_slice(&r),
        popS: B256::from_slice(&s),
    };
    tempo_call(nonce, portal, register.abi_encode(), 2_000_000)
}

/// The Tempo dev chain's genesis account at `address`.
fn tempo_genesis_account(address: Address) -> AccountInput {
    let account = &tempo_chainspec::spec::DEV.inner.genesis.alloc[&address];
    AccountInput {
        balance: account.balance,
        nonce: account.nonce.unwrap_or_default(),
        code: account.code.clone().unwrap_or_default(),
        storage: account
            .storage
            .iter()
            .flatten()
            .map(|(slot, value)| ((*slot).into(), (*value).into()))
            .collect(),
    }
}

/// `ZonePortal.depositEncrypted` from [`SENDER`] at `nonce`: [`DEPOSIT`] pathUSD for [`RECIPIENT`],
/// encrypted to the public key of `key` under the portal's first key index.
fn tempo_deposit(nonce: u64, key: B256) -> Bytes {
    let portal = portal_address(ZONE_ID);
    let (x, y_parity) = public_key(key);
    let encrypted = encrypt_deposit(
        &x,
        y_parity,
        RECIPIENT,
        B256::ZERO,
        SENDER,
        portal,
        U256::ZERO,
    )
    .expect("the deposit encrypts");
    let deposit = ZonePortal::depositEncryptedCall {
        token: PATH_USD_ADDRESS,
        amount: DEPOSIT.into(),
        keyIndex: U256::ZERO,
        encrypted: DepositPayload {
            ephemeralPubkeyX: encrypted.eph_pub_x,
            ephemeralPubkeyYParity: encrypted.eph_pub_y_parity,
            ciphertext: encrypted.ciphertext.into(),
            nonce: encrypted.nonce.into(),
            tag: encrypted.tag.into(),
        },
        tempoRefundRecipient: SENDER,
    };
    tempo_call(nonce, portal, deposit.abi_encode(), 2_000_000)
}

/// A Tempo chain of `blocks` blocks at T15 whose first creates zone 1 with [`SEQUENCER`],
/// registers `encryption_key` on its portal, and deposits [`DEPOSIT`] pathUSD from [`SENDER`],
/// funded on Tempo, encrypted to `deposit_key` for [`RECIPIENT`]. The rest are empty.
fn tempo_deposit_chain(
    encryption_key: B256,
    deposit_key: B256,
    blocks: usize,
) -> TempoBlockchainInput {
    let migrate = ITIP403Registry::migrateTransferPolicyIdsCall {
        tokens: vec![PATH_USD_ADDRESS],
    };
    let create = IZoneFactory::createZoneCall {
        params: IZoneFactory::CreateZoneParams {
            initialToken: PATH_USD_ADDRESS,
            accessMode: false,
            gatewayMode: false,
            allowedAccounts: Vec::new(),
            zoneGateways: Vec::new(),
            admin: SEQUENCER,
            sequencers: vec![SEQUENCER],
            threshold: 1,
            rpcUrl: String::new(),
        },
    };
    let approve = ITIP20::approveCall {
        spender: portal_address(ZONE_ID),
        amount: U256::MAX,
    };

    let mut tempo = tempo_chain(TempoHardfork::T15, blocks);
    let funds = U256::from(FUNDS) * U256::from(FUNDS);
    let mut path_usd = tempo_genesis_account(PATH_USD_ADDRESS);
    path_usd
        .storage
        .insert(SENDER.mapping_slot(BALANCES), funds);
    *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += funds;
    tempo.pre_state = PreState::Genesis(StateInput {
        accounts: BTreeMap::from([(PATH_USD_ADDRESS, path_usd)]),
    });
    let mut chain = tempo.blocks.as_slice().to_vec();
    chain[0].txs = vec![
        // A zone's initial token needs its transfer policy in the registry, which the dev genesis
        // leaves on pathUSD.
        tempo_call(0, TIP403_REGISTRY_ADDRESS, migrate.abi_encode(), 2_000_000),
        // Creating a zone costs 15M gas; the block's 30M fits the rest.
        tempo_call(1, ZONE_FACTORY_ADDRESS, create.abi_encode(), 20_000_000),
        register_encryption_key(2, encryption_key),
        tempo_call(0, PATH_USD_ADDRESS, approve.abi_encode(), 2_000_000),
        tempo_deposit(1, deposit_key),
    ];
    chain[0].senders = vec![SEQUENCER, SEQUENCER, SEQUENCER, SENDER, SENDER];
    tempo.blocks = chain.try_into().expect("Tempo keeps its blocks");
    tempo
}

/// `account`'s pathUSD balance in `outcome`'s final state, zero when it holds none.
fn path_usd_balance(outcome: &TempoExecutionOutcome, account: Address) -> U256 {
    outcome
        .final_state
        .accounts
        .get(&PATH_USD_ADDRESS)
        .and_then(|token| token.storage.get(&account.mapping_slot(BALANCES)))
        .copied()
        .unwrap_or_default()
}

#[test]
fn a_deposit_on_tempo_reaches_the_zone_as_its_sequencer_decrypts_it() {
    let tempo = tempo_deposit_chain(SEQUENCER_ENCRYPTION_KEY, SEQUENCER_ENCRYPTION_KEY, 2);
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![]]);
    let (outcome, rejection) = on_chain(tempo, zone);
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // The first zone block imports Tempo block 1, minting the deposit to the decrypted recipient,
    // and closes with the batch the sequencer finalizes in each block that imports deposits.
    assert_eq!(receipts(&outcome), [ADVANCED, FINALIZED, ADVANCED]);
    assert_eq!(path_usd_balance(&outcome, RECIPIENT), U256::from(DEPOSIT));
}

#[test]
fn forged_advances_over_a_tempo_deposit_are_judged_and_answered() {
    let tempo = tempo_deposit_chain(SEQUENCER_ENCRYPTION_KEY, SEQUENCER_ENCRYPTION_KEY, 2);
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![]]);
    let forged = [
        AdvanceFault::CorruptProofs,
        AdvanceFault::DropDeposit,
        AdvanceFault::WrongParent,
    ]
    .map(|fault| ForgedAdvance {
        block: 1,
        fault,
        entry: 0,
    })
    .to_vec();
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::Chain(tempo),
        input: TempoHarnessInput::Blockchain(zone),
        forged,
        checkpoints: Vec::new(),
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // Each forged call is simulated before the block's own and judged; none commits.
    let counts = &outcome.invariant_counts["TEMPO-ZONE-FORGED-ADVANCE"];
    assert_eq!((counts.armed, counts.fired), (3, 0));
    assert_eq!(receipts(&outcome), [ADVANCED, FINALIZED, ADVANCED]);
    assert_eq!(path_usd_balance(&outcome, RECIPIENT), U256::from(DEPOSIT));
}

#[test]
fn a_deposit_the_sequencer_cannot_decrypt_is_returned_to_tempo() {
    // Encrypted to another key than the one the portal names, so the sequencer proves the failure.
    let other = b256!("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
    let tempo = tempo_deposit_chain(SEQUENCER_ENCRYPTION_KEY, other, 2);
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![]]);
    let (outcome, rejection) = on_chain(tempo, zone);
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    assert_eq!(receipts(&outcome), [ADVANCED, FINALIZED, ADVANCED]);
    assert_eq!(path_usd_balance(&outcome, RECIPIENT), U256::ZERO);
    // The zone queues the whole deposit back to its Tempo refund recipient.
    let refunds = outcome
        .receipts
        .iter()
        .flat_map(|receipt| &receipt.logs)
        .filter(|log| log.address == ZONE_OUTBOX_ADDRESS)
        .filter_map(|log| IZoneOutbox::WithdrawalRequested::decode_log(log).ok())
        .map(|event| (event.to, event.amount))
        .collect::<Vec<_>>();
    assert_eq!(refunds, [(SENDER, u128::from(DEPOSIT))]);
}

#[test]
fn a_zone_stops_at_a_tempo_block_registering_a_key_its_sequencer_does_not_hold() {
    let other = b256!("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
    let tempo = tempo_deposit_chain(other, other, 2);
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![]]);
    let (outcome, rejection) = on_chain(tempo, zone);
    let reason = rejection.expect("the zone cannot import the block");
    assert!(
        reason.reason().contains("cannot import Tempo block 1"),
        "{}",
        reason.reason()
    );
    assert!(outcome.receipts.is_empty());
}

/// Prints each receipt of the bincode `ZoneHarnessInput` at `ZONE_INPUT`, with halt reasons:
/// `ZONE_INPUT=input.bin cargo test -p zone-fuzz-harness replay_zone_input -- --ignored --nocapture`.
#[test]
#[ignore = "needs ZONE_INPUT"]
fn replay_zone_input() {
    // Fuzzers sign with mocks, so accept them as the fuzzer's harness did.
    assert_ne!(
        crate::tempo_fuzz_enable_mock_crypto_v1(),
        0,
        "mocks are enabled"
    );
    let bytes = std::fs::read(std::env::var("ZONE_INPUT").expect("ZONE_INPUT")).unwrap();
    let input: ZoneHarnessInput = bincode::deserialize(&bytes).unwrap();
    if std::env::var_os("ZONE_INPUT_DEBUG").is_some() {
        println!("{:#?}", input.input);
    }
    let (outcome, rejection) = run(input);
    println!("rejection: {rejection:?}");
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else {
        panic!("not a blockchain outcome");
    };
    for receipt in &outcome.receipts {
        println!(
            "block {} tx {:?}: {:?} gas {:?} output 0x{}",
            receipt.block_index,
            receipt.tx,
            receipt.outcome,
            receipt.gas,
            alloy_primitives::hex::encode(&receipt.output)
        );
    }
    println!("invariant failures: {:#?}", outcome.invariant_failures);
}

#[test]
fn deposits_past_a_t15_import_range_reach_the_zone_with_the_next_import() {
    // Block 1 appends one entry and Tempo blocks 2 to 9 append 30 each, as many as the general
    // gas lane fits at the deposit gas floor. Zone block 2 only checkpoints blocks 2 to 9, so
    // block 10's import owes 240 entries: more than a T15 import takes.
    let per_block: u64 = 30;
    let deposit_blocks: u64 = 8;
    let deposits = per_block * deposit_blocks;
    let mut tempo = tempo_deposit_chain(
        SEQUENCER_ENCRYPTION_KEY,
        SEQUENCER_ENCRYPTION_KEY,
        deposit_blocks as usize + 3,
    );
    let mut chain = tempo.blocks.as_slice().to_vec();
    for block in 0..deposit_blocks {
        let tempo_block = &mut chain[block as usize + 1];
        tempo_block.txs = (0..per_block)
            .map(|index| tempo_deposit(2 + block * per_block + index, SEQUENCER_ENCRYPTION_KEY))
            .collect();
        tempo_block.senders = vec![SENDER; per_block as usize];
        tempo_block.header = BlockHeaderInput::Context(BlockContextInput {
            gas_limit: 2_000_000 * per_block,
            ..context(TempoHardfork::T15, block + 1)
        });
    }
    tempo.blocks = chain.try_into().expect("Tempo keeps its blocks");
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![], vec![], vec![]]);
    let input = ZoneHarnessInput {
        l1: L1Input::Chain(tempo),
        input: TempoHarnessInput::Blockchain(zone),
        forged: Vec::new(),
        checkpoints: vec![CheckpointOnly {
            block: 2,
            headers: deposit_blocks as u16,
        }],
    };
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(input) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // Zone block 2 only checkpoints, so it finalizes nothing.
    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED, FINALIZED, ADVANCED, ADVANCED, FINALIZED, ADVANCED, FINALIZED
        ]
    );
    // Block 10's import takes the entries up to the first checkpoint, at entry 230; block 11's
    // takes the 11 it deferred.
    assert_eq!(imports(&outcome), [(1, 1), (10, 229), (11, 11)]);
    // Every deposit reaches the recipient.
    assert_eq!(
        path_usd_balance(&outcome, RECIPIENT),
        U256::from(DEPOSIT * (deposits + 1))
    );
}

/// The Tempo block number the zone in `outcome` last imported.
fn tempo_number(outcome: &TempoExecutionOutcome) -> Option<U256> {
    outcome
        .final_state
        .accounts
        .get(&TEMPO_STATE_ADDRESS)
        .and_then(|account| account.storage.get(&TEMPO_BLOCK_NUMBER_SLOT))
        .copied()
}

/// Each Tempo block a full zone block imported, with the deposits it processed.
fn imports(outcome: &TempoExecutionOutcome) -> Vec<(u64, u64)> {
    outcome
        .receipts
        .iter()
        .flat_map(|receipt| &receipt.logs)
        .filter(|log| log.address == ZONE_INBOX_ADDRESS)
        .filter_map(|log| TempoAdvanced::decode_log(log).ok())
        .map(|event| (event.tempoBlockNumber, event.depositsProcessed.to::<u64>()))
        .collect()
}

#[test]
fn a_checkpoint_only_block_imports_made_up_headers_and_nothing_else() {
    let input =
        TempoHarnessInput::Blockchain(blockchain(TempoHardfork::T15, vec![vec![], vec![], vec![]]));
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput {
        l1: L1Input::State(l1(true)),
        input,
        forged: Vec::new(),
        // The first block is always full, so its directive is ignored.
        checkpoints: vec![
            CheckpointOnly {
                block: 1,
                headers: 2,
            },
            CheckpointOnly {
                block: 2,
                headers: 3,
            },
        ],
    }) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // The checkpoint-only block holds only its advanceTempoHeaders; the full block after it
    // finalizes a batch, as the sequencer's first full block after checkpoints does.
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, ADVANCED, ADVANCED, FINALIZED]
    );
    assert_eq!(imports(&outcome), [(1, 0), (5, 0)]);
    assert_eq!(tempo_number(&outcome), Some(U256::from(5)));
    assert!(outcome.invariant_counts["TEMPO-ZONE-CHECKPOINT-ONLY"].evaluated > 0);
}

#[test]
fn a_deposit_a_checkpoint_only_block_skips_reaches_the_zone_with_the_next_full_import() {
    let mut tempo = tempo_deposit_chain(SEQUENCER_ENCRYPTION_KEY, SEQUENCER_ENCRYPTION_KEY, 5);
    // Tempo block 2 deposits, after block 1 set the zone up.
    let mut chain = tempo.blocks.as_slice().to_vec();
    let deposit = chain[0].txs.pop().expect("block 1 deposits");
    chain[0].senders.pop();
    chain[1].txs = vec![deposit];
    chain[1].senders = vec![SENDER];
    tempo.blocks = chain.try_into().expect("Tempo keeps its blocks");
    let zone = blockchain(TempoHardfork::T15, vec![vec![], vec![], vec![]]);
    let input = ZoneHarnessInput {
        l1: L1Input::Chain(tempo),
        input: TempoHarnessInput::Blockchain(zone),
        forged: Vec::new(),
        // Asks for more headers than the chain can spare and still anchor zone block 3.
        checkpoints: vec![CheckpointOnly {
            block: 2,
            headers: 9,
        }],
    };
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(input) else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:#?}",
        outcome.invariant_failures
    );
    // Zone block 2 checkpoints Tempo blocks 2 to 4, leaving block 5 for zone block 3, whose import
    // takes the deposit block 2 made.
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, ADVANCED, ADVANCED, FINALIZED]
    );
    assert_eq!(imports(&outcome), [(1, 0), (5, 1)]);
    assert_eq!(path_usd_balance(&outcome, RECIPIENT), U256::from(DEPOSIT));
}
