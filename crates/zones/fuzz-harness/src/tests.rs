use std::collections::BTreeMap;

use alloy_consensus::{SignableTransaction as _, TxLegacy, crypto::secp256k1::sign_message};
use alloy_eips::Encodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, bytes};
use alloy_sol_types::SolCall as _;
use bincode::Options as _;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        IAccountKeychain::{self, KeyRestrictions, SignatureType},
        ISignatureVerifier, ITIP20, PATH_USD_ADDRESS, SIGNATURE_VERIFIER_ADDRESS,
    },
    zones::{IZoneOutbox, ZONE_IDENTITY_ADDRESS, ZONE_OUTBOX_ADDRESS},
};
use tempo_fuzz_engine::{Area, Engine, ffi::bincode_options};
use tempo_fuzz_types::{
    AccountInput, BlockContextInput, BlockHeaderInput, ChainSpecInput, ErrorClass, FUZZ_ACCEPT,
    PreState, StateInput, TYPED_HARNESS_SCHEMA_VERSION, TempoBlock, TempoBlockchainInput,
    TempoExecutionOutcome, TempoHarnessCapabilities, TempoHarnessInput, TempoHarnessOutcome,
    TxIndex, TxOutcome, TxReceiptOutput,
};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    account_keychain::{AccountKeychain, SpendingLimitState, slots},
    storage::{
        Handler as _, Mapping, StorageCtx, StorageKey as _, hashmap::HashMapStorageProvider,
    },
    tip20::{
        TIP20Token,
        slots::{BALANCES, TOTAL_SUPPLY},
    },
    tip403_registry::{ALLOW_ALL_POLICY_ID, TIP403Registry},
    zone_factory::{ZonePortalStorage, portal::PortalTokenConfig, portal_address},
};
use tempo_primitives::{
    TempoTxEnvelope,
    test_utils::signers,
    transaction::{
        Call, KeychainSignature, TEMPO_GAS_PRICE_SCALING_FACTOR, TempoTransaction,
        calc_gas_balance_spending, tt_signature::TempoSignature,
    },
};
use test_case::test_case;
use zone_precompiles::{
    tempo_state::TEMPO_BLOCK_NUMBER_SLOT,
    zone_identity::{L1Policy, ZoneIdentity},
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, zone_chain_id};

use crate::{L1StateInput, Zone, ZoneHarnessInput, engine::GENESIS, run};

const ZONE_ID: u32 = 1;
const SENDER: Address = address!("00000000000000000000000000000000000000a1");
const RECIPIENT: Address = address!("00000000000000000000000000000000000000b2");
const FUNDS: u64 = 1_000_000;

/// The receipt of the `advanceTempo` that opens a block whose header the harness built.
const ADVANCED: (TxIndex, TxOutcome) = (TxIndex::Synthesized(0), TxOutcome::Success);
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
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let mut portal = ZonePortalStorage::new(portal_address(ZONE_ID));
        portal.identity_enforced.write(enforced)?;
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
    let input = TempoHarnessInput::Blockchain(blockchain(fork, blocks));
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) = run(ZoneHarnessInput { l1, input })
    else {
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
        let lane_limits = &outcome.invariant_counts["TEMPO-BLOCK-LANE-LIMITS"];
        assert_eq!(lane_limits.armed, 2, "{fork:?}");
    }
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
    // The Tempo protocol invariants judge zone steps, not only Tempo L1's.
    for id in ["TEMPO-TIP20-TRANSFER-EVENTS", "TEMPO-TIP20-SUPPLY-BALANCES"] {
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

    for (fork, enabled) in [(TempoHardfork::T14, true), (TempoHardfork::T15, false)] {
        let outcome = execute(fork, l1(enabled), vec![vec![transfer(0, RECIPIENT, 100)]]);
        let reverted = [ADVANCED, (TxIndex::Input(0), TxOutcome::Revert)];
        assert_eq!(receipts(&outcome), reverted, "{fork:?} enabled={enabled}");
    }
}

#[test]
fn a_reverted_zone_tx_keeps_only_its_fee_settlement() {
    // The fee escrow leaves too little for the transfer, so the call reverts after paying.
    let overspend = TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(chain_id()),
            gas_price: TEMPO_GAS_PRICE_SCALING_FACTOR.to(),
            gas_limit: 500_000,
            to: TxKind::Call(PATH_USD_ADDRESS),
            input: ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::from(FUNDS),
            }
            .abi_encode()
            .into(),
            ..Default::default()
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into();
    let mut input = blockchain(TempoHardfork::T15, vec![vec![overspend]]);
    input.blocks.as_mut_slice()[0].header = BlockHeaderInput::Context(BlockContextInput {
        beneficiary: RECIPIENT,
        ..context(TempoHardfork::T15, 0)
    });
    let (outcome, rejection) = run(ZoneHarnessInput {
        l1: l1(true),
        input: TempoHarnessInput::Blockchain(input),
    });
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else {
        panic!("{rejection:?}")
    };
    assert_eq!(rejection, None, "{:?}", outcome.error);
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(
        receipts(&outcome),
        [ADVANCED, (TxIndex::Input(0), TxOutcome::Revert)]
    );
    let rollback = &outcome.invariant_counts["TEMPO-TX-ROLLBACK"];
    assert_eq!((rollback.armed, rollback.fired), (1, 0));
}

#[test]
fn an_access_key_pays_its_zone_fee_from_its_limit() {
    let [key] = signers();
    let limit = U256::from(FUNDS);
    let authorize = IAccountKeychain::authorizeKey_1Call {
        keyId: key.address(),
        signatureType: SignatureType::Secp256k1,
        config: KeyRestrictions::unrestricted().limit(PATH_USD_ADDRESS, limit, 0),
    };
    let amount = U256::from(100);
    let spend = TempoTransaction {
        chain_id: chain_id(),
        nonce: 1,
        gas_limit: 500_000,
        max_fee_per_gas: TEMPO_GAS_PRICE_SCALING_FACTOR.to(),
        max_priority_fee_per_gas: TEMPO_GAS_PRICE_SCALING_FACTOR.to(),
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![Call::new(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount,
            }
            .abi_encode(),
        )],
        ..Default::default()
    };
    let hash = KeychainSignature::signing_hash(spend.signature_hash(), SENDER);
    let signature = sign_message(key.to_bytes(), hash).unwrap();
    let spend = TempoTxEnvelope::AA(spend.into_signed(TempoSignature::Keychain(
        KeychainSignature::new(SENDER, signature),
    )))
    .encoded_2718()
    .into();
    let mut input = blockchain(
        TempoHardfork::T15,
        vec![vec![
            call(0, ACCOUNT_KEYCHAIN_ADDRESS, authorize.abi_encode()),
            spend,
        ]],
    );
    input.blocks.as_mut_slice()[0].header = BlockHeaderInput::Context(BlockContextInput {
        beneficiary: RECIPIENT,
        ..context(TempoHardfork::T15, 0)
    });
    let (outcome, rejection) = run(ZoneHarnessInput {
        l1: l1(true),
        input: TempoHarnessInput::Blockchain(input),
    });
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else {
        panic!("{rejection:?}")
    };
    assert_eq!(rejection, None, "{:?}", outcome.error);
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(
        receipts(&outcome),
        [
            ADVANCED,
            (TxIndex::Input(0), TxOutcome::Success),
            (TxIndex::Input(1), TxOutcome::Success),
        ]
    );
    let refund = &outcome.invariant_counts["TEMPO-KEYCHAIN-FEE-REFUND"];
    assert_eq!((refund.armed, refund.fired), (1, 0));
    let receipt = &outcome.receipts[2];
    let fee = calc_gas_balance_spending(receipt.gas.tx_gas_used(), receipt.effective_gas_price);
    let remaining = Mapping::<B256, Mapping<Address, SpendingLimitState>>::new(
        slots::SPENDING_LIMITS,
        ACCOUNT_KEYCHAIN_ADDRESS,
    )[AccountKeychain::spending_limit_key(SENDER, key.address())][PATH_USD_ADDRESS]
        .remaining
        .slot();
    let left = outcome
        .state_diff
        .total
        .storage
        .iter()
        .find(|change| change.address == ACCOUNT_KEYCHAIN_ADDRESS && change.slot == remaining);
    assert_eq!(left.map(|change| change.after), Some(limit - amount - fee));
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
        l1: l1(true),
        input,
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
fn the_c_abi_takes_a_zone_input_and_reports_zone_capabilities() {
    let input = ZoneHarnessInput {
        l1: l1(true),
        input: TempoHarnessInput::Blockchain(blockchain(
            TempoHardfork::T15,
            vec![vec![transfer(0, RECIPIENT, 100)]],
        )),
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
        l1: l1_state,
        input: TempoHarnessInput::Blockchain(input),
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
