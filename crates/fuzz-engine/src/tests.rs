use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroU64,
    sync::Arc,
};

use alloy_consensus::{
    SignableTransaction, TxLegacy, proofs::calculate_transaction_root, transaction::Recovered,
};
use alloy_eips::{
    Decodable2718, Encodable2718, eip2935::HISTORY_STORAGE_ADDRESS, eip7825::MAX_TX_GAS_LIMIT_OSAKA,
};
use alloy_primitives::{
    Address, B256, Bytes, Keccak256, Signature, TxKind, U256, address, keccak256,
};
use alloy_sol_types::{SolCall, SolError, SolValue as _};
use bincode::Options as _;
use commonware_codec::Encode as _;
use evm2::{
    evm::{AccountInfo, Cache, Database as _},
    interpreter::op as opcode,
};
use invariants_core::Report;
use reth_consensus::HeaderValidator as _;
use reth_evm::{BlockExecutionError, ConfigureEvm as _};
use reth_execution_types::{AccountUpdate, StateUpdate};
use reth_trie_common::{
    TrieAccount,
    root::{state_root_unhashed, storage_root_unhashed},
};
use tempo_chainspec::{
    constants::{
        gas::TEMPO_T1_TX_GAS_LIMIT_CAP,
        moderato::{MODERATO_CHAIN_ID, MODERATO_T1A_TIMESTAMP, MODERATO_T4_TIMESTAMP},
    },
    hardfork::{TempoHardfork, TempoHardforks},
};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, ADDRESS_REGISTRY_ADDRESS, CURRENT_COMMITTEE_ADDRESS,
    IAccountKeychain, IAddressRegistry, INonce, IRolesAuth, ISignatureVerifier, IStablecoinDEX,
    IStorageCredits, ITIP20, ITIP20Factory,
    ITIP403Registry::{self, PolicyType},
    ITIPFeeAMM, IValidatorConfig, IValidatorConfigV2, NONCE_PRECOMPILE_ADDRESS, PATH_USD_ADDRESS,
    SIGNATURE_VERIFIER_ADDRESS, STABLECOIN_DEX_ADDRESS, STORAGE_CREDITS_ADDRESS,
    TIP_FEE_MANAGER_ADDRESS, TIP20_FACTORY_ADDRESS, TIP403_REGISTRY_ADDRESS,
    VALIDATOR_CONFIG_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS, ZONE_VERIFIER_ADDRESS, createTokenCall,
    createTokenWithLogoCall,
};
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_evm::{TempoEvm, TempoEvmConfig, consensus::TempoConsensus};
use tempo_fuzz_types::{
    AccountDiff, AccountInput, BlockContextInput, BlockHeaderInput, ChainSpecInput, ErrorClass,
    HarnessInputKind, InvariantScope, NonEmpty, PreState, StateChanges, StateInput,
    StorageChangeOutput, TempoBlock, TempoBlockchainInput, TempoExecutionOutcome,
    TempoHarnessInput, TempoHarnessOutcome, TempoTransactionInput, TxIndex, TxOutcome,
};
use tempo_invariants::{
    Area, BlockEnv, dex, fee_amm, keychain, signature_verifier, storage, storage_credits, tip20,
    tx, validator_config, virtual_addresses,
};
use tempo_precompiles::{
    storage::StorageKey as _,
    storage_credits::StorageCredits,
    storage_layout,
    tip_fee_manager::{
        amm::{Pool, PoolKey},
        slots as fee_manager_slots,
    },
    tip20::{
        BURN_BLOCKED_ROLE, ISSUER_ROLE, PAUSE_ROLE, UNPAUSE_ROLE,
        slots::{SUPPLY_CAP, TOTAL_SUPPLY},
        tip20_slots,
    },
    tip20_factory::compute_tip20_address,
    validator_config_v2::{VALIDATOR_NS_ADD, VALIDATOR_NS_ROTATE},
};
use tempo_primitives::{
    MasterId, TempoAddressExt, TempoHeader, TempoTxEnvelope, UserTag,
    crypto::mock,
    ed25519::PublicKey,
    is_tip20_prefix,
    transaction::{
        Call, KeyAuthorization, KeychainSignature, SignatureType, SignedKeyAuthorization,
        TEMPO_EXPIRING_NONCE_KEY, TempoTransaction, TokenLimit, calc_gas_balance_spending,
        tt_signature::{
            P256N_HALF, P256SignatureWithPreHash, PrimitiveSignature, SIGNATURE_TYPE_KEYCHAIN,
            SIGNATURE_TYPE_P256, TempoSignature, p256_keypair,
        },
    },
};
use test_case::test_case;

use crate::{
    Chain, Engine, Rejection, Tempo, chain, crypto, execute,
    ffi::bincode_options,
    invariants,
    state::{self, Contracts, Net},
};

/// Dev account 0, funded with pathUSD in the dev genesis.
const SENDER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
const RECIPIENT: Address = address!("00000000000000000000000000000000000000aa");
/// The chain ID of [`ChainSpecInput::default`].
const CHAIN_ID: u64 = MODERATO_CHAIN_ID;
const T4_NOW: u64 = MODERATO_T4_TIMESTAMP + 20;

fn transfer(nonce: u64, amount: u64) -> Bytes {
    tip20_transfer(nonce, RECIPIENT, U256::from(amount), 1_000_000)
}

/// A pathUSD transfer, signed with a placeholder: tests give its sender.
fn tip20_transfer(nonce: u64, to: Address, amount: U256, gas_limit: u64) -> Bytes {
    let input = ITIP20::transferCall { to, amount }.abi_encode();
    call(nonce, PATH_USD_ADDRESS, input.into(), gas_limit)
}

/// An LP mint, from [`SENDER`] to itself, of only validator tokens into the pool of pathUSD and the
/// token after it.
fn mint_lp(nonce: u64) -> Bytes {
    let input = ITIPFeeAMM::mintCall {
        userToken: Address::with_last_byte(1) | PATH_USD_ADDRESS,
        validatorToken: PATH_USD_ADDRESS,
        amountValidatorToken: U256::from(10_000_000u64),
        to: SENDER,
    };
    call(
        nonce,
        TIP_FEE_MANAGER_ADDRESS,
        input.abi_encode().into(),
        2_000_000,
    )
}

/// A call without value, signed with a placeholder: tests give its sender.
fn call(nonce: u64, to: Address, input: Bytes, gas_limit: u64) -> Bytes {
    let tx = TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce,
            gas_price: 0,
            gas_limit,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input,
        }
        .into_signed(Signature::test_signature()),
    );
    tx.encoded_2718().into()
}

fn context(hardfork: TempoHardfork, timestamp: u64) -> BlockContextInput {
    BlockContextInput {
        hardfork,
        timestamp,
        ..Default::default()
    }
}

fn block(header: BlockHeaderInput, txs: Vec<Bytes>) -> TempoBlock {
    let senders = vec![SENDER; txs.len()];
    TempoBlock {
        header,
        txs,
        senders,
    }
}

/// The end-of-block subblocks system transaction a pre-T4 block at `block_number` must end with,
/// sent from `Address::ZERO`.
fn subblocks_system_tx(block_number: u64) -> Bytes {
    let input: Bytes = [&[0xc0u8][..], &U256::from(block_number).to_be_bytes::<32>()]
        .concat()
        .into();
    TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce: 0,
            gas_price: 0,
            gas_limit: 0,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input,
        }
        .into_signed(Signature::new(U256::ZERO, U256::ZERO, false)),
    )
    .encoded_2718()
    .into()
}

/// A block before T4 at `header` holding `txs` from [`SENDER`], closed by the end-of-block
/// system transaction consensus requires there.
fn pre_t4_block(header: BlockContextInput, mut txs: Vec<Bytes>) -> TempoBlock {
    let mut senders = vec![SENDER; txs.len()];
    txs.push(subblocks_system_tx(header.block_number));
    senders.push(Address::ZERO);
    TempoBlock {
        header: BlockHeaderInput::Context(header),
        txs,
        senders,
    }
}

/// A block at T4 holding `txs` from [`SENDER`].
fn t4_block(txs: Vec<Bytes>) -> TempoBlock {
    block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, 0)),
        txs,
    )
}

fn transfer_block() -> TempoBlock {
    t4_block(vec![transfer(0, 7)])
}

/// The header of `t4_block(vec![tx])`, RLP-encoded after `edit`.
fn rlp_header(tx: &Bytes, edit: impl FnOnce(&mut TempoHeader)) -> Vec<u8> {
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let context = BlockHeaderInput::Context(context(TempoHardfork::T4, 0));
    let mut header = chain::header(&spec, &context).unwrap();
    let tx = TempoTxEnvelope::decode_2718_exact(tx).unwrap();
    header.inner.transactions_root = calculate_transaction_root(&[tx]);
    edit(&mut header);
    alloy_rlp::encode(&header)
}

/// `blocks` on `pre_state` on the default chain.
fn input(pre_state: PreState, blocks: Vec<TempoBlock>) -> TempoBlockchainInput {
    TempoBlockchainInput {
        chain_spec: ChainSpecInput::default(),
        pre_state,
        blocks: blocks.try_into().expect("tests execute at least one block"),
    }
}

fn run(pre_state: PreState, blocks: Vec<TempoBlock>) -> TempoExecutionOutcome {
    run_input(input(pre_state, blocks))
}

fn run_input(input: TempoBlockchainInput) -> TempoExecutionOutcome {
    run_on(&Tempo, input).0
}

/// `input`'s outcome on `engine`, and why it stopped short.
fn run_on<E: Engine>(
    engine: &E,
    input: TempoBlockchainInput,
) -> (TempoExecutionOutcome, Option<Rejection>) {
    let (TempoHarnessOutcome::Blockchain(outcome), rejection) =
        execute::run(engine, TempoHarnessInput::Blockchain(input))
    else {
        panic!("a blockchain input has a blockchain outcome");
    };
    assert_eq!(
        rejection.as_ref().map(Rejection::class),
        Some(outcome.error).filter(|error| *error != ErrorClass::None),
        "a rejection explains every error"
    );
    let catalog = invariants::catalog::<E>();
    for id in outcome.invariant_counts.keys() {
        assert!(
            catalog.iter().any(|info| &info.id == id),
            "{id} is counted but not in the catalog"
        );
    }
    (outcome, rejection)
}

/// How many subjects `outcome` judged for `id`, was armed for and found broken.
fn counts(outcome: &TempoExecutionOutcome, id: &str) -> (u64, u64, u64) {
    let counts = outcome.invariant_counts[id];
    (counts.evaluated, counts.armed, counts.fired)
}

/// The storage changes `changes` records at `address`.
fn storage_at(
    changes: &StateChanges,
    address: Address,
) -> impl Iterator<Item = &StorageChangeOutput> {
    changes
        .storage
        .iter()
        .filter(move |change| change.address == address)
}

fn genesis() -> PreState {
    PreState::Genesis(StateInput::default())
}

fn one_account(address: Address, account: AccountInput) -> StateInput {
    StateInput {
        accounts: BTreeMap::from([(address, account)]),
    }
}

fn exact(state: StateInput) -> PreState {
    PreState::Exact {
        state,
        block_hashes: BTreeMap::new(),
    }
}

/// The whole dev genesis state, as an outcome reports it.
fn genesis_state() -> StateInput {
    let db = state::seed(&genesis(), Tempo.genesis()).expect("the dev genesis seeds");
    let cache = db.cache.borrow();
    let accounts = state::after(&cache, &Net::default());
    state::encode(&accounts, &Contracts(&[&cache.contracts]))
}

/// The dev genesis with the accounts of `edits` replaced, as an exact pre-state for `blocks`,
/// listing what they read, as an extractor reading a witness would: every account and slot
/// execution loads, zeros included, with its value before the blocks.
fn exact_genesis(edits: StateInput, blocks: &[TempoBlock]) -> StateInput {
    let spec = Arc::new(chain::chain_spec(&ChainSpecInput::default()).unwrap());
    let db = state::seed(&genesis(), Tempo.genesis()).unwrap();
    for (address, account) in &edits.accounts {
        state::insert(&mut db.cache.borrow_mut(), *address, account).unwrap();
    }
    let blocks: Vec<_> = blocks
        .iter()
        .map(|block| execute::recover_block(spec.as_ref(), block).unwrap())
        .collect();
    let mut outcome = TempoExecutionOutcome::default();
    let (_, _, rejection) = execute::execute_blocks(
        &Tempo,
        &TempoEvmConfig::new(Arc::clone(&spec)),
        &TempoConsensus::new(spec),
        &db,
        &blocks,
        &mut outcome,
    );
    assert_eq!((outcome.error, rejection), (ErrorClass::None, None));

    let mut before = genesis_state();
    before.accounts.extend(edits.accounts);
    let cache = db.cache.borrow();
    let accounts = cache
        .accounts
        .keys()
        .map(|address| {
            let mut listed = before.accounts.get(address).cloned().unwrap_or_default();
            for slot in cache
                .storage
                .get(address)
                .iter()
                .flat_map(|storage| storage.slots.keys())
            {
                listed.storage.entry(*slot).or_insert(U256::ZERO);
            }
            (*address, listed)
        })
        .collect();
    StateInput { accounts }
}

fn path_usd(state: &mut StateInput) -> &mut AccountInput {
    state
        .accounts
        .get_mut(&PATH_USD_ADDRESS)
        .expect("the dev genesis holds pathUSD")
}

/// The state root of `state`, computed independently of the harness.
fn trie_root(state: &StateInput) -> B256 {
    state_root_unhashed(state.accounts.iter().map(|(address, account)| {
        let storage = account
            .storage
            .iter()
            .map(|(slot, value)| (B256::from(*slot), *value));
        let trie_account = TrieAccount {
            nonce: account.nonce,
            balance: account.balance,
            storage_root: storage_root_unhashed(storage),
            code_hash: alloy_primitives::keccak256(&account.code),
            extension: Default::default(),
        };
        (*address, trie_account)
    }))
}

#[test]
fn a_transfer_reports_its_receipt_changes_and_state_root() {
    let outcome = run(genesis(), vec![transfer_block()]);

    assert_eq!(outcome.error, ErrorClass::None);
    assert_eq!(outcome.receipts.len(), 1);
    let receipt = &outcome.receipts[0];
    assert_eq!(receipt.outcome, TxOutcome::Success);
    assert_eq!(receipt.cumulative_gas_used, receipt.gas.tx_gas_used());
    assert_eq!(
        receipt.output,
        Bytes::from(U256::from(1).to_be_bytes::<32>())
    );
    assert_eq!(receipt.logs.len(), 1, "one Transfer event");
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:?}",
        outcome.invariant_failures
    );
    // Only invariants that judged something are counted: the keychain's never apply here.
    assert!(outcome.invariant_counts["TEMPO-TIP20-SUPPLY-BALANCES"].evaluated > 0);
    assert!(
        !outcome
            .invariant_counts
            .contains_key("TEMPO-KEYCHAIN-SPEND-LIMIT")
    );
    assert!(
        outcome
            .invariant_counts
            .values()
            .all(|counts| counts.evaluated > 0)
    );
    // A T4 block runs the checks that apply before T14, not those that apply from it.
    assert!(outcome.invariant_counts["TEMPO-ACCOUNT-FORK-GATED"].evaluated > 0);
    assert!(
        !outcome
            .invariant_counts
            .contains_key("TEMPO-ACCOUNT-ACCESS-KEY-TYPE")
    );
    assert_eq!(
        outcome.invariant_counts["TEMPO-TIP20-SUPPLY-CAP"].evaluated,
        1
    );
    assert_eq!(
        outcome.invariant_counts["TEMPO-TIP20-TRANSFER-EVENTS"].evaluated,
        1
    );
    assert_eq!(counts(&outcome, tx::GAS_LIMIT), (1, 1, 0));

    // The transfer moves two pathUSD balances and creates the sender, which
    // the dev genesis funds only with pathUSD; the block's total includes it all.
    let sender = outcome.state_diff.blocks[0].txs[0]
        .accounts
        .iter()
        .find(|account| account.address == SENDER)
        .expect("the transaction bumps the sender's nonce");
    assert_eq!((sender.exists, sender.nonce), (Some(true), Some(1)));
    assert!(outcome.state_diff.total.accounts.contains(sender));
    let tx_changes = &outcome.state_diff.blocks[0].txs[0];
    let path_usd: Vec<_> = storage_at(tx_changes, PATH_USD_ADDRESS).collect();
    assert_eq!(path_usd.len(), 2, "{tx_changes:?}");
    for change in path_usd {
        assert!(outcome.state_diff.total.storage.contains(change));
    }

    assert_eq!(outcome.state_root, Some(trie_root(&outcome.final_state)));
    assert_ne!(outcome.final_state, genesis_state());
}

#[test]
fn the_dev_genesis_holds_every_invariant_at_every_hardfork() {
    // Unlisted hardforks activate one second apart, so each resolves to its own rules.
    let schedule = ChainSpecInput {
        hardforks: BTreeMap::new(),
        ..Default::default()
    };
    let Chain {
        spec, evm_config, ..
    } = Tempo.chain(&schedule).unwrap();
    let db = state::seed(&genesis(), Tempo.genesis()).unwrap();
    let tokens = genesis_state()
        .accounts
        .keys()
        .filter(|address| is_tip20_prefix(**address))
        .count() as u64;
    for &hardfork in Tempo::HARDFORKS {
        let context = BlockHeaderInput::Context(context(hardfork, 0));
        let header = chain::header(spec.as_ref(), &context).unwrap();
        let env = evm_config.evm_env(&header).unwrap();
        assert_eq!(env.spec, hardfork);
        let (mut failures, mut report) = (Vec::new(), Report::default());
        invariants::check(
            &Tempo,
            &db,
            &evm_config,
            BlockEnv::from_header(&header, Tempo::KIND, env.spec, env.version.chain_id),
            env,
            &InvariantScope::Execution,
            |_| true,
            &[],
            None,
            &invariants::ViewCache::default(),
            &mut failures,
            &mut report,
        );
        assert_eq!(failures, [], "{hardfork:?}");
        assert_eq!(
            report.counts["TEMPO-TIP20-SUPPLY-CAP"].armed, tokens,
            "{hardfork:?}"
        );
    }
}

#[test]
fn a_contract_whose_token_balance_a_step_moved_is_checked_though_unchanged() {
    let dex_custody = |to| {
        let block = t4_block(vec![tip20_transfer(0, to, U256::from(7), 1_000_000)]);
        let outcome = run(genesis(), vec![block]);
        assert_eq!(outcome.invariant_failures, []);
        outcome.invariant_counts.get(dex::DEX_CUSTODY).copied()
    };
    assert!(dex_custody(STABLECOIN_DEX_ADDRESS).is_some_and(|counts| counts.armed > 0));
    assert_eq!(dex_custody(RECIPIENT), None);
}

#[test]
fn changes_that_cancel_out_within_a_block_are_not_in_the_total() {
    // The recipient sends the transfer straight back: both balances end where
    // they started, so only the nonces change overall.
    let back = tip20_transfer(0, SENDER, U256::from(7), 1_000_000);
    let mut block = t4_block(vec![transfer(0, 7), back]);
    block.senders[1] = RECIPIENT;
    let outcome = run(genesis(), vec![block]);
    assert_eq!(outcome.error, ErrorClass::None);

    let path_usd = |changes| storage_at(changes, PATH_USD_ADDRESS).count();
    let txs = &outcome.state_diff.blocks[0].txs;
    assert_eq!((path_usd(&txs[0]), path_usd(&txs[1])), (2, 2));
    assert_eq!(
        path_usd(&outcome.state_diff.total),
        0,
        "{:?}",
        outcome.state_diff.total
    );
    let nonces = outcome
        .state_diff
        .total
        .accounts
        .iter()
        .filter(|account| account.nonce == Some(1));
    assert_eq!(nonces.count(), 2);
}

#[test]
fn receipts_tell_reverts_and_halts_apart() {
    let outcome = |amount, gas_limit| {
        let tx = tip20_transfer(0, RECIPIENT, amount, gas_limit);
        let outcome = run(genesis(), vec![t4_block(vec![tx])]);
        assert_eq!(outcome.error, ErrorClass::None);
        outcome.receipts[0].clone()
    };

    // More than the sender holds: the token reverts with its error.
    let reverted = outcome(U256::MAX, 1_000_000);
    assert_eq!(reverted.outcome, TxOutcome::Revert);
    assert!(!reverted.output.is_empty(), "the revert carries its error");

    // One gas short of what the transfer uses: it starts, and runs out.
    let needed = outcome(U256::from(1), 1_000_000).gas.tx_gas_used();
    let halted = outcome(U256::from(1), needed - 1);
    assert!(matches!(halted.outcome, TxOutcome::Halt(_)), "{halted:?}");
    assert_eq!(halted.gas.tx_gas_used(), needed - 1);
}

#[test]
fn system_calls_are_reported_apart_from_transactions() {
    // EIP-2935 stores the parent hash before the transactions run.
    let tx = transfer(0, 7);
    let rlp = rlp_header(&tx, |header| {
        header.inner.parent_hash = B256::repeat_byte(1)
    });
    let outcome = run(
        genesis(),
        vec![block(BlockHeaderInput::Rlp(rlp.into()), vec![tx])],
    );
    assert_eq!(outcome.error, ErrorClass::None);

    let history = alloy_eips::eip2935::HISTORY_STORAGE_ADDRESS;
    let parent = |changes| {
        storage_at(changes, history).any(|change| change.after == U256::from_be_bytes([1; 32]))
    };
    let steps = &outcome.state_diff.blocks[0];
    assert!(parent(&steps.pre_block), "{:?}", steps.pre_block);
    assert!(!parent(&steps.txs[0]));
    assert!(parent(&outcome.state_diff.total));
}

#[test]
fn an_exact_pre_state_replays_like_the_genesis_it_lists() {
    let from_genesis = run(genesis(), vec![transfer_block()]);
    let replayed = run(
        exact(exact_genesis(StateInput::default(), &[transfer_block()])),
        vec![transfer_block()],
    );

    assert_eq!(replayed.error, ErrorClass::None);
    assert_eq!(replayed.receipts, from_genesis.receipts);
    assert_eq!(replayed.state_diff, from_genesis.state_diff);
    assert_eq!(replayed.final_state, from_genesis.final_state);
    assert_eq!(replayed.state_root, None);
}

#[test]
fn reading_outside_an_exact_pre_state_is_reported() {
    // The sender's balance slot is one the transfer reads.
    let from_genesis = run(genesis(), vec![transfer_block()]);
    let read = storage_at(&from_genesis.state_diff.blocks[0].txs[0], PATH_USD_ADDRESS)
        .next()
        .expect("the transfer changes pathUSD")
        .slot;

    let mut state = exact_genesis(StateInput::default(), &[transfer_block()]);
    path_usd(&mut state).storage.remove(&read);
    let outcome = run(exact(state), vec![transfer_block()]);
    assert_eq!(outcome.error, ErrorClass::IncompletePreState);
    assert!(outcome.receipts.is_empty());
}

#[test]
fn an_exact_pre_state_answers_listed_block_hashes_only() {
    let hash = B256::repeat_byte(7);
    let db = state::seed(
        &PreState::Exact {
            state: StateInput::default(),
            block_hashes: BTreeMap::from([(5, hash)]),
        },
        Tempo.genesis(),
    )
    .unwrap();
    assert_eq!(db.reader().get_block_hash(&U256::from(5)).unwrap(), hash);
    assert!(!db.pre.missed());
    assert!(db.reader().get_block_hash(&U256::from(6)).is_err());
    assert!(db.pre.missed());
}

#[test]
fn an_empty_account_a_transaction_touches_is_destroyed() {
    // An account holding only storage is empty, so EIP-161 removes it, storage
    // and all, once a transaction touches it.
    let ghost = address!("00000000000000000000000000000000000000cc");
    let pre_state = one_account(
        ghost,
        AccountInput {
            storage: BTreeMap::from([(U256::from(1), U256::from(5))]),
            ..Default::default()
        },
    );
    let touch = call(0, ghost, Bytes::new(), 1_000_000);
    let outcome = run(PreState::Genesis(pre_state), vec![t4_block(vec![touch])]);

    assert_eq!(outcome.error, ErrorClass::None);
    assert!(!outcome.final_state.accounts.contains_key(&ghost));
    let destroyed = AccountDiff {
        address: ghost,
        exists: Some(false),
        balance: None,
        nonce: None,
        code: None,
        storage_cleared: true,
    };
    assert!(
        outcome.state_diff.blocks[0].txs[0]
            .accounts
            .contains(&destroyed)
    );
    assert!(outcome.state_diff.total.accounts.contains(&destroyed));
}

#[test]
fn a_recreated_account_keeps_none_of_its_earlier_slots() {
    let mut pre = Cache::default();
    pre.accounts.insert(RECIPIENT, Some(AccountInfo::default()));
    pre.storage
        .entry(RECIPIENT)
        .or_default()
        .slots
        .insert(U256::from(1), U256::from(5));
    let recreated = StateUpdate {
        accounts: vec![AccountUpdate {
            address: RECIPIENT,
            original: Some(AccountInfo::default()),
            current: Some(AccountInfo::default().with_balance(U256::from(1))),
            created: true,
            wiped: true,
            storage: Vec::new(),
        }],
    };

    let after = state::after(&pre, &Net::of([&recreated]));
    assert_eq!(after[&RECIPIENT].info.balance, U256::from(1));
    assert!(after[&RECIPIENT].storage.is_empty());
}

#[test]
fn a_created_account_reads_its_unwritten_slots_as_zero_on_an_exact_pre_state() {
    // The extractor lists the target as empty, a block creates it, and later code reads a slot
    // nothing wrote: the account did not exist before, so the slot is zero rather than missing.
    let db = state::seed(
        &exact(one_account(RECIPIENT, AccountInput::default())),
        Tempo.genesis(),
    )
    .unwrap();
    let created = StateUpdate {
        accounts: vec![AccountUpdate {
            address: RECIPIENT,
            original: None,
            current: Some(AccountInfo::default().with_balance(U256::from(1))),
            created: true,
            wiped: false,
            storage: Vec::new(),
        }],
    };
    db.commit(&Net::of([&created]), |_| None);

    let read = db.reader().get_storage(&RECIPIENT, &U256::from(1));
    assert_eq!(read.unwrap(), U256::ZERO);
    assert!(!db.pre.missed());
}

#[test]
fn an_epoch_boundary_block_updates_the_committee_after_its_transactions() {
    // From T8 on, the last block of an epoch carries the DKG outcome that the
    // committee is set from.
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let epoch_length = spec.info.epoch_length().expect("the dev chain has epochs");
    let boundary = |extra_data: Bytes| {
        let mut context = context(TempoHardfork::T13, 0);
        context.block_number = epoch_length.get() - 1;
        context.extra_data = extra_data;
        let block = block(BlockHeaderInput::Context(context), Vec::new());
        run(genesis(), vec![block])
    };
    let outcome = boundary(OnchainDkgOutcome::dealt(1, 3).encode().to_vec().into());
    assert_eq!(outcome.error, ErrorClass::None);
    let committee = |changes| {
        storage_at(changes, CURRENT_COMMITTEE_ADDRESS)
            .next()
            .is_some()
    };
    let steps = &outcome.state_diff.blocks[0];
    assert!(committee(&steps.post_block), "{:?}", steps.post_block);
    assert!(!committee(&steps.pre_block));
    assert!(committee(&outcome.state_diff.total));

    assert_eq!(boundary(Bytes::new()).error, ErrorClass::Rejected);
}

#[test]
fn a_pre_state_that_breaks_an_invariant_is_invalid() {
    // pathUSD's supply is above its cap. The second token's supply is missing from the pre-state
    // and the third's cap is broken, but the block touches neither, so neither is checked.
    fn token(index: u8) -> Address {
        Address::with_last_byte(index) | PATH_USD_ADDRESS
    }
    fn storage(state: &mut StateInput, index: u8) -> &mut BTreeMap<U256, U256> {
        &mut state.accounts.get_mut(&token(index)).unwrap().storage
    }
    let mut state = exact_genesis(StateInput::default(), &[transfer_block()]);
    storage(&mut state, 0).extend([(TOTAL_SUPPLY, U256::from(1)), (SUPPLY_CAP, U256::ZERO)]);
    storage(&mut state, 1).remove(&TOTAL_SUPPLY);
    storage(&mut state, 2).insert(SUPPLY_CAP, U256::ZERO);
    let outcome = run(exact(state), vec![transfer_block()]);

    assert_eq!(
        (outcome.error, outcome.receipts.len()),
        (ErrorClass::BrokenPreState, 0)
    );
    let encoded = bincode_options().serialize(&outcome).unwrap();
    let decoded: TempoExecutionOutcome = bincode_options().deserialize(&encoded).unwrap();
    assert_eq!(decoded, outcome, "failures survive the wire");
    let failures: HashSet<_> = outcome
        .invariant_failures
        .iter()
        .map(|failure| {
            let id = failure.violation.id.strip_prefix("TEMPO-TIP20-").unwrap();
            let token = (0..4)
                .find(|&index| failure.violation.subject == format!("token={}", token(index)));
            (id, &failure.scope, token)
        })
        .collect();
    let start = InvariantScope::Execution;
    let expected = [("SUPPLY-CAP", &start, 0)];
    assert_eq!(
        failures,
        expected
            .map(|(id, scope, token)| (id, scope, Some(token)))
            .into()
    );
}

#[test]
fn a_system_step_runs_state_checks_but_no_step_checks() {
    // The EIP-2935 history contract, run as the block's pre-execution system call, moves 1 pathUSD
    // it holds to RECIPIENT. The executor drops the call's `Transfer` log.
    let mut code = vec![0x63];
    code.extend(ITIP20::transferCall::SELECTOR);
    code.extend([0x60, 0xe0, 0x1b, 0x60, 0x00, 0x52, 0x73]);
    code.extend(RECIPIENT);
    code.extend([0x60, 0x04, 0x52, 0x60, 0x01, 0x60, 0x24, 0x52]);
    code.extend([
        0x60, 0x00, 0x60, 0x00, 0x60, 0x44, 0x60, 0x00, 0x60, 0x00, 0x73,
    ]);
    code.extend(PATH_USD_ADDRESS);
    code.extend([0x5a, 0xf1, 0x50, 0x00]);
    let context = BlockContextInput {
        block_number: 1,
        ..context(TempoHardfork::T13, 0)
    };
    let blocks = vec![block(BlockHeaderInput::Context(context), Vec::new())];
    // A genesis pre-state keeps protocol code, so the edited genesis is given as an exact one.
    let mut path_usd = path_usd(&mut genesis_state()).clone();
    path_usd.storage.insert(
        HISTORY_STORAGE_ADDRESS.mapping_slot(tip20_slots::BALANCES),
        U256::from(1),
    );
    *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += U256::from(1);
    let history = AccountInput {
        code: code.into(),
        ..Default::default()
    };
    let edits = StateInput {
        accounts: [
            (PATH_USD_ADDRESS, path_usd),
            (HISTORY_STORAGE_ADDRESS, history),
        ]
        .into(),
    };
    let state = exact_genesis(edits, &blocks);
    let (outcome, rejection) = run_on(&Tempo, input(exact(state), blocks));

    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    let moved = storage_at(&outcome.state_diff.blocks[0].pre_block, PATH_USD_ADDRESS).count();
    assert!(moved > 0, "the system call moved pathUSD");
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:?}",
        outcome.invariant_failures
    );
    assert!(outcome.invariant_counts["TEMPO-TIP20-SUPPLY-CAP"].evaluated > 0);
    assert!(
        !outcome
            .invariant_counts
            .contains_key("TEMPO-TIP20-TRANSFER-EVENTS")
    );
}

#[test]
fn an_rlp_header_executes_exactly_as_given() {
    let tx = transfer(0, 7);
    let rlp = rlp_header(&tx, |_| {});
    let from_rlp = run(
        genesis(),
        vec![block(BlockHeaderInput::Rlp(rlp.into()), vec![tx])],
    );
    assert_eq!(from_rlp, run(genesis(), vec![transfer_block()]));
}

#[test]
fn a_failing_block_leaves_the_state_before_it() {
    let first = transfer_block();
    // Nonce 0 again: the second block's transaction is invalid.
    let second = t4_block(vec![transfer(0, 9)]);
    let only_first = run(genesis(), vec![first.clone()]);
    let outcome = run(genesis(), vec![first, second]);

    assert_eq!(outcome.error, ErrorClass::Rejected);
    assert_eq!(outcome.receipts, only_first.receipts);
    assert_eq!(outcome.state_diff, only_first.state_diff);
    assert_eq!(outcome.final_state, only_first.final_state);
    assert_eq!(outcome.state_root, only_first.state_root);
}

#[test]
fn bad_inputs_are_classified_rather_than_executed() {
    use ErrorClass::{InvalidInput, Rejected, RlpDecode};
    let tx = transfer(0, 7);
    let on_blocks = |blocks| input(genesis(), blocks);
    let on_pre = |pre_state| input(pre_state, vec![transfer_block()]);
    let on_chain = |chain_spec| TempoBlockchainInput {
        chain_spec,
        ..on_pre(genesis())
    };
    let on_rlp = |rlp: Vec<u8>| {
        on_blocks(vec![block(
            BlockHeaderInput::Rlp(rlp.into()),
            vec![tx.clone()],
        )])
    };

    let late = block(
        BlockHeaderInput::Context(context(TempoHardfork::T5, 0)),
        Vec::new(),
    );
    let mut t3_after_t4 = ChainSpecInput::default();
    t3_after_t4.hardforks.insert(TempoHardfork::T3, u64::MAX);
    let other_chain = ChainSpecInput {
        chain_id: 1337,
        ..Default::default()
    };
    let recoded = one_account(
        PATH_USD_ADDRESS,
        AccountInput {
            code: Bytes::from_static(&[0x00]),
            ..path_usd(&mut genesis_state()).clone()
        },
    );
    let bad_code = one_account(
        RECIPIENT,
        AccountInput {
            code: Bytes::from_static(&[0xef, 0x01, 0x00]),
            ..Default::default()
        },
    );
    let mut extra_sender = transfer_block();
    extra_sender.senders.push(SENDER);
    let mut trailing_tx = tx.to_vec();
    trailing_tx.push(0);
    let trailing_tx = t4_block(vec![trailing_tx.into()]);
    let mut trailing_header = rlp_header(&tx, |_| {});
    trailing_header.push(0);
    let wrong_root = rlp_header(&tx, |header| header.inner.transactions_root = B256::ZERO);
    let wrong_general_gas = rlp_header(&tx, |header| header.general_gas_limit += 1);
    let mut millis = context(TempoHardfork::T4, 0);
    millis.timestamp_millis_part = 1000;
    let millis = block(BlockHeaderInput::Context(millis), Vec::new());

    let cases = [
        (
            InvalidInput,
            vec![
                ("time reversal", on_blocks(vec![late, t4_block(vec![])])),
                ("T3 after T4", on_chain(t3_after_t4)),
                ("protocol code replaced", on_pre(PreState::Genesis(recoded))),
                ("7702, genesis", on_pre(PreState::Genesis(bad_code.clone()))),
                ("7702, exact", on_pre(exact(bad_code))),
                ("extra sender", on_blocks(vec![extra_sender])),
            ],
        ),
        (
            RlpDecode,
            vec![
                ("trailing tx", on_blocks(vec![trailing_tx])),
                ("trailing header", on_rlp(trailing_header)),
            ],
        ),
        (
            Rejected,
            vec![
                ("other chain", on_chain(other_chain)),
                ("wrong transactions root", on_rlp(wrong_root)),
                ("millisecond part of 1000", on_blocks(vec![millis])),
                ("wrong general gas limit", on_rlp(wrong_general_gas)),
            ],
        ),
    ];
    for (error, cases) in cases {
        for (case, input) in cases {
            let outcome = run_input(input);
            let applied = outcome.receipts.len();
            assert_eq!((outcome.error, applied), (error, 0), "{case}");
        }
    }
}

#[test]
fn the_schedule_defaults_unlisted_hardforks() {
    let chain = ChainSpecInput {
        chain_id: 1337,
        hardforks: BTreeMap::from([(TempoHardfork::T3, 100)]),
    };
    let spec = chain::chain_spec(&chain).unwrap();
    // Unlisted hardforks activate at their variant index...
    assert_eq!(spec.tempo_hardfork_at(0), TempoHardfork::Genesis);
    assert_eq!(spec.tempo_hardfork_at(1), TempoHardfork::T0);
    assert_eq!(spec.tempo_hardfork_at(99), TempoHardfork::T2);
    // ...or with the hardfork before them, if that is later.
    assert_eq!(spec.tempo_hardfork_at(100), TempoHardfork::latest());

    // The default is Moderato's schedule.
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let t4 = TempoHardfork::T4.moderato_activation_timestamp().unwrap();
    assert_eq!(spec.tempo_hardfork_at(t4 - 1), TempoHardfork::T3);
    assert_eq!(spec.tempo_hardfork_at(t4), TempoHardfork::T4);
}

#[test]
fn a_context_header_lands_where_its_hardfork_is_active() {
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let at = |hardfork, timestamp| {
        let context = BlockHeaderInput::Context(context(hardfork, timestamp));
        chain::header(&spec, &context).unwrap().inner.timestamp
    };
    let t3 = TempoHardfork::T3.moderato_activation_timestamp().unwrap();
    let t4 = TempoHardfork::T4.moderato_activation_timestamp().unwrap();
    assert_eq!(at(TempoHardfork::T3, 0), t3);
    assert_eq!(at(TempoHardfork::T3, t3 + 5), t3 + 5);
    assert_eq!(at(TempoHardfork::T3, u64::MAX), t4 - 1);
    // The latest hardfork has no end.
    assert_eq!(at(TempoHardfork::latest(), u64::MAX), u64::MAX);
}

#[test]
fn context_headers_pass_the_nodes_header_validation_at_every_hardfork() {
    let spec = Arc::new(chain::chain_spec(&ChainSpecInput::default()).unwrap());
    let consensus = TempoConsensus::new(Arc::clone(&spec));
    for &hardfork in TempoHardfork::VARIANTS {
        let context = BlockHeaderInput::Context(context(hardfork, 0));
        let header = chain::header(spec.as_ref(), &context).unwrap();
        let header = reth_primitives_traits::SealedHeader::seal_slow(header);
        let result = consensus.validate_header(&header);
        assert!(result.is_ok(), "{hardfork:?}: {result:?}");
    }
}

#[test]
fn transaction_inputs_decode_and_recover_without_executing() {
    let outcome = |tx: Bytes, sender: Option<Address>| {
        let input = TempoHarnessInput::Transaction(TempoTransactionInput { tx, sender });
        let (TempoHarnessOutcome::Transaction(outcome), _) = execute::run(&Tempo, input) else {
            panic!("a transaction input has a transaction outcome");
        };
        outcome
    };
    let tx = transfer(0, 1);

    let given = outcome(tx.clone(), Some(SENDER));
    assert_eq!(given.error, ErrorClass::None);
    assert_eq!(given.sender, Some(SENDER));
    assert_eq!(given.tx_type, Some(0));

    let mut undecodable = tx.to_vec();
    undecodable.push(0);
    assert_eq!(
        outcome(undecodable.into(), None).error,
        ErrorClass::RlpDecode
    );
}

#[test]
fn non_empty_encodes_as_a_sequence_and_rejects_an_empty_one() {
    let encode = |items: Vec<u8>| bincode_options().serialize(&items).unwrap();
    let decode = |bytes: &[u8]| bincode_options().deserialize::<NonEmpty<u8>>(bytes);

    let items = decode(&encode(vec![1, 2])).unwrap();
    assert_eq!(items.as_slice(), [1, 2]);
    assert_eq!(
        bincode_options().serialize(&items).unwrap(),
        encode(vec![1, 2])
    );
    assert!(decode(&encode(Vec::new())).is_err());
}

/// Tempo L1, with every block whose header the harness builds opened and closed by a call from
/// [`SENDER`], at nonces 0 and 2 around the input's.
struct Opening;

impl Opening {
    fn call(nonce: u64) -> Recovered<TempoTxEnvelope> {
        let tx = call(nonce, RECIPIENT, Bytes::new(), 1_000_000);
        let tx = TempoTxEnvelope::decode_2718_exact(&tx).unwrap();
        Recovered::new_unchecked(tx, SENDER)
    }
}

impl Engine for Opening {
    type ChainSpec = <Tempo as Engine>::ChainSpec;
    type EvmConfig = <Tempo as Engine>::EvmConfig;
    type Consensus = <Tempo as Engine>::Consensus;

    const IMPLEMENTATION: &'static str = "opening";
    const HARDFORKS: &'static [TempoHardfork] = Tempo::HARDFORKS;
    const INPUTS: &'static [HarnessInputKind] = Tempo::INPUTS;

    fn chain(&self, input: &ChainSpecInput) -> Result<Chain<Self>, Rejection> {
        let Chain {
            spec,
            evm_config,
            consensus,
        } = Tempo.chain(input)?;
        Ok(Chain {
            spec,
            evm_config,
            consensus,
        })
    }

    fn genesis(&self) -> &Cache {
        Tempo.genesis()
    }

    fn open_block(
        &self,
        _evm: &mut TempoEvm<'_>,
        _header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        Ok(vec![Self::call(0)])
    }

    fn close_block(
        &self,
        _evm: &mut TempoEvm<'_>,
        _header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        Ok(vec![Self::call(2)])
    }
}

#[test]
fn only_a_block_the_harness_builds_gets_the_chains_transactions() {
    let built = t4_block(vec![transfer(1, 7)]);
    let (outcome, rejection) = run_on(&Opening, input(genesis(), vec![built]));
    assert_eq!(rejection, None);
    assert!(
        outcome.invariant_failures.is_empty(),
        "{:?}",
        outcome.invariant_failures
    );
    let order: Vec<_> = outcome.receipts.iter().map(|receipt| receipt.tx).collect();
    assert_eq!(
        order,
        [
            TxIndex::Synthesized(0),
            TxIndex::Input(0),
            TxIndex::Synthesized(1)
        ]
    );
    let steps = &outcome.state_diff.blocks[0];
    assert_eq!((steps.synthesized.len(), steps.txs.len()), (2, 1));
    // The input's transfer is the one that moves pathUSD.
    assert_eq!(storage_at(&steps.txs[0], PATH_USD_ADDRESS).count(), 2);

    // A given header's block runs exactly the input's transactions, as on Tempo L1.
    let tx = transfer(0, 7);
    let block = block(
        BlockHeaderInput::Rlp(rlp_header(&tx, |_| {}).into()),
        vec![tx],
    );
    let (outcome, _) = run_on(&Opening, input(genesis(), vec![block.clone()]));
    assert_eq!(outcome, run(genesis(), vec![block]));
}

/// A legacy transaction signed with `signer`'s secp256k1 mock signature.
fn mock_legacy(signer: Address, nonce: u64, to: Address, input: Bytes) -> Bytes {
    let tx = TxLegacy {
        chain_id: Some(CHAIN_ID),
        nonce,
        gas_price: 0,
        gas_limit: 1_000_000,
        to: TxKind::Call(to),
        value: U256::ZERO,
        input,
    };
    let signature = mock::secp256k1(signer, &tx.signature_hash());
    TempoTxEnvelope::Legacy(tx.into_signed(signature))
        .encoded_2718()
        .into()
}

/// Mocks pass end to end: legacy sender, ECRECOVER, P256VERIFY, WebAuthn sender and fee payer.
#[test]
fn mock_signatures_verify_end_to_end() {
    assert!(
        crate::crypto::enable(),
        "no input ran before mocks were enabled"
    );
    let digest = B256::repeat_byte(0x5a);
    let signer = address!("00000000000000000000000000000000000000c0");
    let signature = mock::secp256k1(signer, &digest);
    let ecrecover = [
        digest,
        B256::with_last_byte(27),
        signature.r().into(),
        signature.s().into(),
    ];
    let (_, x, y, p256_sender) = p256_keypair();
    let (r, s) = mock::p256(&x, &y, &digest);
    let p256verify = [digest, r, s, x, y].concat();
    let mut wrong = p256verify.clone();
    wrong[0] ^= 1;

    let mut aa = TempoTransaction {
        chain_id: CHAIN_ID,
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![Call::new(RECIPIENT, Bytes::new())],
        gas_limit: 1_000_000,
        ..Default::default()
    };
    // SENDER, funded with pathUSD, sponsors the fees without its key.
    aa.fee_payer_signature = Some(mock::secp256k1(
        SENDER,
        &aa.fee_payer_signature_hash(p256_sender),
    ));
    let hash = aa.signature_hash();
    let webauthn = mock::webauthn(x, y, mock::webauthn_data(&hash), &hash).unwrap();
    let aa = TempoTxEnvelope::AA(aa.into_signed(TempoSignature::Primitive(
        PrimitiveSignature::WebAuthn(webauthn),
    )));

    let p256verify_address = address!("0000000000000000000000000000000000000100");
    let txs = vec![
        mock_legacy(
            SENDER,
            0,
            address!("0000000000000000000000000000000000000001"),
            ecrecover.concat().into(),
        ),
        mock_legacy(SENDER, 1, p256verify_address, p256verify.into()),
        mock_legacy(SENDER, 2, p256verify_address, wrong.into()),
        aa.encoded_2718().into(),
    ];
    // No senders, so the harness recovers them from the mock signatures.
    let block = TempoBlock {
        senders: Vec::new(),
        ..t4_block(txs)
    };
    let outcome = run(genesis(), vec![block]);
    assert_eq!(outcome.error, ErrorClass::None, "{outcome:?}");
    let receipts = &outcome.receipts;
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success)
    );
    assert_eq!(receipts[0].output, Bytes::from(signer.into_word().0));
    assert_eq!(
        receipts[1].output,
        Bytes::from(U256::from(1).to_be_bytes::<32>())
    );
    assert_eq!(
        receipts[2].output,
        Bytes::new(),
        "a mock signature for another digest fails"
    );
    let sent = |tx: usize, sender: Address, nonce: u64| {
        outcome.state_diff.blocks[0].txs[tx]
            .accounts
            .iter()
            .any(|account| account.address == sender && account.nonce == Some(nonce))
    };
    assert!(sent(0, SENDER, 1), "the mock signature's signer sent it");
    assert!(
        sent(3, p256_sender, 1),
        "the WebAuthn key's account sent it"
    );
}

// The dev account holds pathUSD's issuer role, so its traced mint is judged.
#[test_case(
    call(
        0,
        PATH_USD_ADDRESS,
        ITIP20::mintCall { to: RECIPIENT, amount: U256::from(5) }.abi_encode().into(),
        1_000_000,
    ),
    &["TEMPO-TIP20-ROLE-AUTHZ", tip20::SUPPLY_BALANCES];
    "a role-gated call"
)]
// A call that leaves the token as it was is judged too.
#[test_case(
    call(
        0,
        Address::with_last_byte(1) | PATH_USD_ADDRESS,
        ITIP20::mintCall { to: RECIPIENT, amount: U256::ZERO }.abi_encode().into(),
        1_000_000,
    ),
    &["TEMPO-TIP20-ROLE-AUTHZ"];
    "a role-gated call with no effect"
)]
// Minting LP names its pool, whose holders then each burn it all on a throwaway state.
#[test_case(
    mint_lp(0),
    &[
        "TEMPO-AMM-BURN-PRO-RATA",
        "TEMPO-AMM-EXIT",
        fee_amm::POOL_SHAPE,
        fee_amm::LP_SUPPLY,
        fee_amm::POOL_FLOW,
        fee_amm::LP_BALANCE,
        fee_amm::SETTLE,
        fee_amm::CALL,
    ];
    "an LP mint"
)]
fn a_call_is_judged_by_the_checks_it_arms_and_holds(tx: Bytes, ids: &[&str]) {
    let outcome = run(genesis(), vec![t4_block(vec![tx])]);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    for &id in ids.iter().chain(&["TEMPO-TRACE"]) {
        assert_eq!(counts(&outcome, id), (1, 1, 0), "{id}");
    }
    assert_eq!(outcome.invariant_failures, []);
}

#[test]
fn every_slot_an_approval_a_dex_order_and_an_lp_mint_change_belongs_to_a_field() {
    let base = Address::with_last_byte(1) | PATH_USD_ADDRESS;
    let dex = |nonce, input: Vec<u8>| call(nonce, STABLECOIN_DEX_ADDRESS, input.into(), 5_000_000);
    let approve = ITIP20::approveCall {
        spender: STABLECOIN_DEX_ADDRESS,
        amount: U256::MAX,
    };
    let place = IStablecoinDEX::placeCall {
        token: base,
        amount: 100_000_000,
        isBid: false,
        tick: 10,
    };
    let txs = vec![
        call(0, base, approve.abi_encode().into(), 1_000_000),
        dex(1, IStablecoinDEX::createPairCall { base }.abi_encode()),
        dex(2, place.abi_encode()),
        dex(3, IStablecoinDEX::cancelCall { orderId: 1 }.abi_encode()),
        mint_lp(4),
    ];
    let outcome = run(genesis(), vec![t4_block(txs)]);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success)
    );
    assert_eq!(outcome.invariant_failures, []);
    let block = &outcome.state_diff.blocks[0];
    let changed = [&block.pre_block, &block.post_block]
        .into_iter()
        .chain(&block.txs)
        .flat_map(|changes| &changes.storage)
        .filter(|change| storage_layout(change.address).is_some())
        .count() as u64;
    assert_eq!(counts(&outcome, storage::LAYOUT), (changed, changed, 0));
}

/// T4 keeps legacy records, strict flips and level totals, T8 writes V2 records and flips in place,
/// and T12 stops keeping level totals.
#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::T8)]
#[test_case(TempoHardfork::T12)]
fn a_dex_books_changes_hold_every_check_they_arm(hardfork: TempoHardfork) {
    let base = Address::with_last_byte(1) | PATH_USD_ADDRESS;
    let approve = ITIP20::approveCall {
        spender: STABLECOIN_DEX_ADDRESS,
        amount: U256::MAX,
    };
    let place = |is_bid, tick| IStablecoinDEX::placeCall {
        token: base,
        amount: 100_000_000,
        isBid: is_bid,
        tick,
    };
    let swap = |token_in, token_out, amount| IStablecoinDEX::swapExactAmountInCall {
        tokenIn: token_in,
        tokenOut: token_out,
        amountIn: amount,
        minAmountOut: 0,
    };
    let dex_calls = [
        IStablecoinDEX::createPairCall { base }.abi_encode(),
        // Orders 1 and 4 share an ask level, 2 and 3 rest at bid levels of their own.
        place(false, 10).abi_encode(),
        place(true, -10).abi_encode(),
        IStablecoinDEX::placeFlipCall {
            token: base,
            amount: 100_000_000,
            isBid: true,
            tick: -20,
            flipTick: -10,
        }
        .abi_encode(),
        place(false, 10).abi_encode(),
        // Fills ask 1 and part of ask 4, then bid 2 and flip bid 3.
        swap(PATH_USD_ADDRESS, base, 150_000_000).abi_encode(),
        swap(base, PATH_USD_ADDRESS, 200_000_000).abi_encode(),
        IStablecoinDEX::cancelCall { orderId: 4 }.abi_encode(),
    ];
    let txs = [
        (base, approve.abi_encode()),
        (PATH_USD_ADDRESS, approve.abi_encode()),
    ]
    .into_iter()
    .chain(dex_calls.map(|input| (STABLECOIN_DEX_ADDRESS, input)))
    .enumerate()
    .map(|(nonce, (to, input))| call(nonce as u64, to, input.into(), 5_000_000))
    .collect();
    let header = BlockHeaderInput::Context(context(hardfork, 0));
    let outcome = run(genesis(), vec![block(header, txs)]);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success),
        "{:?}",
        outcome.receipts
    );
    assert_eq!(outcome.invariant_failures, []);
    for check in dex::FLOW_CHECKS {
        if check.meta.applies(&hardfork) {
            assert!(
                counts(&outcome, check.id).1 > 0,
                "{} is not armed",
                check.id
            );
        }
    }
}

/// Exercises TIP-20, TIP20Factory and TIP-1026 operations across hardfork boundaries (pre-T5,
/// T5-T6 and T8+) and checks that every applicable `Area::Tip20` invariant arms and holds.
#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::T6)]
#[test_case(TempoHardfork::T8)]
fn a_tip20_and_factory_lifecycle_holds_every_check_it_arms(hardfork: TempoHardfork) {
    let salt_a = B256::repeat_byte(0x11);
    let (token_a, _) = compute_tip20_address(SENDER, salt_a);
    let memo = B256::repeat_byte(0x22);
    let mut txs = Vec::new();
    let mut push = |to: Address, input: Vec<u8>, gas_price: u128| {
        let nonce = txs.len() as u64;
        txs.push(if gas_price == 0 {
            call(nonce, to, input.into(), 5_000_000)
        } else {
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(CHAIN_ID),
                    nonce,
                    gas_price,
                    gas_limit: 5_000_000,
                    to: TxKind::Call(to),
                    value: U256::ZERO,
                    input: input.into(),
                }
                .into_signed(Signature::test_signature()),
            )
            .encoded_2718()
            .into()
        });
    };
    let f = TIP20_FACTORY_ADDRESS;
    push(
        f,
        createTokenCall {
            name: "Alpha".into(),
            symbol: "ALP".into(),
            currency: "USD".into(),
            quoteToken: PATH_USD_ADDRESS,
            admin: SENDER,
            salt: salt_a,
        }
        .abi_encode(),
        0,
    );
    push(
        f,
        ITIP20Factory::getTokenAddressCall {
            sender: SENDER,
            salt: salt_a,
        }
        .abi_encode(),
        0,
    );
    push(
        f,
        ITIP20Factory::isTIP20Call { token: token_a }.abi_encode(),
        0,
    );
    if hardfork.is_t5() {
        let salt_b = B256::repeat_byte(0x33);
        let (token_b, _) = compute_tip20_address(SENDER, salt_b);
        push(
            f,
            createTokenWithLogoCall {
                name: "Beta".into(),
                symbol: "BET".into(),
                currency: "USD".into(),
                quoteToken: PATH_USD_ADDRESS,
                admin: SENDER,
                salt: salt_b,
                logoURI: "https://example.com/logo.png".into(),
            }
            .abi_encode(),
            0,
        );
        push(
            token_b,
            ITIP20::setLogoURICall {
                newLogoURI: "ipfs://QmLogoHash".into(),
            }
            .abi_encode(),
            0,
        );
    }
    for role in [ISSUER_ROLE, PAUSE_ROLE, UNPAUSE_ROLE, BURN_BLOCKED_ROLE] {
        push(
            token_a,
            IRolesAuth::grantRoleCall {
                role,
                account: SENDER,
            }
            .abi_encode(),
            0,
        );
    }
    push(
        token_a,
        ITIP20::mintCall {
            to: SENDER,
            amount: U256::from(1_000),
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::transferCall {
            to: RECIPIENT,
            amount: U256::from(50),
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::approveCall {
            spender: SENDER,
            amount: U256::from(200),
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::transferFromWithMemoCall {
            from: SENDER,
            to: RECIPIENT,
            amount: U256::from(25),
            memo,
        }
        .abi_encode(),
        0,
    );
    // Valid secp256k1 permit by SENDER for (token_a "Alpha", MODERATO_CHAIN_ID, value=77, nonce=0).
    push(
        token_a,
        ITIP20::permitCall {
            owner: SENDER,
            spender: RECIPIENT,
            value: U256::from(77),
            deadline: U256::from(u64::MAX),
            v: 28,
            r: alloy_primitives::b256!(
                "fd9916d2dc493b50c4e5624257e03a5460a6768645f74c097731d3cd1de3e1d4"
            ),
            s: alloy_primitives::b256!(
                "3a6e3690c5890ded2c175ac86983d4ea5c3b0226ef0c5b8fc7622c80d53b16a9"
            ),
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::setRewardRecipientCall { recipient: SENDER }.abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::distributeRewardCall {
            amount: U256::from(100),
        }
        .abi_encode(),
        0,
    );
    push(token_a, ITIP20::claimRewardsCall {}.abi_encode(), 0);
    push(token_a, ITIP20::pauseCall {}.abi_encode(), 0);
    push(token_a, ITIP20::unpauseCall {}.abi_encode(), 0);
    push(
        TIP403_REGISTRY_ADDRESS,
        ITIP403Registry::createPolicyWithAccountsCall {
            admin: SENDER,
            policyType: PolicyType::BLACKLIST,
            accounts: vec![RECIPIENT],
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::changeTransferPolicyIdCall { newPolicyId: 2 }.abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::burnBlockedCall {
            from: RECIPIENT,
            amount: U256::from(10),
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::setNextQuoteTokenCall {
            newQuoteToken: PATH_USD_ADDRESS,
        }
        .abi_encode(),
        0,
    );
    push(
        token_a,
        ITIP20::completeQuoteTokenUpdateCall {}.abi_encode(),
        0,
    );
    if !hardfork.is_t5() {
        // Pre-T5 DEX in-process allowance spend and priced fee-token reward distribution.
        let base = Address::with_last_byte(1) | PATH_USD_ADDRESS;
        push(
            base,
            ITIP20::approveCall {
                spender: STABLECOIN_DEX_ADDRESS,
                amount: U256::from(200_000_000u64),
            }
            .abi_encode(),
            0,
        );
        push(
            STABLECOIN_DEX_ADDRESS,
            IStablecoinDEX::createPairCall { base }.abi_encode(),
            0,
        );
        push(
            STABLECOIN_DEX_ADDRESS,
            IStablecoinDEX::placeCall {
                token: base,
                amount: 100_000_000,
                isBid: false,
                tick: 10,
            }
            .abi_encode(),
            0,
        );
        push(
            PATH_USD_ADDRESS,
            ITIP20::setRewardRecipientCall { recipient: SENDER }.abi_encode(),
            0,
        );
        push(
            PATH_USD_ADDRESS,
            ITIP20::distributeRewardCall {
                amount: U256::from(10_000u64),
            }
            .abi_encode(),
            10_000_000_000,
        );
    }
    let header = BlockHeaderInput::Context(context(hardfork, 100));
    let outcome = run(genesis(), vec![block(header, txs)]);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success),
        "{:?}",
        outcome.receipts
    );
    assert_eq!(outcome.invariant_failures, []);
    for check in Area::Tip20.checks() {
        if check.meta().applies(&hardfork) {
            assert!(
                counts(&outcome, check.id()).1 > 0,
                "{} is not armed at {hardfork:?}",
                check.id()
            );
        }
    }
}

#[test]
fn only_the_pools_a_step_changed_or_named_are_exited_after_it() {
    // The exits judged over a block minting LP and then one holding `txs`.
    let exits = |txs: Vec<Bytes>| {
        let outcome = run(genesis(), vec![t4_block(vec![mint_lp(0)]), t4_block(txs)]);
        assert_eq!(outcome.invariant_failures, []);
        counts(&outcome, "TEMPO-AMM-EXIT").0
    };
    assert_eq!(exits(Vec::new()), 1);
    let burn_lp = ITIPFeeAMM::burnCall {
        userToken: Address::with_last_byte(1) | PATH_USD_ADDRESS,
        validatorToken: PATH_USD_ADDRESS,
        liquidity: U256::from(1000),
        to: SENDER,
    };
    let burn = call(
        1,
        TIP_FEE_MANAGER_ADDRESS,
        burn_lp.abi_encode().into(),
        2_000_000,
    );
    assert_eq!(exits(vec![burn]), 2, "a burn changes its pool");
    assert_eq!(exits(vec![transfer(1, 7)]), 1, "a transfer changes none");
    let path_usd = |nonce, input: Vec<u8>| call(nonce, PATH_USD_ADDRESS, input.into(), 1_000_000);
    let grant = IRolesAuth::grantRoleCall {
        role: PAUSE_ROLE,
        account: SENDER,
    };
    let pause = vec![
        path_usd(1, grant.abi_encode()),
        path_usd(2, ITIP20::pauseCall {}.abi_encode()),
    ];
    assert_eq!(exits(pause), 3, "a pause changes its pools' exits");
}

#[test]
fn writes_at_a_protocol_address_the_chain_does_not_run_are_not_judged() {
    // SSTORE(0x1234, 1) at the zone verifier, which T4 runs as code.
    let code = Bytes::from_static(&[0x60, 0x01, 0x61, 0x12, 0x34, 0x55, 0x00]);
    let verifier = AccountInput {
        code,
        ..Default::default()
    };
    let block = t4_block(vec![call(
        0,
        ZONE_VERIFIER_ADDRESS,
        Bytes::new(),
        1_000_000,
    )]);
    let state = exact_genesis(
        one_account(ZONE_VERIFIER_ADDRESS, verifier),
        std::slice::from_ref(&block),
    );
    let outcome = run(exact(state), vec![block]);
    assert_eq!(
        storage_at(&outcome.state_diff.total, ZONE_VERIFIER_ADDRESS).count(),
        1
    );
    assert_eq!(outcome.invariant_failures, []);
}

#[test]
fn an_exit_that_reads_outside_an_exact_pre_state_is_not_answered() {
    // The exact pre-state lists only what the mint read, and burning reads more.
    let block = t4_block(vec![mint_lp(0)]);
    let state = exact_genesis(StateInput::default(), std::slice::from_ref(&block));
    let outcome = run(exact(state), vec![block]);
    assert_eq!(outcome.error, ErrorClass::None);
    for id in ["TEMPO-AMM-BURN-PRO-RATA", "TEMPO-AMM-EXIT"] {
        assert_eq!(counts(&outcome, id), (1, 0, 0), "{id}");
    }
    assert_eq!(outcome.invariant_failures, []);
}

#[test]
fn each_receipt_after_a_blocks_first_is_judged_for_its_cumulative_gas() {
    let block = t4_block(vec![transfer(0, 7), transfer(1, 7), transfer(2, 7)]);
    let outcome = run(genesis(), vec![block]);
    assert_eq!(counts(&outcome, "TEMPO-BLOCK-GAS-MONOTONIC"), (2, 2, 0));
}

#[test]
fn signature_verifier_checks_arm_and_hold_on_traced_calls() {
    let hash = B256::repeat_byte(0xAB);
    let recover_cd = |sig: Vec<u8>| {
        Bytes::from(
            ISignatureVerifier::recoverCall {
                hash,
                signature: sig.into(),
            }
            .abi_encode(),
        )
    };
    let valid_secp = mock::secp256k1(SENDER, &hash).as_bytes().to_vec();
    let high_s_p256 = [
        &[SIGNATURE_TYPE_P256][..],
        &[1; 32],
        &(P256N_HALF + U256::ONE).to_be_bytes::<32>(),
        &[1; 65],
    ]
    .concat();
    let inputs = [
        recover_cd(valid_secp.clone()),
        ISignatureVerifier::verifyCall {
            signer: SENDER,
            hash,
            signature: valid_secp.into(),
        }
        .abi_encode()
        .into(),
        recover_cd(high_s_p256),
        recover_cd(Vec::new()),
        recover_cd([vec![0x05], vec![1; 65]].concat()),
        recover_cd([vec![SIGNATURE_TYPE_KEYCHAIN], vec![1; 85]].concat()),
    ];
    let txs = inputs
        .into_iter()
        .enumerate()
        .map(|(nonce, input)| call(nonce as u64, SIGNATURE_VERIFIER_ADDRESS, input, 1_000_000))
        .collect();
    let outcome = run(genesis(), vec![t4_block(txs)]);
    assert_eq!(outcome.invariant_failures, []);
    for check in signature_verifier::CHECKS {
        assert!(counts(&outcome, check.id).1 > 0, "{} never armed", check.id);
    }

    // T11/T12 strict ABI gap reverts cleanly without arming SIZE or REVERT.
    let gapped = Bytes::from(
        [
            ISignatureVerifier::recoverCall::SELECTOR.as_slice(),
            &[0xaa; 32],
            &U256::from(0x60).to_be_bytes::<32>(),
            &[0u8; 32],
            &[0u8; 32],
        ]
        .concat(),
    );
    for spec in [TempoHardfork::T11, TempoHardfork::T12] {
        let tx = call(0, SIGNATURE_VERIFIER_ADDRESS, gapped.clone(), 1_000_000);
        let out = run(
            genesis(),
            vec![block(BlockHeaderInput::Context(context(spec, 0)), vec![tx])],
        );
        assert_eq!(out.receipts[0].outcome, TxOutcome::Revert);
        assert_eq!(out.invariant_failures, []);
    }
}

#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::T9)]
fn tip403_policy_and_reward_flows_hold_every_check_they_arm(hardfork: TempoHardfork) {
    use ITIP403Registry::{
        PolicyType, createCompoundPolicyCall, createPolicyCall, createPolicyWithAccountsCall,
        modifyPolicyBlacklistCall, modifyPolicyWhitelistCall, setPolicyAdminCall,
    };

    let mut txs = Vec::new();
    let mut push = |to, data: Vec<u8>| {
        let nonce = txs.len() as u64;
        txs.push(call(nonce, to, data.into(), 2_000_000));
    };
    let (reg, tok) = (TIP403_REGISTRY_ADDRESS, PATH_USD_ADDRESS);
    push(
        reg,
        createPolicyCall {
            admin: SENDER,
            policyType: PolicyType::WHITELIST,
        }
        .abi_encode(),
    );
    push(
        reg,
        createPolicyWithAccountsCall {
            admin: SENDER,
            policyType: PolicyType::BLACKLIST,
            accounts: vec![RECIPIENT],
        }
        .abi_encode(),
    );
    push(
        reg,
        modifyPolicyWhitelistCall {
            policyId: 2,
            account: SENDER,
            allowed: true,
        }
        .abi_encode(),
    );
    push(
        reg,
        modifyPolicyWhitelistCall {
            policyId: 2,
            account: tok,
            allowed: true,
        }
        .abi_encode(),
    );
    push(
        reg,
        modifyPolicyBlacklistCall {
            policyId: 3,
            account: RECIPIENT,
            restricted: false,
        }
        .abi_encode(),
    );
    push(
        reg,
        setPolicyAdminCall {
            policyId: 3,
            admin: RECIPIENT,
        }
        .abi_encode(),
    );
    push(
        reg,
        createCompoundPolicyCall {
            senderPolicyId: 2,
            recipientPolicyId: 2,
            mintRecipientPolicyId: 1,
        }
        .abi_encode(),
    );
    push(
        tok,
        ITIP20::changeTransferPolicyIdCall { newPolicyId: 4 }.abi_encode(),
    );
    if !hardfork.is_t7() {
        push(
            tok,
            ITIP20::setRewardRecipientCall { recipient: SENDER }.abi_encode(),
        );
        push(
            tok,
            ITIP20::distributeRewardCall {
                amount: U256::from(1_000),
            }
            .abi_encode(),
        );
    }
    push(tok, ITIP20::claimRewardsCall {}.abi_encode());

    let outcome = run(
        genesis(),
        vec![block(BlockHeaderInput::Context(context(hardfork, 0)), txs)],
    );
    assert_eq!(outcome.error, ErrorClass::None, "at {hardfork:?}");
    assert!(
        outcome
            .receipts
            .iter()
            .all(|r| r.outcome == TxOutcome::Success),
        "{:?}",
        outcome.receipts
    );
    assert_eq!(outcome.invariant_failures, []);
    for check in Area::Tip403
        .checks()
        .into_iter()
        .filter(|c| c.meta().applies(&hardfork))
    {
        assert!(
            counts(&outcome, check.id()).1 > 0,
            "{} not armed at {hardfork:?}",
            check.id()
        );
    }
}

#[test]
fn validator_config_v1_and_v2_changes_hold_every_check_they_arm() {
    assert!(
        crate::crypto::enable(),
        "no input ran before mocks were enabled"
    );
    let val = |b: u8| Address::repeat_byte(b);
    let pk = |seed: u64| B256::from(PublicKey::from_seed(seed));
    let sign_v2 =
        |key: B256, ns: &[u8], addr: Address, ing: &str, egr: &str, fee: Option<Address>| {
            let mut hasher = Keccak256::new();
            hasher.update(CHAIN_ID.to_be_bytes());
            hasher.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
            hasher.update(addr.as_slice());
            hasher.update([ing.len() as u8]);
            hasher.update(ing.as_bytes());
            hasher.update([egr.len() as u8]);
            hasher.update(egr.as_bytes());
            if let Some(fee) = fee {
                hasher.update(fee.as_slice());
            }
            Bytes::from(mock::ed25519(
                key.as_slice(),
                ns,
                hasher.finalize().as_slice(),
            ))
        };

    let (val1, val2, val3, val4, val5, new_owner) = (
        val(0x11),
        val(0x22),
        val(0x33),
        val(0x44),
        val(0x55),
        val(0x66),
    );
    let (pk1, pk2, pk3, pk4, pk5) = (pk(1), pk(2), pk(3), pk(4), pk(5));
    let mut nonces: BTreeMap<Address, u64> = BTreeMap::new();
    let mut mk = |sender: Address, to: Address, input: Vec<u8>| {
        let nonce = nonces.entry(sender).or_default();
        let tx = call(*nonce, to, input.into(), 5_000_000);
        *nonce += 1;
        (sender, tx)
    };

    // Block 1 (height 10): exercise V1 add, self-update, address rotation, status toggles and DKG,
    // then migrate V1 -> V2 (active, inactive and skipped), deactivate pre-init, and initialize V2.
    let mut pairs = vec![
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::addValidatorCall {
                newValidatorAddress: val1,
                publicKey: pk1,
                active: true,
                inboundAddress: "10.0.0.1:8000".into(),
                outboundAddress: "10.0.0.1:9000".into(),
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::addValidatorCall {
                newValidatorAddress: val2,
                publicKey: pk2,
                active: false,
                inboundAddress: "10.0.0.2:8000".into(),
                outboundAddress: "10.0.0.2:9000".into(),
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::addValidatorCall {
                newValidatorAddress: val3,
                publicKey: pk1,
                active: true,
                inboundAddress: "10.0.0.3:8000".into(),
                outboundAddress: "10.0.0.3:9000".into(),
            }
            .abi_encode(),
        ),
        mk(
            val1,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::updateValidatorCall {
                newValidatorAddress: val4,
                publicKey: pk1,
                inboundAddress: "10.0.0.4:8000".into(),
                outboundAddress: "10.0.0.4:9000".into(),
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::changeValidatorStatusCall {
                validator: val2,
                active: true,
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::changeValidatorStatusByIndexCall {
                index: 1,
                active: false,
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::setNextFullDkgCeremonyCall { epoch: 7 }.abi_encode(),
        ),
        // Reverse-order V1 -> V2 migration: idx 2 (active), idx 1 (inactive), idx 0 (skipped dup pk).
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::migrateValidatorCall { idx: 2 }.abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::migrateValidatorCall { idx: 1 }.abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::migrateValidatorCall { idx: 0 }.abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::initializeIfMigratedCall {}.abi_encode(),
        ),
        // V2 post-init lifecycle: add, rotate, setIpAddresses, setFeeRecipient,
        // transferValidatorOwnership, deactivate (swap-and-pop), DKG and transferOwnership.
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::addValidatorCall {
                validatorAddress: val5,
                publicKey: pk3,
                ingress: "10.0.0.5:8000".into(),
                egress: "10.0.0.5".into(),
                feeRecipient: val5,
                signature: sign_v2(
                    pk3,
                    VALIDATOR_NS_ADD,
                    val5,
                    "10.0.0.5:8000",
                    "10.0.0.5",
                    Some(val5),
                ),
            }
            .abi_encode(),
        ),
        mk(
            val5,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::rotateValidatorCall {
                idx: 2,
                publicKey: pk4,
                ingress: "10.0.0.6:8000".into(),
                egress: "10.0.0.6".into(),
                signature: sign_v2(
                    pk4,
                    VALIDATOR_NS_ROTATE,
                    val5,
                    "10.0.0.6:8000",
                    "10.0.0.6",
                    None,
                ),
            }
            .abi_encode(),
        ),
        mk(
            val5,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::setIpAddressesCall {
                idx: 2,
                ingress: "10.0.0.7:8000".into(),
                egress: "10.0.0.7".into(),
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::setFeeRecipientCall {
                idx: 2,
                feeRecipient: new_owner,
            }
            .abi_encode(),
        ),
        mk(
            val5,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::transferValidatorOwnershipCall {
                idx: 2,
                newAddress: val1,
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::addValidatorCall {
                validatorAddress: val5,
                publicKey: pk5,
                ingress: "10.0.0.8:8000".into(),
                egress: "10.0.0.8".into(),
                feeRecipient: val5,
                signature: sign_v2(
                    pk5,
                    VALIDATOR_NS_ADD,
                    val5,
                    "10.0.0.8:8000",
                    "10.0.0.8",
                    Some(val5),
                ),
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::deactivateValidatorCall { idx: 0 }.abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::setNetworkIdentityRotationEpochCall { epoch: 9 }.abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_V2_ADDRESS,
            IValidatorConfigV2::transferOwnershipCall {
                newOwner: new_owner,
            }
            .abi_encode(),
        ),
        mk(
            SENDER,
            VALIDATOR_CONFIG_ADDRESS,
            IValidatorConfig::changeOwnerCall {
                newOwner: new_owner,
            }
            .abi_encode(),
        ),
    ];
    let (senders, txs): (Vec<_>, Vec<_>) = pairs.drain(..).unzip();
    let header = BlockHeaderInput::Context(BlockContextInput {
        block_number: 10,
        ..context(TempoHardfork::T14, 0)
    });
    let blk = TempoBlock {
        header,
        txs,
        senders,
    };
    // Start V2 uninitialized (slot 0 = 0) so the block exercises V1 -> V2 migration and init.
    let v2_uninit = AccountInput {
        code: Bytes::from_static(&[0xef]),
        storage: BTreeMap::from([(U256::ZERO, U256::ZERO)]),
        ..Default::default()
    };
    let pre_state = PreState::Genesis(one_account(VALIDATOR_CONFIG_V2_ADDRESS, v2_uninit));
    let outcome = run(pre_state, vec![blk]);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success),
        "{:?}",
        outcome.receipts
    );
    assert_eq!(outcome.invariant_failures, []);
    for check in validator_config::v1::CHECKS
        .iter()
        .map(|c| c.id)
        .chain(validator_config::v2::CHECKS.iter().map(|c| c.id))
    {
        assert!(counts(&outcome, check).1 > 0, "{check} is not armed");
    }
}

#[test]
fn tip403_probes_tolerate_an_exact_pre_state() {
    let create = ITIP403Registry::createPolicyCall {
        admin: SENDER,
        policyType: ITIP403Registry::PolicyType::WHITELIST,
    }
    .abi_encode();
    let claim = ITIP20::claimRewardsCall {}.abi_encode();
    let blk = t4_block(vec![
        call(0, TIP403_REGISTRY_ADDRESS, create.into(), 2_000_000),
        call(1, PATH_USD_ADDRESS, claim.into(), 2_000_000),
    ]);
    let state = exact_genesis(StateInput::default(), std::slice::from_ref(&blk));
    let outcome = run(exact(state), vec![blk]);
    assert_eq!(outcome.error, ErrorClass::None);
    assert_eq!(outcome.invariant_failures, []);
    assert!(counts(&outcome, "TEMPO-TIP403-COUNTER").1 > 0);
    assert!(counts(&outcome, "TEMPO-TIP403-BUILTINS").1 > 0);
    assert!(counts(&outcome, "TEMPO-TIP403-REWARD-CLAIM-PRE-T9").1 > 0);
}

#[test]
fn tip403_compound_policies_are_gated_to_t2() {
    use tempo_contracts::precompiles::ITIP403Registry::{
        PolicyType, createPolicyCall, setPolicyAdminCall,
    };
    use tempo_precompiles::tip403_registry::slots as tip403_slots;

    let make_t1_block = |tx: Bytes| pre_t4_block(context(TempoHardfork::T1, 0), vec![tx]);

    // Valid T1 state: simple policy views and pre-T2 compound absence hold; T2 compound views stay inactive.
    let create = call(
        0,
        TIP403_REGISTRY_ADDRESS,
        createPolicyCall {
            admin: SENDER,
            policyType: PolicyType::WHITELIST,
        }
        .abi_encode()
        .into(),
        2_000_000,
    );
    let (outcome, rejection) = run_on(
        &Tempo,
        input(
            PreState::Genesis(genesis_state()),
            vec![make_t1_block(create)],
        ),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.receipts.len(), 2);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(outcome.invariant_failures, []);
    assert!(counts(&outcome, "TEMPO-TIP403-POLICY-VIEWS").1 > 0);
    assert!(counts(&outcome, "TEMPO-TIP403-NO-COMPOUND-PRE-T2").1 > 0);
    assert!(
        !outcome
            .invariant_counts
            .contains_key("TEMPO-TIP403-COMPOUND-VIEWS")
    );

    // Unreachable T1 pre-state with a stored COMPOUND record is rejected as BrokenPreState
    // rather than surfacing downstream IMMUTABLE/CALL failures.
    let mut bad_state = genesis_state();
    let reg = bad_state
        .accounts
        .entry(TIP403_REGISTRY_ADDRESS)
        .or_default();
    let record_slot = U256::from(2u64).mapping_slot(tip403_slots::POLICY_RECORDS);
    let packed =
        (U256::from_be_slice(SENDER.as_slice()) << 8) | U256::from(PolicyType::COMPOUND as u8);
    reg.storage
        .insert(tip403_slots::POLICY_ID_COUNTER, U256::from(3u64));
    reg.storage.insert(record_slot, packed);
    let mutate_compound = call(
        0,
        TIP403_REGISTRY_ADDRESS,
        setPolicyAdminCall {
            policyId: 2,
            admin: RECIPIENT,
        }
        .abi_encode()
        .into(),
        2_000_000,
    );
    let (outcome, rejection) = run_on(
        &Tempo,
        input(
            PreState::Genesis(bad_state),
            vec![make_t1_block(mutate_compound)],
        ),
    );
    assert_eq!(outcome.error, ErrorClass::BrokenPreState, "{rejection:?}");
    assert!(
        outcome
            .invariant_failures
            .iter()
            .any(|f| f.violation.id == "TEMPO-TIP403-NO-COMPOUND-PRE-T2"),
        "{:?}",
        outcome.invariant_failures
    );
}

#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::T8)]
#[test_case(TempoHardfork::T15)]
fn virtual_address_operations_hold_every_check_they_arm(hardfork: TempoHardfork) {
    let base = Address::with_last_byte(1) | PATH_USD_ADDRESS;
    let salt = B256::from(U256::from(0xabf52bafu64));
    let hash = keccak256((SENDER, salt).abi_encode_packed());
    let to = Address::new_virtual(MasterId::from_slice(&hash[4..8]), UserTag::repeat_byte(1));
    let (memo, amt, from) = (B256::repeat_byte(0x11), U256::from(50), SENDER);

    let mut txs = Vec::new();
    let mut push = |target: Address, data: Vec<u8>| {
        let nonce = txs.len() as u64;
        txs.push(call(nonce, target, data.into(), 5_000_000));
    };
    push(
        ADDRESS_REGISTRY_ADDRESS,
        IAddressRegistry::registerVirtualMasterCall { salt }.abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::transferCall { to, amount: amt }.abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::transferWithMemoCall {
            to,
            amount: amt,
            memo,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::approveCall {
            spender: from,
            amount: U256::from(200),
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::transferFromCall {
            from,
            to,
            amount: amt,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::approveCall {
            spender: from,
            amount: U256::MAX,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::transferFromWithMemoCall {
            from,
            to,
            amount: amt,
            memo,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        IRolesAuth::grantRoleCall {
            role: ISSUER_ROLE,
            account: from,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::mintCall { to, amount: amt }.abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::mintWithMemoCall {
            to,
            amount: amt,
            memo,
        }
        .abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::setRewardRecipientCall {
            recipient: RECIPIENT,
        }
        .abi_encode(),
    );
    // Blacklist SENDER on base so a subsequent virtual transfer on pathUSD probes BLOCKED_MASTER.
    push(
        TIP403_REGISTRY_ADDRESS,
        ITIP403Registry::createPolicyWithAccountsCall {
            admin: from,
            policyType: ITIP403Registry::PolicyType::BLACKLIST,
            accounts: vec![from],
        }
        .abi_encode(),
    );
    push(
        base,
        ITIP20::changeTransferPolicyIdCall { newPolicyId: 2 }.abi_encode(),
    );
    push(
        PATH_USD_ADDRESS,
        ITIP20::transferCall { to, amount: amt }.abi_encode(),
    );

    let outcome = run(
        genesis(),
        vec![block(BlockHeaderInput::Context(context(hardfork, 0)), txs)],
    );
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success),
        "{:?}",
        outcome.receipts
    );
    assert_eq!(outcome.invariant_failures, []);
    for check in virtual_addresses::CHECKS
        .iter()
        .map(|c| (c.id, c.meta.applies(&hardfork)))
        .chain(
            virtual_addresses::probe::CHECKS
                .iter()
                .map(|c| (c.id, c.meta.applies(&hardfork))),
        )
    {
        if check.1 {
            assert!(
                counts(&outcome, check.0).1 > 0,
                "{} is not armed at {hardfork:?}",
                check.0
            );
        }
    }
}

#[test]
fn block_gas_limits_and_lane_separation_hold() {
    let mut env = context(TempoHardfork::T4, 1);
    env.gas_limit = 500_000_000;
    let burner = address!("000000000000000000000000000000000000b001");
    let edits = one_account(
        burner,
        AccountInput {
            code: Bytes::from_static(&[opcode::JUMPDEST, opcode::PUSH1, 0x00, opcode::JUMP]),
            ..Default::default()
        },
    );
    let ok_blocks = vec![block(
        BlockHeaderInput::Context(env.clone()),
        vec![
            call(0, burner, Bytes::new(), 20_000_000),
            tip20_transfer(1, RECIPIENT, U256::ONE, 20_000_000),
            tip20_transfer(2, RECIPIENT, U256::ONE, 20_000_000),
        ],
    )];
    let state = exact_genesis(edits, &ok_blocks);
    let (outcome, rejection) = run_on(&Tempo, input(exact(state), ok_blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(matches!(outcome.receipts[0].outcome, TxOutcome::Halt(_)));
    assert_eq!(outcome.receipts[1].outcome, TxOutcome::Success);
    for id in [
        tempo_invariants::block::GAS_MONOTONIC,
        tempo_invariants::block::CUMULATIVE_GAS,
        tempo_invariants::block::NON_SHARED_GAS,
        tempo_invariants::block::GENERAL_GAS,
        tempo_invariants::block::SYSTEM_TX_ORDER,
        tx::GAS_BOUNDS,
        tx::GAS_PRICE,
    ] {
        assert!(counts(&outcome, id).1 > 0, "{id} did not arm");
    }

    // Deploys 24,576 zero bytes within the tx gas cap.
    let max_contract_deploy: Bytes = TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce: 0,
            gas_price: 0,
            gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
            to: TxKind::Create,
            value: U256::ZERO,
            input: Bytes::from_static(&[
                opcode::PUSH2,
                0x60,
                0x00,
                opcode::PUSH1,
                0x00,
                opcode::RETURN,
            ]),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into();
    let (outcome, rejection) = run_on(
        &Tempo,
        input(
            genesis(),
            vec![block(
                BlockHeaderInput::Context(env),
                vec![max_contract_deploy],
            )],
        ),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(outcome.invariant_failures, []);
    assert!(counts(&outcome, tx::STATE_CREATION_GAS).1 > 0);
}

#[test]
fn lane_limits_hold_at_every_hardfork() {
    for &hardfork in Tempo::HARDFORKS {
        let mut header = context(hardfork, 0);
        header.gas_limit = 500_000_000;
        let (txs, senders) = if hardfork.is_t4() {
            (vec![], vec![])
        } else {
            (
                vec![subblocks_system_tx(header.block_number)],
                vec![Address::ZERO],
            )
        };
        let header = BlockHeaderInput::Context(header);
        let blocks = vec![TempoBlock {
            header,
            txs,
            senders,
        }];
        let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
        assert_eq!(outcome.error, ErrorClass::None, "{hardfork}: {rejection:?}");
        assert_eq!(outcome.invariant_failures, [], "{hardfork}");
        assert_eq!(
            counts(&outcome, tempo_invariants::block::LANE_LIMITS),
            (1, 1, 0),
            "{hardfork}"
        );
    }
}

#[test]
fn storage_credits_checks_arm_and_hold_across_pre_t7_and_t7() {
    let writer = address!("000000000000000000000000000000000000c001");
    let reverter = address!("000000000000000000000000000000000000c002");
    let edits = StateInput {
        accounts: [
            (
                writer,
                AccountInput {
                    code: Bytes::from_static(&[
                        opcode::PUSH1,
                        0x00,
                        opcode::CALLDATALOAD,
                        opcode::PUSH1,
                        0x00,
                        opcode::SSTORE,
                    ]),
                    storage: [(U256::ZERO, U256::ONE)].into(),
                    ..Default::default()
                },
            ),
            (
                reverter,
                AccountInput {
                    code: Bytes::from_static(&[
                        opcode::PUSH1,
                        0x00,
                        opcode::PUSH1,
                        0x00,
                        opcode::SSTORE,
                        opcode::PUSH1,
                        0x00,
                        opcode::PUSH1,
                        0x00,
                        opcode::REVERT,
                    ]),
                    storage: [(U256::ZERO, U256::ONE)].into(),
                    ..Default::default()
                },
            ),
        ]
        .into(),
    };
    let zero_word = Bytes::from(B256::ZERO.to_vec());
    let one_word = Bytes::from(B256::with_last_byte(1).to_vec());

    let t6_blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T6, 1)),
        vec![call(0, writer, zero_word.clone(), 500_000)],
    )];
    let (outcome, rejection) = run_on(
        &Tempo,
        input(exact(exact_genesis(edits.clone(), &t6_blocks)), t6_blocks),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(counts(&outcome, storage_credits::PRE_T7).1 > 0);

    let t7_blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T7, 1)),
        vec![
            call(0, writer, zero_word, 500_000),
            call(1, writer, one_word, 500_000),
            call(2, reverter, Bytes::new(), 500_000),
        ],
    )];
    let (outcome, rejection) = run_on(
        &Tempo,
        input(exact(exact_genesis(edits, &t7_blocks)), t7_blocks),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(outcome.receipts[1].outcome, TxOutcome::Success);
    assert_eq!(outcome.receipts[2].outcome, TxOutcome::Revert);
    for id in [
        storage_credits::RESERVED_BITS,
        storage_credits::REVERT_ATOMICITY,
        storage_credits::CONSERVATION,
        storage_credits::MODEL,
        tx::STATE_CREATION_GAS,
    ] {
        assert!(counts(&outcome, id).1 > 0, "{id} did not arm on T7");
    }
}

fn aa_base() -> TempoTransaction {
    TempoTransaction {
        chain_id: CHAIN_ID,
        gas_limit: 1_000_000,
        calls: vec![Call::new(RECIPIENT, Bytes::new())],
        ..Default::default()
    }
}

fn encode_aa(tx: TempoTransaction) -> Bytes {
    let sig = TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature()));
    TempoTxEnvelope::AA(tx.into_signed(sig))
        .encoded_2718()
        .into()
}

/// Minimal transactions of every intrinsic shape spend at least the intrinsic gas their hardfork
/// prices: empty calls cost exactly it, so an overpriced component would fire.
#[test]
fn minimal_transactions_spend_their_intrinsic_gas_at_every_hardfork() {
    assert!(crate::crypto::enable(), "mock signatures are enabled");
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let secp = |signer, hash: &B256| {
        TempoSignature::Primitive(PrimitiveSignature::Secp256k1(mock::secp256k1(signer, hash)))
    };
    let encode = |tx: TempoTransaction, signature| -> Bytes {
        TempoTxEnvelope::AA(tx.into_signed(signature))
            .encoded_2718()
            .into()
    };
    let stop_initcode = || Bytes::from_static(&[opcode::STOP]);
    for &hardfork in Tempo::HARDFORKS {
        let header = BlockHeaderInput::Context(context(hardfork, 0));
        let now = chain::header(&spec, &header).unwrap().inner.timestamp;
        let aa = |nonce, calls| TempoTransaction {
            nonce,
            calls,
            fee_token: Some(PATH_USD_ADDRESS),
            ..aa_base()
        };
        let signed = |tx: TempoTransaction| {
            let hash = tx.signature_hash();
            encode(tx, secp(SENDER, &hash))
        };
        let empty_call = || Call::new(RECIPIENT, Bytes::new());
        let create = TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce: 1,
            gas_limit: 1_000_000,
            to: TxKind::Create,
            input: stop_initcode(),
            ..Default::default()
        };
        let create_signature = mock::secp256k1(SENDER, &create.signature_hash());
        let legacy_create: Bytes = TempoTxEnvelope::Legacy(create.into_signed(create_signature))
            .encoded_2718()
            .into();
        let mut txs = vec![
            mock_legacy(SENDER, 0, RECIPIENT, Bytes::new()),
            legacy_create,
            signed(aa(2, vec![empty_call(), empty_call(), empty_call()])),
            signed(aa(3, vec![Call::new(TxKind::Create, stop_initcode())])),
            signed(TempoTransaction {
                nonce_key: U256::ONE,
                ..aa(0, vec![empty_call()])
            }),
        ];
        if hardfork.is_t1() {
            txs.push(signed(TempoTransaction {
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                valid_before: NonZeroU64::new(now + 15),
                ..aa(0, vec![empty_call()])
            }));
        }
        // P256 and WebAuthn senders, sponsored by SENDER.
        let mut p256_senders = [Address::ZERO; 2];
        for (webauthn, p256_sender) in [false, true].into_iter().zip(&mut p256_senders) {
            let (_, x, y, sender) = p256_keypair();
            *p256_sender = sender;
            let mut tx = aa(0, vec![empty_call()]);
            tx.fee_payer_signature = Some(mock::secp256k1(
                SENDER,
                &tx.fee_payer_signature_hash(sender),
            ));
            let hash = tx.signature_hash();
            let signature = if webauthn {
                PrimitiveSignature::WebAuthn(
                    mock::webauthn(x, y, mock::webauthn_data(&hash), &hash).unwrap(),
                )
            } else {
                let (r, s) = mock::p256(&x, &y, &hash);
                PrimitiveSignature::P256(P256SignatureWithPreHash {
                    r,
                    s,
                    pub_key_x: x,
                    pub_key_y: y,
                    pre_hash: false,
                })
            };
            txs.push(encode(tx, TempoSignature::Primitive(signature)));
        }
        // An access key SENDER authorizes in the same transaction signs it.
        let access_key = address!("00000000000000000000000000000000000ac0e5");
        let key_auth =
            KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, access_key);
        let key_auth_hash = key_auth.signature_hash();
        let mut tx = aa(4, vec![empty_call()]);
        tx.key_authorization = Some(key_auth.into_signed(PrimitiveSignature::Secp256k1(
            mock::secp256k1(SENDER, &key_auth_hash),
        )));
        let hash = tx.signature_hash();
        let access_key_signature =
            |hash| PrimitiveSignature::Secp256k1(mock::secp256k1(access_key, &hash));
        let keychain = if hardfork.is_t1c() {
            KeychainSignature::new(
                SENDER,
                access_key_signature(KeychainSignature::signing_hash(hash, SENDER)),
            )
        } else {
            KeychainSignature::new_v1(SENDER, access_key_signature(hash))
        };
        txs.push(encode(tx, TempoSignature::Keychain(keychain)));

        let mut senders = vec![SENDER; txs.len()];
        senders[txs.len() - 3..txs.len() - 1].copy_from_slice(&p256_senders);
        if !hardfork.is_t4() {
            txs.push(subblocks_system_tx(1));
            senders.push(Address::ZERO);
        }
        let block = TempoBlock {
            header,
            txs,
            senders,
        };
        let (outcome, rejection) = run_on(&Tempo, input(genesis(), vec![block]));
        assert_eq!(
            outcome.error,
            ErrorClass::None,
            "{hardfork:?}: {rejection:?}"
        );
        assert_eq!(outcome.invariant_failures, [], "{hardfork:?}");
        let user_txs = outcome.receipts.len() - usize::from(!hardfork.is_t4());
        for receipt in &outcome.receipts[..user_txs] {
            assert_eq!(
                receipt.outcome,
                TxOutcome::Success,
                "{hardfork:?}: {:?}",
                receipt.tx
            );
        }
        let (_, armed, fired) = counts(&outcome, tx::INTRINSIC_GAS);
        assert_eq!((armed, fired), (user_txs as u64, 0), "{hardfork:?}");
    }
}

/// Failed transactions of every shape that writes protocol bookkeeping outside the execution
/// checkpoint keep only that bookkeeping, so no allowed write is missing from the rollback check.
#[test]
fn failed_transactions_keep_only_protocol_bookkeeping_at_every_hardfork() {
    assert!(crate::crypto::enable(), "mock signatures are enabled");
    let spec = chain::chain_spec(&ChainSpecInput::default()).unwrap();
    let encode = |tx: TempoTransaction, signature| -> Bytes {
        TempoTxEnvelope::AA(tx.into_signed(signature))
            .encoded_2718()
            .into()
    };
    let sign = |signer, tx: TempoTransaction| {
        let hash = tx.signature_hash();
        let signature = mock::secp256k1(signer, &hash);
        encode(
            tx,
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(signature)),
        )
    };
    let transfer_call = |amount| {
        Call::new(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount,
            }
            .abi_encode(),
        )
    };
    // A batch whose first call transfers before the second reverts.
    let failing_batch = || vec![transfer_call(U256::ONE), transfer_call(U256::MAX)];
    let access_key = address!("00000000000000000000000000000000000ac0e5");
    // Fees make the payer's, fee manager's, and validator's fee bookkeeping change.
    const GAS_PRICE: u128 = 20_000_000_000;
    for &hardfork in Tempo::HARDFORKS {
        let header = BlockHeaderInput::Context(context(hardfork, 0));
        let now = chain::header(&spec, &header).unwrap().inner.timestamp;
        let aa = |nonce, calls| TempoTransaction {
            nonce,
            calls,
            fee_token: Some(PATH_USD_ADDRESS),
            max_fee_per_gas: GAS_PRICE,
            max_priority_fee_per_gas: GAS_PRICE,
            ..aa_base()
        };
        let overdraw = TxLegacy {
            chain_id: Some(CHAIN_ID),
            gas_price: GAS_PRICE,
            gas_limit: 1_000_000,
            to: TxKind::Call(PATH_USD_ADDRESS),
            input: ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::MAX,
            }
            .abi_encode()
            .into(),
            ..Default::default()
        };
        let overdraw_signature = mock::secp256k1(SENDER, &overdraw.signature_hash());
        let mut txs = vec![
            TempoTxEnvelope::Legacy(overdraw.into_signed(overdraw_signature))
                .encoded_2718()
                .into(),
            sign(SENDER, aa(1, failing_batch())),
            sign(
                SENDER,
                TempoTransaction {
                    nonce_key: U256::ONE,
                    ..aa(0, failing_batch())
                },
            ),
        ];
        if hardfork.is_t1() {
            txs.push(sign(
                SENDER,
                TempoTransaction {
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    valid_before: NonZeroU64::new(now + 15),
                    ..aa(0, failing_batch())
                },
            ));
        }
        // A P256 sender sponsored by SENDER.
        let (_, x, y, sponsored) = p256_keypair();
        let mut tx = aa(0, failing_batch());
        tx.fee_payer_signature = Some(mock::secp256k1(
            SENDER,
            &tx.fee_payer_signature_hash(sponsored),
        ));
        let hash = tx.signature_hash();
        let (r, s) = mock::p256(&x, &y, &hash);
        txs.push(encode(
            tx,
            TempoSignature::Primitive(PrimitiveSignature::P256(P256SignatureWithPreHash {
                r,
                s,
                pub_key_x: x,
                pub_key_y: y,
                pre_hash: false,
            })),
        ));
        // An access key with a spending limit, authorized inline and paying fees under it.
        let key_auth =
            KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, access_key)
                .with_limits(vec![TokenLimit {
                    token: PATH_USD_ADDRESS,
                    limit: U256::from(1_000_000_000_000u64),
                    period: 0,
                }]);
        let key_auth_hash = key_auth.signature_hash();
        let mut tx = TempoTransaction {
            gas_limit: 3_000_000,
            ..aa(2, failing_batch())
        };
        tx.key_authorization = Some(key_auth.into_signed(PrimitiveSignature::Secp256k1(
            mock::secp256k1(SENDER, &key_auth_hash),
        )));
        let access_key_signed = |tx: TempoTransaction| {
            let hash = tx.signature_hash();
            let access_key_signature =
                |hash| PrimitiveSignature::Secp256k1(mock::secp256k1(access_key, &hash));
            let keychain = if hardfork.is_t1c() {
                KeychainSignature::new(
                    SENDER,
                    access_key_signature(KeychainSignature::signing_hash(hash, SENDER)),
                )
            } else {
                KeychainSignature::new_v1(SENDER, access_key_signature(hash))
            };
            encode(tx, TempoSignature::Keychain(keychain))
        };
        txs.push(access_key_signed(tx));
        // The key authorization persists, so the key spends against its limit without one.
        txs.push(access_key_signed(aa(3, failing_batch())));

        let mut senders = vec![SENDER; txs.len()];
        senders[txs.len() - 3] = sponsored;
        let failed = txs.len();
        if !hardfork.is_t4() {
            txs.push(subblocks_system_tx(1));
            senders.push(Address::ZERO);
        }
        let block = TempoBlock {
            header,
            txs,
            senders,
        };
        let (outcome, rejection) = run_on(&Tempo, input(genesis(), vec![block]));
        assert_eq!(
            outcome.error,
            ErrorClass::None,
            "{hardfork:?}: {rejection:?}"
        );
        assert_eq!(outcome.invariant_failures, [], "{hardfork:?}");
        for receipt in &outcome.receipts[..failed] {
            assert_eq!(
                receipt.outcome,
                TxOutcome::Revert,
                "{hardfork:?}: {:?}",
                receipt.tx
            );
        }
        let (_, armed, fired) = counts(&outcome, tx::ROLLBACK);
        assert_eq!((armed, fired), (failed as u64, 0), "{hardfork:?}");
    }
}

#[test]
fn tempo_aa_tx_invariants_arm() {
    let mut sponsored = TempoTransaction {
        nonce_key: U256::ONE,
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![
            Call::new(RECIPIENT, Bytes::new()),
            Call::new(RECIPIENT, Bytes::new()),
        ],
        valid_after: NonZeroU64::new(T4_NOW - 10),
        valid_before: NonZeroU64::new(T4_NOW + 100),
        ..aa_base()
    };
    let sponsor_sig = Signature::test_signature();
    assert_ne!(
        sponsor_sig
            .recover_address_from_prehash(&sponsored.fee_payer_signature_hash(SENDER))
            .expect("valid test signature"),
        SENDER
    );
    sponsored.fee_payer_signature = Some(sponsor_sig);

    let expiring = TempoTransaction {
        nonce_key: TEMPO_EXPIRING_NONCE_KEY,
        fee_token: Some(PATH_USD_ADDRESS),
        valid_before: NonZeroU64::new(T4_NOW + 15),
        ..aa_base()
    };

    let read_2d_nonce = call(
        1,
        NONCE_PRECOMPILE_ADDRESS,
        INonce::getNonceCall {
            account: SENDER,
            nonceKey: U256::ONE,
        }
        .abi_encode()
        .into(),
        100_000,
    );
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
        vec![
            transfer(0, 1),
            encode_aa(sponsored),
            encode_aa(expiring),
            read_2d_nonce,
        ],
    )];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[3].outcome, TxOutcome::Success);
    assert_eq!(
        INonce::getNonceCall::abi_decode_returns(&outcome.receipts[3].output).unwrap(),
        1
    );
    for id in [
        tx::GAS_LIMIT,
        tx::GAS_BOUNDS,
        tx::GAS_PRICE,
        tx::ZERO_VALUE,
        tx::CHAIN_ID,
        tx::AA_CALLS,
        tx::TIME_WINDOW,
        tx::FEE_PAYER,
        tx::PROTOCOL_NONCE,
        tx::EXPIRING_NONCE_REPLAY,
    ] {
        assert!(counts(&outcome, id).1 > 0, "{id} did not arm");
    }
}

/// A legacy CREATE of `initcode`, signed with a placeholder: tests give its sender.
fn legacy_create(nonce: u64, initcode: &'static [u8]) -> Bytes {
    TempoTxEnvelope::Legacy(
        TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce,
            gas_price: 0,
            gas_limit: 2_000_000,
            to: TxKind::Create,
            value: U256::ZERO,
            input: Bytes::from_static(initcode),
        }
        .into_signed(Signature::test_signature()),
    )
    .encoded_2718()
    .into()
}

#[test]
fn create_transactions_deploy_at_the_derived_address_and_bump_the_protocol_nonce_once() {
    const DEPLOY: &[u8] = &[opcode::PUSH1, 0x01, opcode::PUSH1, 0x00, opcode::RETURN];
    const REVERT: &[u8] = &[opcode::PUSH1, 0x00, opcode::PUSH1, 0x00, opcode::REVERT];
    const HALT: &[u8] = &[opcode::INVALID];
    let aa_create = |nonce_key: U256, nonce: u64, initcode: &'static [u8]| {
        encode_aa(TempoTransaction {
            nonce_key,
            nonce,
            gas_limit: 2_000_000,
            valid_before: (nonce_key == TEMPO_EXPIRING_NONCE_KEY)
                .then(|| NonZeroU64::new(T4_NOW + 15))
                .flatten(),
            calls: vec![Call::new(TxKind::Create, Bytes::from_static(initcode))],
            ..aa_base()
        })
    };
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
        vec![
            legacy_create(0, DEPLOY),
            legacy_create(1, REVERT),
            legacy_create(2, HALT),
            aa_create(U256::ZERO, 3, REVERT),
            aa_create(U256::ZERO, 4, DEPLOY),
            aa_create(U256::ONE, 0, REVERT),
            aa_create(U256::ONE, 1, DEPLOY),
            aa_create(TEMPO_EXPIRING_NONCE_KEY, 0, DEPLOY),
        ],
    )];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(
        outcome
            .receipts
            .iter()
            .map(|receipt| match receipt.outcome {
                TxOutcome::Halt(_) => "halt",
                TxOutcome::Revert => "revert",
                TxOutcome::Success => "success",
            })
            .collect::<Vec<_>>(),
        [
            "success", "revert", "halt", "revert", "success", "revert", "success", "success"
        ]
    );
    assert_eq!(counts(&outcome, tx::PROTOCOL_NONCE).1, 8);
    assert_eq!(counts(&outcome, tx::CREATE_ADDRESS).1, 8);
}

/// Appends code that halts with an invalid jump when the top of the stack is zero.
fn require_nonzero(code: &mut Vec<u8>) {
    code.extend_from_slice(&[opcode::ISZERO, opcode::PUSH2, 0xff, 0xff, opcode::JUMPI]);
}

/// Appends code that calls the storage credits precompile with `data`, statically with its
/// 32-byte return word at memory `ret_off` when one is given, and halts unless the call succeeds.
fn push_call(code: &mut Vec<u8>, data: &[u8], ret_off: Option<u8>) {
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.push(opcode::PUSH32);
        code.extend_from_slice(&word);
        code.extend_from_slice(&[opcode::PUSH1, (i * 32) as u8, opcode::MSTORE]);
    }
    let (ret_sz, ret_pos, op) = match ret_off {
        Some(off) => (0x20, off, opcode::STATICCALL),
        None => (0x00, 0x00, opcode::CALL),
    };
    code.extend_from_slice(&[
        opcode::PUSH1,
        ret_sz,
        opcode::PUSH1,
        ret_pos,
        opcode::PUSH1,
        data.len() as u8,
        opcode::PUSH1,
        0x00,
    ]);
    if op == opcode::CALL {
        code.extend_from_slice(&[opcode::PUSH1, 0x00]);
    }
    code.push(opcode::PUSH20);
    code.extend_from_slice(STORAGE_CREDITS_ADDRESS.as_slice());
    code.extend_from_slice(&[opcode::GAS, op]);
    require_nonzero(code);
}

/// Each credit mode prices a contract's zero crossings exactly as TIP-1060 does, which
/// TEMPO-SC-MODEL replays against what execution commits.
#[test]
fn storage_credit_modes_price_zero_crossings_exactly() {
    // A contract that sets the mode and budget, then writes `writes` as (slot, value) in order.
    let program = |mode: Option<IStorageCredits::Mode>,
                   budget: Option<u64>,
                   writes: &[(u8, u8)]| {
        let mut code = Vec::new();
        if let Some(new_mode) = mode {
            push_call(
                &mut code,
                &IStorageCredits::setModeCall { newMode: new_mode }.abi_encode(),
                None,
            );
        }
        if let Some(credits) = budget {
            push_call(
                &mut code,
                &IStorageCredits::setBudgetCall { credits }.abi_encode(),
                None,
            );
        }
        for &(slot, value) in writes {
            code.extend_from_slice(&[opcode::PUSH1, value, opcode::PUSH1, slot, opcode::SSTORE]);
        }
        Bytes::from(code)
    };
    use IStorageCredits::Mode::{Direct, Preserve};
    // (contract, credits before, program, credits after)
    let cases = [
        // Refund: a clear mints, a creation and a slot cleared and refilled are refunded at the end.
        (
            address!("000000000000000000000000000000000000c301"),
            5,
            program(None, None, &[(0, 0), (2, 1), (1, 0), (1, 7)]),
            5,
        ),
        (
            address!("000000000000000000000000000000000000c302"),
            5,
            program(Some(Preserve), None, &[(0, 0), (2, 1)]),
            6,
        ),
        // Unbounded Direct spends the one credit, then pays gas; the clear mints it back.
        (
            address!("000000000000000000000000000000000000c303"),
            1,
            program(Some(Direct), None, &[(2, 1), (3, 1), (0, 0)]),
            1,
        ),
        // Bounded Direct spends credits only up to the budget.
        (
            address!("000000000000000000000000000000000000c304"),
            5,
            program(Some(Direct), Some(1), &[(2, 1), (3, 1)]),
            4,
        ),
        // Minting saturates, and the refund is then settled from the saturated balance.
        (
            address!("000000000000000000000000000000000000c305"),
            u64::MAX,
            program(None, None, &[(0, 0), (2, 1)]),
            u64::MAX - 1,
        ),
    ];

    let mut credits = genesis_state()
        .accounts
        .remove(&STORAGE_CREDITS_ADDRESS)
        .unwrap_or_default();
    let mut accounts = BTreeMap::new();
    let mut txs = Vec::new();
    for (nonce, (contract, before, code, _)) in cases.iter().enumerate() {
        credits
            .storage
            .insert(StorageCredits::slot(*contract), U256::from(*before));
        accounts.insert(
            *contract,
            AccountInput {
                code: code.clone(),
                storage: [(U256::ZERO, U256::ONE), (U256::ONE, U256::ONE)].into(),
                ..Default::default()
            },
        );
        txs.push(call(nonce as u64, *contract, Bytes::new(), 2_000_000));
    }
    accounts.insert(STORAGE_CREDITS_ADDRESS, credits);
    let edits = StateInput { accounts };
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T7, 1)),
        txs,
    )];
    let (outcome, rejection) = run_on(&Tempo, input(exact(exact_genesis(edits, &blocks)), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success)
    );
    for (contract, before, _, after) in cases {
        let committed = storage_at(&outcome.state_diff.total, STORAGE_CREDITS_ADDRESS)
            .find(|change| change.slot == StorageCredits::slot(contract))
            .map_or(U256::from(before), |change| change.after);
        assert_eq!(committed, U256::from(after), "{contract}");
    }
    for id in [storage_credits::MODEL, storage_credits::TRANSIENT_RESET] {
        assert!(counts(&outcome, id).1 > 0, "{id} did not arm");
    }
}

#[test]
fn tip1060_transient_mode_and_budget_reset_across_transactions() {
    let set_transient = TempoTransaction {
        calls: vec![
            Call::new(
                STORAGE_CREDITS_ADDRESS,
                IStorageCredits::setModeCall {
                    newMode: IStorageCredits::Mode::Preserve,
                }
                .abi_encode(),
            ),
            Call::new(
                STORAGE_CREDITS_ADDRESS,
                IStorageCredits::setBudgetCall { credits: 5 }.abi_encode(),
            ),
        ],
        ..aa_base()
    };
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T7, 1)),
        vec![
            encode_aa(set_transient),
            call(
                1,
                STORAGE_CREDITS_ADDRESS,
                IStorageCredits::modeOfCall { account: SENDER }
                    .abi_encode()
                    .into(),
                100_000,
            ),
            call(
                2,
                STORAGE_CREDITS_ADDRESS,
                IStorageCredits::budgetOfCall { account: SENDER }
                    .abi_encode()
                    .into(),
                100_000,
            ),
        ],
    )];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success)
    );
    assert_eq!(
        IStorageCredits::modeOfCall::abi_decode_returns(&outcome.receipts[1].output).unwrap(),
        IStorageCredits::Mode::Refund
    );
    assert_eq!(
        IStorageCredits::budgetOfCall::abi_decode_returns(&outcome.receipts[2].output).unwrap(),
        0
    );

    // Caught child revert rolls back transient mode and budget changes for the calling contract.
    let (outer, inner) = (
        address!("000000000000000000000000000000000000c201"),
        address!("000000000000000000000000000000000000c202"),
    );
    let sentinel = [0xde, 0xad, 0xbe, 0xef];
    let mut inner_code = Vec::new();
    push_call(
        &mut inner_code,
        &IStorageCredits::setModeCall {
            newMode: IStorageCredits::Mode::Direct,
        }
        .abi_encode(),
        None,
    );
    push_call(
        &mut inner_code,
        &IStorageCredits::setBudgetCall { credits: 7 }.abi_encode(),
        None,
    );
    push_call(
        &mut inner_code,
        &IStorageCredits::modeOfCall { account: outer }.abi_encode(),
        Some(0x80),
    );
    inner_code.extend_from_slice(&[
        opcode::PUSH1,
        0x80,
        opcode::MLOAD,
        opcode::PUSH1,
        IStorageCredits::Mode::Direct as u8,
        opcode::EQ,
    ]);
    require_nonzero(&mut inner_code);
    push_call(
        &mut inner_code,
        &IStorageCredits::budgetOfCall { account: outer }.abi_encode(),
        Some(0xa0),
    );
    inner_code.extend_from_slice(&[
        opcode::PUSH1,
        0xa0,
        opcode::MLOAD,
        opcode::PUSH1,
        0x07,
        opcode::EQ,
    ]);
    require_nonzero(&mut inner_code);
    inner_code.extend_from_slice(&[
        opcode::PUSH1,
        0x01,
        opcode::PUSH1,
        0x00,
        opcode::SSTORE,
        opcode::PUSH4,
    ]);
    inner_code.extend_from_slice(&sentinel);
    inner_code.extend_from_slice(&[
        opcode::PUSH1,
        0x00,
        opcode::MSTORE,
        opcode::PUSH1,
        0x04,
        opcode::PUSH1,
        0x1c,
        opcode::REVERT,
    ]);

    let mut outer_code = Vec::new();
    push_call(
        &mut outer_code,
        &IStorageCredits::setModeCall {
            newMode: IStorageCredits::Mode::Preserve,
        }
        .abi_encode(),
        None,
    );
    // DELEGATECALL inner so inner mutates outer's transient state and storage before reverting with sentinel.
    outer_code.extend_from_slice(&[
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::PUSH20,
    ]);
    outer_code.extend_from_slice(inner.as_slice());
    outer_code.extend_from_slice(&[opcode::GAS, opcode::DELEGATECALL, opcode::ISZERO]);
    require_nonzero(&mut outer_code);
    outer_code.extend_from_slice(&[opcode::RETURNDATASIZE, opcode::PUSH1, 0x04, opcode::EQ]);
    require_nonzero(&mut outer_code);
    outer_code.extend_from_slice(&[
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x00,
        opcode::MSTORE,
        opcode::PUSH1,
        0x04,
        opcode::PUSH1,
        0x00,
        opcode::PUSH1,
        0x1c,
        opcode::RETURNDATACOPY,
        opcode::PUSH1,
        0x00,
        opcode::MLOAD,
        opcode::PUSH4,
    ]);
    outer_code.extend_from_slice(&sentinel);
    outer_code.push(opcode::EQ);
    require_nonzero(&mut outer_code);
    push_call(
        &mut outer_code,
        &IStorageCredits::modeOfCall { account: outer }.abi_encode(),
        Some(0x40),
    );
    push_call(
        &mut outer_code,
        &IStorageCredits::budgetOfCall { account: outer }.abi_encode(),
        Some(0x60),
    );
    outer_code.extend_from_slice(&[
        opcode::PUSH1,
        0x00,
        opcode::SLOAD,
        opcode::PUSH1,
        0x80,
        opcode::MSTORE,
        opcode::PUSH1,
        0x60,
        opcode::PUSH1,
        0x40,
        opcode::RETURN,
    ]);

    let edits = StateInput {
        accounts: [
            (
                outer,
                AccountInput {
                    code: outer_code.into(),
                    ..Default::default()
                },
            ),
            (
                inner,
                AccountInput {
                    code: inner_code.into(),
                    ..Default::default()
                },
            ),
        ]
        .into(),
    };
    let rollback_blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T7, 1)),
        vec![call(0, outer, Bytes::new(), 2_000_000)],
    )];
    let (outcome, rejection) = run_on(
        &Tempo,
        input(
            exact(exact_genesis(edits, &rollback_blocks)),
            rollback_blocks,
        ),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(outcome.receipts[0].output.len(), 96);
    assert_eq!(
        IStorageCredits::modeOfCall::abi_decode_returns(&outcome.receipts[0].output[..32]).unwrap(),
        IStorageCredits::Mode::Preserve
    );
    assert_eq!(
        IStorageCredits::budgetOfCall::abi_decode_returns(&outcome.receipts[0].output[32..64])
            .unwrap(),
        0
    );
    assert_eq!(
        U256::from_be_slice(&outcome.receipts[0].output[64..]),
        U256::ZERO
    );
}

#[test]
fn expiring_nonce_cross_sponsor_copy_is_replay_only_from_t1b() {
    let amount = U256::from(1_000_000u64);
    // Two copies of one expiring-nonce transfer valid until `now + 15`, co-signed by different
    // sponsors, and the genesis edits funding both.
    let sponsored_copies = |now: u64| {
        let base = TempoTransaction {
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            max_fee_per_gas: 1_000_000_000,
            fee_token: Some(PATH_USD_ADDRESS),
            valid_before: NonZeroU64::new(now + 15),
            calls: vec![Call::new(
                PATH_USD_ADDRESS,
                ITIP20::transferCall {
                    to: RECIPIENT,
                    amount,
                }
                .abi_encode(),
            )],
            ..aa_base()
        };
        let sponsor_a_sig = Signature::test_signature();
        let sponsor_b_sig = Signature::new(U256::from(2), U256::from(2), false);
        let fee_hash = base.fee_payer_signature_hash(SENDER);
        let sponsor_a = sponsor_a_sig
            .recover_address_from_prehash(&fee_hash)
            .expect("valid sponsor A signature");
        let sponsor_b = sponsor_b_sig
            .recover_address_from_prehash(&fee_hash)
            .expect("valid sponsor B signature");
        assert_ne!(sponsor_a, sponsor_b);
        assert_ne!(sponsor_a, SENDER);
        assert_ne!(sponsor_b, SENDER);

        let tx_a = encode_aa(TempoTransaction {
            fee_payer_signature: Some(sponsor_a_sig),
            ..base.clone()
        });
        let tx_b = encode_aa(TempoTransaction {
            fee_payer_signature: Some(sponsor_b_sig),
            ..base
        });

        let sponsor_fund = U256::from(10_000_000_000_000_000u64);
        let mut path_usd = path_usd(&mut genesis_state()).clone();
        for sponsor in [sponsor_a, sponsor_b] {
            *path_usd
                .storage
                .entry(sponsor.mapping_slot(tip20_slots::BALANCES))
                .or_default() += sponsor_fund;
            *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += sponsor_fund;
        }
        let edits = StateInput {
            accounts: [(PATH_USD_ADDRESS, path_usd)].into(),
        };
        (tx_a, tx_b, edits)
    };

    // Before T1B the replay entry is keyed by the transaction hash, which covers the fee
    // payer's signature, so each sponsor's copy executes once.
    let t1_now = MODERATO_T1A_TIMESTAMP - 1;
    let (tx_a, tx_b, edits) = sponsored_copies(t1_now);
    let t1_block = pre_t4_block(context(TempoHardfork::T1, t1_now), vec![tx_a, tx_b]);
    let (t1_outcome, t1_rejection) =
        run_on(&Tempo, input(PreState::Genesis(edits), vec![t1_block]));
    assert_eq!(t1_outcome.error, ErrorClass::None, "{t1_rejection:?}");
    assert_eq!(t1_outcome.invariant_failures, []);
    assert_eq!(t1_outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(t1_outcome.receipts[1].outcome, TxOutcome::Success);
    assert_eq!(counts(&t1_outcome, tx::EXPIRING_NONCE_REPLAY).1, 2);

    let (tx_a, tx_b, edits) = sponsored_copies(T4_NOW);
    let mut pre_state = exact_genesis(
        edits.clone(),
        &[block(
            BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
            vec![tx_a.clone()],
        )],
    );
    for (address, account) in exact_genesis(
        edits,
        &[block(
            BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
            vec![tx_b.clone()],
        )],
    )
    .accounts
    {
        let entry = pre_state
            .accounts
            .entry(address)
            .or_insert_with(|| account.clone());
        for (slot, value) in account.storage {
            entry.storage.entry(slot).or_insert(value);
        }
    }

    let same_block = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
        vec![tx_a.clone(), tx_b.clone()],
    )];
    let (same_outcome, same_rejection) =
        run_on(&Tempo, input(exact(pre_state.clone()), same_block));
    assert_eq!(same_outcome.error, ErrorClass::Rejected);
    assert!(
        same_rejection
            .expect("expected replay rejection")
            .reason()
            .contains("ExpiringNonceReplay")
    );

    let two_blocks = vec![
        block(
            BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
            vec![tx_a],
        ),
        block(
            BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW + 1)),
            vec![tx_b],
        ),
    ];
    let (outcome, rejection) = run_on(&Tempo, input(exact(pre_state), two_blocks));
    assert_eq!(outcome.error, ErrorClass::Rejected);
    assert!(
        rejection
            .expect("expected replay rejection")
            .reason()
            .contains("ExpiringNonceReplay")
    );
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts.len(), 1);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(counts(&outcome, tx::EXPIRING_NONCE_REPLAY).1, 1);
    let recipient_balance = storage_at(&outcome.state_diff.total, PATH_USD_ADDRESS)
        .find(|change| change.slot == RECIPIENT.mapping_slot(tip20_slots::BALANCES))
        .expect("recipient balance changed");
    assert_eq!(recipient_balance.after - recipient_balance.before, amount);
}

#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::T7)]
#[test_case(TempoHardfork::latest())]
fn fees_are_charged_to_the_fee_payer_by_the_gas_used(hardfork: TempoHardfork) {
    let basefee = 1_000_000_000;
    let amount = U256::from(1_000_000u64);
    let mut sponsored = TempoTransaction {
        nonce_key: U256::ONE,
        max_fee_per_gas: 2 * u128::from(basefee),
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![Call::new(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount,
            }
            .abi_encode(),
        )],
        ..aa_base()
    };
    let sponsor_sig = Signature::test_signature();
    let sponsor = sponsor_sig
        .recover_address_from_prehash(&sponsored.fee_payer_signature_hash(SENDER))
        .expect("valid test signature");
    sponsored.fee_payer_signature = Some(sponsor_sig);
    let sponsor_slot = sponsor.mapping_slot(tip20_slots::BALANCES);
    let mut genesis = genesis_state();
    let path_usd = path_usd(&mut genesis);
    let sponsor_fund = U256::from(1_000_000_000u64);
    path_usd.storage.insert(sponsor_slot, sponsor_fund);
    *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += sponsor_fund;
    let edits = StateInput {
        accounts: [(PATH_USD_ADDRESS, path_usd.clone())].into(),
    };

    let blocks = vec![
        // Free at a zero base fee: nothing is charged.
        block(
            BlockHeaderInput::Context(context(hardfork, 0)),
            vec![transfer(0, 1)],
        ),
        block(
            BlockHeaderInput::Context(BlockContextInput {
                basefee,
                ..context(hardfork, 1)
            }),
            vec![encode_aa(sponsored)],
        ),
    ];
    let (outcome, rejection) = run_on(&Tempo, input(PreState::Genesis(edits), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|r| r.outcome == TxOutcome::Success)
    );
    assert_eq!(counts(&outcome, fee_amm::CHARGE).1, 2);

    let fee = calc_gas_balance_spending(
        outcome.receipts[1].gas.tx_gas_used(),
        outcome.receipts[1].effective_gas_price,
    );
    assert!(!fee.is_zero());
    let moved = |holder: Address| {
        let change = storage_at(&outcome.state_diff.total, PATH_USD_ADDRESS)
            .find(|change| change.slot == holder.mapping_slot(tip20_slots::BALANCES))
            .expect("balance changed");
        (change.before, change.after)
    };
    let (before, after) = moved(sponsor);
    assert_eq!(before - after, fee);
    let (before, after) = moved(SENDER);
    assert_eq!(before - after, amount + U256::ONE);
    let (before, after) = moved(TIP_FEE_MANAGER_ADDRESS);
    assert_eq!(after - before, fee);
}

#[test]
fn failed_aa_batch_rolls_back_prior_calls() {
    let mut path_usd = path_usd(&mut genesis_state()).clone();
    let sender_slot = SENDER.mapping_slot(tip20_slots::BALANCES);
    let recipient_slot = RECIPIENT.mapping_slot(tip20_slots::BALANCES);
    let old_sender = path_usd
        .storage
        .insert(sender_slot, U256::from(5_000_000u64))
        .unwrap_or_default();
    let supply = path_usd.storage.entry(TOTAL_SUPPLY).or_default();
    *supply = *supply - old_sender + U256::from(5_000_000u64);
    let edits = StateInput {
        accounts: [(PATH_USD_ADDRESS, path_usd)].into(),
    };

    let batch = encode_aa(TempoTransaction {
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![
            Call::new(
                PATH_USD_ADDRESS,
                ITIP20::transferCall {
                    to: RECIPIENT,
                    amount: U256::from(1_000_000u64),
                }
                .abi_encode(),
            ),
            Call::new(
                PATH_USD_ADDRESS,
                ITIP20::transferCall {
                    to: RECIPIENT,
                    amount: U256::from(6_000_000u64),
                }
                .abi_encode(),
            ),
        ],
        ..aa_base()
    });
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
        vec![batch],
    )];
    let (outcome, rejection) = run_on(&Tempo, input(exact(exact_genesis(edits, &blocks)), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Revert);
    assert_eq!(counts(&outcome, tx::ROLLBACK), (1, 1, 0));
    assert_eq!(
        outcome.receipts[0].output.as_ref(),
        ITIP20::InsufficientBalance {
            available: U256::from(4_000_000u64),
            required: U256::from(6_000_000u64),
            token: PATH_USD_ADDRESS,
        }
        .abi_encode()
    );
    assert!(outcome.receipts[0].logs.is_empty());
    assert!(
        storage_at(&outcome.state_diff.total, PATH_USD_ADDRESS)
            .all(|change| change.slot != sender_slot && change.slot != recipient_slot)
    );
    let sender_account = outcome
        .state_diff
        .total
        .accounts
        .iter()
        .find(|account| account.address == SENDER)
        .expect("sender nonce changed");
    assert_eq!(sender_account.nonce, Some(1));
}

/// A successful batch applies every call, each seeing the state the calls before it left: the
/// `transferFrom` spends the allowance the `approve` before it granted.
#[test]
fn successful_aa_batch_applies_every_call_in_order() {
    let transfer = |amount: u64| {
        Call::new(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::from(amount),
            }
            .abi_encode(),
        )
    };
    let batch = encode_aa(TempoTransaction {
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![
            transfer(1),
            transfer(2),
            Call::new(
                PATH_USD_ADDRESS,
                ITIP20::approveCall {
                    spender: SENDER,
                    amount: U256::from(4),
                }
                .abi_encode(),
            ),
            Call::new(
                PATH_USD_ADDRESS,
                ITIP20::transferFromCall {
                    from: SENDER,
                    to: RECIPIENT,
                    amount: U256::from(4),
                }
                .abi_encode(),
            ),
        ],
        ..aa_base()
    });
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), vec![t4_block(vec![batch])]));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    let recipient_slot = RECIPIENT.mapping_slot(tip20_slots::BALANCES);
    let recipient = storage_at(&outcome.state_diff.total, PATH_USD_ADDRESS)
        .find(|change| change.slot == recipient_slot)
        .expect("the recipient's balance changed");
    assert_eq!(recipient.after - recipient.before, U256::from(7));
}

/// The access key [`access_key_txs`] authorizes.
const LIMITED_ACCESS_KEY: Address = address!("00000000000000000000000000000000000000c1");

/// An access key [`SENDER`] authorizes in its first transaction, with a limit of 1,000,000
/// pathUSD, then signs a transaction making `calls` at nonce 1, in the keychain signature version
/// `hardfork` accepts.
fn access_key_txs(hardfork: TempoHardfork, calls: Vec<Call>) -> Vec<Bytes> {
    let key = LIMITED_ACCESS_KEY;
    let authorization = KeyAuthorization {
        limits: Some(vec![TokenLimit {
            token: PATH_USD_ADDRESS,
            limit: U256::from(1_000_000),
            period: 0,
        }]),
        ..KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, key)
    };
    let signature = mock::secp256k1(SENDER, &authorization.signature_hash());
    let fee = TempoTransaction {
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 20_000_000_000,
        fee_token: Some(PATH_USD_ADDRESS),
        ..aa_base()
    };
    let authorize = TempoTransaction {
        gas_limit: 3_000_000,
        key_authorization: Some(
            authorization.into_signed(PrimitiveSignature::Secp256k1(signature)),
        ),
        ..fee.clone()
    };
    let spend = TempoTransaction {
        nonce: 1,
        calls,
        ..fee
    };
    let signature = if hardfork.is_t1c() {
        let hash = KeychainSignature::signing_hash(spend.signature_hash(), SENDER);
        KeychainSignature::new(
            SENDER,
            PrimitiveSignature::Secp256k1(mock::secp256k1(key, &hash)),
        )
    } else {
        let signature = mock::secp256k1(key, &spend.signature_hash());
        KeychainSignature::new_v1(SENDER, PrimitiveSignature::Secp256k1(signature))
    };
    let signature = TempoSignature::Keychain(signature);
    vec![
        encode_aa(authorize),
        TempoTxEnvelope::AA(spend.into_signed(signature))
            .encoded_2718()
            .into(),
    ]
}

#[test]
fn access_key_txs_hold_the_keychain_checks() {
    assert!(crypto::enable());
    let pay = ITIP20::transferCall {
        to: RECIPIENT,
        amount: U256::from(100),
    };
    for hardfork in [
        TempoHardfork::T1,
        TempoHardfork::T1C,
        TempoHardfork::T2,
        TempoHardfork::T4,
        TempoHardfork::T7,
    ] {
        let txs = access_key_txs(
            hardfork,
            vec![Call::new(PATH_USD_ADDRESS, pay.abi_encode())],
        );
        let header = context(hardfork, T4_NOW);
        let blocks = vec![if hardfork.is_t4() {
            block(BlockHeaderInput::Context(header), txs)
        } else {
            pre_t4_block(header, txs)
        }];
        let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
        assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
        assert!(
            outcome
                .receipts
                .iter()
                .all(|r| r.outcome == TxOutcome::Success)
        );
        assert_eq!(outcome.invariant_failures, []);
        let mut ids = vec![
            keychain::REVOKED,
            keychain::EXPIRED,
            keychain::authorization::KEY_AUTHORIZATION_SIGNER,
            keychain::authorization::KEY_AUTHORIZATION_CHAIN,
            keychain::authorization::KEY_AUTHORIZATION_RECORDED,
            keychain::authorization::KEY_AUTHORIZATION_LIMITS,
        ];
        if hardfork.is_t3() {
            ids.extend([keychain::SPEND_LIMIT, keychain::FEE_REFUND]);
        }
        for id in ids {
            assert_eq!(counts(&outcome, id), (1, 1, 0), "{hardfork:?} {id}");
        }
    }
}

/// The slot holding what [`SENDER`]'s access key `key_id` has left to spend in pathUSD.
fn path_usd_limit_slot(key_id: Address) -> U256 {
    use tempo_precompiles::{
        account_keychain::{AccountKeychain, SpendingLimitState, slots},
        storage::Mapping,
    };
    let limits = Mapping::<B256, Mapping<Address, SpendingLimitState>>::new(
        slots::SPENDING_LIMITS,
        ACCOUNT_KEYCHAIN_ADDRESS,
    );
    limits[AccountKeychain::spending_limit_key(SENDER, key_id)][PATH_USD_ADDRESS]
        .remaining
        .slot()
}

/// Before T3, where no invariant judges its spends, the key [`access_key_txs`] authorizes pays
/// its fee and a pathUSD transfer of `amount` out of its limit. The fee comes off first, at most
/// the 20,000 its gas limit allows, so the transfer can spend the 980,000 left: within that it
/// succeeds and the limit falls by the fee and the transfer, over it the call reverts with
/// `SpendingLimitExceeded` and the limit falls by the fee alone. From T1C the unused fee is
/// refunded to the limit, so the fee charged is the gas used; at T1 it stays the maximum.
#[test_case(TempoHardfork::T1, 980_000, TxOutcome::Success; "T1 within the limit")]
#[test_case(TempoHardfork::T1, 980_001, TxOutcome::Revert; "T1 over the limit")]
#[test_case(TempoHardfork::T1C, 980_000, TxOutcome::Success; "T1C within the limit")]
#[test_case(TempoHardfork::T1C, 980_001, TxOutcome::Revert; "T1C over the limit")]
#[test_case(TempoHardfork::T2, 980_000, TxOutcome::Success; "T2 within the limit")]
#[test_case(TempoHardfork::T2, 980_001, TxOutcome::Revert; "T2 over the limit")]
fn a_pre_t3_access_key_pays_its_fee_and_transfer_from_its_limit(
    hardfork: TempoHardfork,
    amount: u64,
    expected: TxOutcome,
) {
    assert!(crypto::enable());
    let pay = ITIP20::transferCall {
        to: RECIPIENT,
        amount: U256::from(amount),
    };
    let txs = access_key_txs(
        hardfork,
        vec![Call::new(PATH_USD_ADDRESS, pay.abi_encode())],
    );
    let blocks = vec![pre_t4_block(context(hardfork, T4_NOW), txs)];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    let spend = &outcome.receipts[1];
    assert_eq!(spend.outcome, expected);
    let spent = if expected == TxOutcome::Success {
        U256::from(amount)
    } else {
        assert_eq!(
            spend.output.as_ref(),
            IAccountKeychain::SpendingLimitExceeded::SELECTOR
        );
        U256::ZERO
    };
    let max_fee = calc_gas_balance_spending(aa_base().gas_limit, spend.effective_gas_price);
    assert_eq!(max_fee, U256::from(20_000));
    let fee = if hardfork.is_t1c() {
        calc_gas_balance_spending(spend.gas.tx_gas_used(), spend.effective_gas_price)
    } else {
        max_fee
    };
    let limit_slot = path_usd_limit_slot(LIMITED_ACCESS_KEY);
    let limit = storage_at(
        &outcome.state_diff.blocks[0].txs[1],
        ACCOUNT_KEYCHAIN_ADDRESS,
    )
    .find(|change| change.slot == limit_slot)
    .expect("the spend charges the key's limit");
    let authorized = U256::from(1_000_000);
    assert_eq!(
        (limit.before, limit.after),
        (authorized, authorized - fee - spent)
    );
}

/// [`SENDER`]'s second access key in [`root_signed_txs_leave_access_key_limits_untouched`].
const ACCESS_KEY: Address = address!("00000000000000000000000000000000000000ac");

/// `authorization` signed with `signer`'s mock.
fn signed_by(signer: Address, authorization: KeyAuthorization) -> SignedKeyAuthorization {
    let hash = authorization.signature_hash();
    authorization.into_signed(mock::secp256k1(signer, &hash))
}

/// A pathUSD transfer of one unit to [`RECIPIENT`].
fn spend_one_path_usd() -> Call {
    let input = ITIP20::transferCall {
        to: RECIPIENT,
        amount: U256::ONE,
    }
    .abi_encode();
    Call::new(PATH_USD_ADDRESS, input)
}

/// K-REFUND2: root-signed transactions refund their unused fee without touching any access key's
/// limit. After the key [`access_key_txs`] authorizes spends, [`SENDER`] authorizes
/// [`ACCESS_KEY`] with a pathUSD limit, revokes the first key, then transfers pathUSD: neither of
/// the last two transactions changes either key's limit, the revoked key keeping what it had left.
#[test_case(TempoHardfork::T1C)]
#[test_case(TempoHardfork::T2)]
#[test_case(TempoHardfork::T4)]
fn root_signed_txs_leave_access_key_limits_untouched(hardfork: TempoHardfork) {
    assert!(crypto::enable());
    let pay = ITIP20::transferCall {
        to: RECIPIENT,
        amount: U256::from(100),
    };
    let mut txs = access_key_txs(
        hardfork,
        vec![Call::new(PATH_USD_ADDRESS, pay.abi_encode())],
    );
    let authorized = U256::from(1_000_000);
    let root = |nonce, call, key_authorization| {
        encode_aa(TempoTransaction {
            nonce,
            calls: vec![call],
            key_authorization,
            max_fee_per_gas: 20_000_000_000,
            max_priority_fee_per_gas: 20_000_000_000,
            fee_token: Some(PATH_USD_ADDRESS),
            ..aa_base()
        })
    };
    let other = KeyAuthorization {
        limits: Some(vec![TokenLimit {
            token: PATH_USD_ADDRESS,
            limit: authorized,
            period: 0,
        }]),
        ..KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, ACCESS_KEY)
    };
    let revoke = IAccountKeychain::revokeKeyCall {
        keyId: LIMITED_ACCESS_KEY,
    };
    txs.extend([
        root(
            2,
            Call::new(RECIPIENT, Bytes::new()),
            Some(signed_by(SENDER, other)),
        ),
        root(
            3,
            Call::new(ACCOUNT_KEYCHAIN_ADDRESS, revoke.abi_encode()),
            None,
        ),
        root(4, spend_one_path_usd(), None),
    ]);
    let header = context(hardfork, T4_NOW);
    let blocks = vec![if hardfork.is_t4() {
        block(BlockHeaderInput::Context(header), txs)
    } else {
        pre_t4_block(header, txs)
    }];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert!(
        outcome.receipts[..5]
            .iter()
            .all(|receipt| receipt.outcome == TxOutcome::Success)
    );
    let limit_slots = [LIMITED_ACCESS_KEY, ACCESS_KEY].map(path_usd_limit_slot);
    let limit_after = |changes: &StateChanges, slot: U256| {
        storage_at(changes, ACCOUNT_KEYCHAIN_ADDRESS)
            .find(|change| change.slot == slot)
            .map(|change| change.after)
    };
    let txs = &outcome.state_diff.blocks[0].txs;
    let spent_down = limit_after(&txs[1], limit_slots[0]).expect("the key spends");
    assert!(spent_down < authorized - U256::from(100));
    for (i, changes) in txs.iter().enumerate().skip(3) {
        assert_eq!(
            limit_slots.map(|slot| limit_after(changes, slot)),
            [None; 2],
            "tx {i}"
        );
    }
    assert_eq!(
        limit_slots.map(|slot| limit_after(&outcome.state_diff.total, slot)),
        [Some(spent_down), Some(authorized)]
    );
}

/// A batch's calls to a plain contract see each earlier call's storage writes, in order: each call
/// to `checked_set` reverts unless slot 0 holds its first word, then stores its second, and each
/// call to `append` stores slot 0 times ten plus its word.
#[test]
fn successful_aa_batch_calls_see_earlier_calls_storage_in_order() {
    let checked_set = address!("000000000000000000000000000000000000c0a1");
    let append = address!("000000000000000000000000000000000000c0a2");
    let edits = StateInput {
        accounts: [
            (
                checked_set,
                AccountInput {
                    code: Bytes::from_static(&[
                        opcode::PUSH1,
                        0x00,
                        opcode::SLOAD,
                        opcode::PUSH1,
                        0x00,
                        opcode::CALLDATALOAD,
                        opcode::EQ,
                        opcode::PUSH1,
                        0x0e,
                        opcode::JUMPI,
                        opcode::PUSH1,
                        0x00,
                        opcode::DUP1,
                        opcode::REVERT,
                        opcode::JUMPDEST,
                        opcode::PUSH1,
                        0x20,
                        opcode::CALLDATALOAD,
                        opcode::PUSH1,
                        0x00,
                        opcode::SSTORE,
                    ]),
                    ..Default::default()
                },
            ),
            (
                append,
                AccountInput {
                    code: Bytes::from_static(&[
                        opcode::PUSH1,
                        0x00,
                        opcode::CALLDATALOAD,
                        opcode::PUSH1,
                        0x0a,
                        opcode::PUSH1,
                        0x00,
                        opcode::SLOAD,
                        opcode::MUL,
                        opcode::ADD,
                        opcode::PUSH1,
                        0x00,
                        opcode::SSTORE,
                    ]),
                    ..Default::default()
                },
            ),
        ]
        .into(),
    };
    let checked_set_call = |expected: u64, new: u64| {
        Call::new(
            checked_set,
            (U256::from(expected), U256::from(new)).abi_encode(),
        )
    };
    let append_call = |digit: u64| Call::new(append, U256::from(digit).abi_encode());
    let batch = encode_aa(TempoTransaction {
        fee_token: Some(PATH_USD_ADDRESS),
        calls: vec![
            checked_set_call(0, 42),
            append_call(1),
            checked_set_call(42, 43),
            append_call(2),
            append_call(3),
        ],
        ..aa_base()
    });
    let (outcome, rejection) = run_on(
        &Tempo,
        input(PreState::Genesis(edits), vec![t4_block(vec![batch])]),
    );
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    let slot_zero = |address| {
        let change = storage_at(&outcome.state_diff.total, address)
            .find(|change| change.slot == U256::ZERO)
            .expect("slot 0 changed");
        (change.before, change.after)
    };
    assert_eq!(slot_zero(checked_set), (U256::ZERO, U256::from(43)));
    assert_eq!(slot_zero(append), (U256::ZERO, U256::from(123)));
}

/// A failed transaction paying fees in a token other than the validator's swaps them through the
/// FeeAMM at 0.3%, and [`tx::ROLLBACK`] holds for the pool's reserves moving.
#[test_case(TempoHardfork::T4)]
#[test_case(TempoHardfork::latest())]
fn failed_tx_swaps_its_fee_into_the_validator_token(hardfork: TempoHardfork) {
    // High enough that a fee rate one basis point off moves the swap output.
    let basefee = 1_000_000_000_000;
    let user_token = Address::with_last_byte(1) | PATH_USD_ADDRESS;
    let failing = encode_aa(TempoTransaction {
        nonce: 1,
        max_fee_per_gas: 2 * u128::from(basefee),
        fee_token: Some(user_token),
        calls: vec![Call::new(
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::MAX,
            }
            .abi_encode(),
        )],
        ..aa_base()
    });
    // The validator, `Address::ZERO`, takes the default fee token, pathUSD.
    let blocks = vec![
        block(
            BlockHeaderInput::Context(context(hardfork, 0)),
            vec![mint_lp(0)],
        ),
        block(
            BlockHeaderInput::Context(BlockContextInput {
                basefee,
                ..context(hardfork, 1)
            }),
            vec![failing],
        ),
    ];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
    assert_eq!(outcome.receipts[1].outcome, TxOutcome::Revert);
    let (_, armed, fired) = counts(&outcome, tx::ROLLBACK);
    assert_eq!((armed, fired), (1, 0));

    let fee = calc_gas_balance_spending(
        outcome.receipts[1].gas.tx_gas_used(),
        outcome.receipts[1].effective_gas_price,
    );
    assert!(!fee.is_zero());
    let pool_slot = PoolKey::new(user_token, PATH_USD_ADDRESS)
        .get_id()
        .mapping_slot(fee_manager_slots::POOLS);
    let pool = storage_at(
        &outcome.state_diff.blocks[1].txs[0],
        TIP_FEE_MANAGER_ADDRESS,
    )
    .find(|change| change.slot == pool_slot)
    .expect("the fee swap moved the pool");
    let (before, after) = (
        Pool::decode_from_slot(pool.before),
        Pool::decode_from_slot(pool.after),
    );
    assert_eq!(
        U256::from(after.reserve_user_token - before.reserve_user_token),
        fee
    );
    assert_eq!(
        U256::from(before.reserve_validator_token - after.reserve_validator_token),
        fee * U256::from(9970) / U256::from(10000)
    );
}

/// The transaction gas cap is the EIP-7825 Osaka limit before T1A and Tempo's own cap from T1A,
/// so a transaction just over the Osaka limit is rejected at T1 and executes at T1A.
#[test]
fn the_transaction_gas_cap_rises_at_t1a() {
    let over_osaka = tip20_transfer(0, RECIPIENT, U256::ONE, MAX_TX_GAS_LIMIT_OSAKA + 1);
    let at = |hardfork, timestamp| {
        let block = pre_t4_block(context(hardfork, timestamp), vec![over_osaka.clone()]);
        run_on(&Tempo, input(genesis(), vec![block]))
    };

    let (outcome, rejection) = at(TempoHardfork::T1, MODERATO_T1A_TIMESTAMP - 1);
    assert_eq!(outcome.error, ErrorClass::Rejected);
    let rejection = rejection.expect("the T1 block is rejected");
    assert_eq!(
        rejection.reason(),
        format!(
            "Rejected/EthInvalidTxError/TxGasLimitGreaterThanCap: transaction gas limit {} exceeds cap {MAX_TX_GAS_LIMIT_OSAKA}",
            MAX_TX_GAS_LIMIT_OSAKA + 1
        )
    );

    let (outcome, rejection) = at(TempoHardfork::T1A, MODERATO_T1A_TIMESTAMP);
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(outcome.receipts[0].outcome, TxOutcome::Success);
}

/// A Tempo AA batch whose first call CREATEs a contract and whose later call reverts leaves no
/// code at the derived address and consumes the protocol nonce once, while a later call that
/// self-destructs the contract it just created leaves the batch successful with no code there,
/// which TEMPO-TX-CREATE-ADDRESS accepts.
#[test]
fn an_aa_batch_create_leaves_no_code_when_a_later_call_reverts_or_self_destructs() {
    // Initcode returning `runtime` (at most 32 bytes) as the contract's code.
    let deploy = |runtime: &[u8]| {
        let len = u8::try_from(runtime.len()).unwrap();
        let mut initcode = vec![opcode::PUSH1 + len - 1];
        initcode.extend_from_slice(runtime);
        initcode.extend_from_slice(&[
            opcode::PUSH1,
            0,
            opcode::MSTORE,
            opcode::PUSH1,
            len,
            opcode::PUSH1,
            32 - len,
            opcode::RETURN,
        ]);
        Bytes::from(initcode)
    };
    let batch = |nonce: u64, runtime: &[u8]| {
        encode_aa(TempoTransaction {
            nonce,
            gas_limit: 2_000_000,
            calls: vec![
                Call::new(TxKind::Create, deploy(runtime)),
                Call::new(TxKind::Call(SENDER.create(nonce)), Bytes::new()),
            ],
            ..aa_base()
        })
    };
    let blocks = vec![block(
        BlockHeaderInput::Context(context(TempoHardfork::T4, T4_NOW)),
        vec![
            batch(0, &[opcode::PUSH1, 0, opcode::PUSH1, 0, opcode::REVERT]),
            batch(1, &[opcode::CALLER, opcode::SELFDESTRUCT]),
        ],
    )];
    let (outcome, rejection) = run_on(&Tempo, input(genesis(), blocks));
    assert_eq!(outcome.error, ErrorClass::None, "{rejection:?}");
    assert_eq!(outcome.invariant_failures, []);
    assert_eq!(
        outcome
            .receipts
            .iter()
            .map(|receipt| receipt.outcome.clone())
            .collect::<Vec<_>>(),
        [TxOutcome::Revert, TxOutcome::Success]
    );
    // The second batch executing at nonce 1 shows the first consumed exactly one nonce.
    assert_eq!(outcome.final_state.accounts[&SENDER].nonce, 2);
    for nonce in [0, 1] {
        let created = SENDER.create(nonce);
        assert!(
            outcome
                .final_state
                .accounts
                .get(&created)
                .is_none_or(|account| account.code.is_empty()),
            "code left at {created}"
        );
    }
    assert_eq!(counts(&outcome, tx::CREATE_ADDRESS), (2, 2, 0));
}
