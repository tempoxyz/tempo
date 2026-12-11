//! A transaction, checked once it has run.

use std::{collections::BTreeSet, fmt, hash::Hash, sync::Arc};

use alloy_consensus::{Transaction as _, transaction::TxHashRef as _};
use alloy_primitives::{Address, FixedBytes, KECCAK256_EMPTY, U256, keccak256};
use evm2::{
    EvmFeatures, SpecId,
    constants::MAX_INITCODE_SIZE,
    ethereum::{access_list_counts, eip7702::eip7702_authorization_gas, intrinsic_and_floor_gas},
    version::GasId,
};
use invariants_core::{CallKind, Frame, Outcome, SlotChange, check, ensure, ensure_le};
use tempo_contracts::{
    precompiles::{ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, TIP_FEE_MANAGER_ADDRESS},
    zones::ZONE_FEE_MANAGER_ADDRESS,
};
use tempo_hardfork::constants::gas::EXPIRING_NONCE_GAS;
use tempo_precompiles::{
    account_keychain::{AccountKeychain, AuthorizedKey},
    nonce,
    storage::{Mapping, SetHandler, Slot, Storable, StorableType, StorageKey},
    tip_fee_manager::{DEFAULT_FEE_TOKEN, TipFeeManager},
    tip20::TIP20Token,
};
use tempo_primitives::{TempoTxEnvelope, is_tip20_prefix, transaction::TEMPO_EXPIRING_NONCE_KEY};

use crate::{
    AccountState, Change, Check, Checked, TempoEvmKind, TempoHardfork, Tx, TxOutcome,
    model::{self, Reader, Scope},
    storage::Changed,
    storage_credits,
};

pub const GAS_LIMIT: &str = "TEMPO-TX-GAS-LIMIT";
pub const GAS_BOUNDS: &str = "TEMPO-TX-GAS-BOUNDS";
pub const INTRINSIC_GAS: &str = "TEMPO-TX-INTRINSIC-GAS";
pub const ROLLBACK: &str = "TEMPO-TX-ROLLBACK";
pub const GAS_PRICE: &str = "TEMPO-TX-GAS-PRICE";
pub const ZERO_VALUE: &str = "TEMPO-TX-ZERO-VALUE";
pub const CHAIN_ID: &str = "TEMPO-TX-CHAIN-ID";
pub const AA_CALLS: &str = "TEMPO-TX-AA-CALLS";
pub const TIME_WINDOW: &str = "TEMPO-TX-TIME-WINDOW";
pub const FEE_PAYER: &str = "TEMPO-TX-FEE-PAYER";
pub const PROTOCOL_NONCE: &str = "TEMPO-TX-PROTOCOL-NONCE";
pub const STATE_CREATION_GAS: &str = "TEMPO-TX-STATE-CREATION-GAS";
pub const EXPIRING_NONCE_REPLAY: &str = "TEMPO-TX-EXPIRING-NONCE-REPLAY";
pub const CREATE_ADDRESS: &str = "TEMPO-TX-CREATE-ADDRESS";

/// EIP-3529 refund quotient applied before T7.
const PRE_T7_REFUND_QUOTIENT: u64 = 5;

pub const CHECKS: &[Check<Tx>] = &[
    check! {
        id: GAS_LIMIT,
        doc: "A transaction never spends more gas than its gas limit.",
        judge: |tx: &Tx| ensure_le!(tx.gas.spent, tx.gas_limit()),
    },
    check! {
        id: GAS_BOUNDS,
        doc: "Every non-system transaction stays within the hardfork per-transaction and block gas caps, records and covers the EIP-7623 calldata floor, and respects the fork's refund cap.",
        tip: "TIP-1000",
        covers: ["BGL4", "GP9", "GP11", "GP12", "GP13", "TEMPO-BLOCK3", "TEMPO-GAS2", "TEMPO-GAS3", "TEMPO-GAS4"],
        judge: |tx: &Tx| {
            if tx.is_system_tx() {
                return None;
            }
            let gas_limit = tx.gas_limit();
            if let Some(cap) = tx.block.spec.tx_gas_limit_cap() && gas_limit > cap {
                return ensure!(false, "gas limit {gas_limit} exceeds {} cap {cap}", tx.block.spec);
            }
            if gas_limit > tx.block.gas_limit {
                return ensure!(false, "gas limit {gas_limit} exceeds block gas limit {}", tx.block.gas_limit);
            }
            if let Some(expected) = expected_floor(tx) && tx.gas.floor != expected {
                return ensure!(false, "recorded calldata floor {} != expected {expected}", tx.gas.floor);
            }
            if tx.gas.floor > gas_limit {
                return ensure!(false, "calldata floor {} exceeds gas limit {gas_limit}", tx.gas.floor);
            }
            let max_refund = if tx.block.spec.is_t7() { tx.gas.spent } else { tx.gas.spent / PRE_T7_REFUND_QUOTIENT };
            ensure!(tx.gas.refunded <= max_refund, "refunded {} exceeds {} cap {max_refund} (spent {})", tx.gas.refunded, tx.block.spec, tx.gas.spent)
        },
    },
    check! {
        id: INTRINSIC_GAS,
        doc: "Every non-system transaction spends at least the intrinsic gas its envelope implies under the hardfork: the base cost, calldata and access list, CREATE cost and initcode words, EIP-7702 authorizations, and TIP-1000 new-account costs; for Tempo AA transactions also the per-call account access after the first call, the verification gas of each signature on the transaction, its authorizations and its key authorization, and the nonce cost from T0 (Genesis charges it after validation and may settle below it). Excluded are charges that depend on pre-state (cold call targets from T14, configurable-account checks, a 2D-nonce CREATE sender's new account) or on key-authorization storage, and EIP-8037 state gas.",
        tip: "TIP-1000",
        covers: ["G1", "G2", "G4", "G6", "G7", "G8"],
        judge: |tx: &Tx| {
            if tx.is_system_tx() {
                return None;
            }
            let intrinsic = min_intrinsic_gas(tx);
            ensure!(tx.gas.spent >= intrinsic, "spent {} below intrinsic gas {intrinsic}", tx.gas.spent)
        },
    },
    check! {
        id: GAS_PRICE,
        doc: "Every non-system transaction has max priority fee at most max fee, an effective gas price between the block basefee and max fee, and actual fee at most its fee limit.",
        tip: "TIP-1000",
        covers: ["GP2", "GP10"],
        judge: |tx: &Tx| {
            if tx.is_system_tx() {
                return None;
            }
            let max_fee = tx.max_fee_per_gas();
            let basefee = u128::from(tx.block.basefee);
            let effective = tx.effective_gas_price();
            if let Some(priority) = tx.max_priority_fee_per_gas() && priority > max_fee {
                return ensure!(false, "max priority fee {priority} exceeds max fee {max_fee}");
            }
            if max_fee < basefee {
                return ensure!(false, "max fee {max_fee} below block basefee {basefee}");
            }
            if effective < basefee || effective > max_fee {
                return ensure!(false, "effective gas price {effective} outside [{basefee}, {max_fee}]");
            }
            let actual_fee = tx.fee();
            let limit = tx.fee_limit();
            ensure!(actual_fee <= limit, "actual fee {actual_fee} exceeds fee limit {limit}")
        },
    },
    check! {
        id: ZERO_VALUE,
        doc: "No committed transaction carries native value, including inside Tempo AA batch calls.",
        covers: ["TEMPO-TX2", "TEMPO-CREATE4"],
        judge: |tx: &Tx| {
            if !tx.value().is_zero() {
                return ensure!(false, "transaction carries non-zero value {}", tx.value());
            }
            if let TempoTxEnvelope::AA(aa) = tx.inner() {
                for (index, call) in aa.tx().calls.iter().enumerate() {
                    if !call.value.is_zero() {
                        return ensure!(false, "AA call {index} carries non-zero value {}", call.value);
                    }
                }
            }
            ensure!(true, "")
        },
    },
    check! {
        id: CHAIN_ID,
        doc: "Every non-system transaction's chain ID, when present, matches the block's chain ID, and typed transactions always specify it.",
        covers: ["TEMPO-TX1"],
        judge: |tx: &Tx| {
            if tx.is_system_tx() {
                return None;
            }
            match tx.chain_id() {
                Some(id) => ensure!(id == tx.block.chain_id, "tx chain ID {id} != block chain ID {}", tx.block.chain_id),
                None => ensure!(matches!(tx.inner(), TempoTxEnvelope::Legacy(_)), "typed transaction missing chain ID"),
            }
        },
    },
    check! {
        id: AA_CALLS,
        doc: "Every Tempo AA transaction has at least one call, places any CREATE only at index zero without an authorization list or oversized initcode, and from T3 disallows access-key CREATE.",
        covers: ["TEMPO-BAT1", "TEMPO-CREATE1", "TEMPO-CREATE2", "TEMPO-CREATE3", "TEMPO-CREATE5", "TEMPO-7702-4"],
        judge: |tx: &Tx| {
            let TempoTxEnvelope::AA(aa) = tx.inner() else {
                return None;
            };
            let calls = &aa.tx().calls;
            if calls.is_empty() {
                return ensure!(false, "AA transaction has empty calls list");
            }
            for (index, call) in calls.iter().enumerate() {
                if !call.to.is_create() {
                    continue;
                }
                if index != 0 {
                    return ensure!(false, "AA CREATE at call index {index}");
                }
                if !aa.tx().tempo_authorization_list.is_empty() {
                    return ensure!(false, "AA CREATE combined with authorization list");
                }
                if call.input.len() > MAX_INITCODE_SIZE {
                    return ensure!(false, "AA CREATE initcode length {} exceeds {MAX_INITCODE_SIZE}", call.input.len());
                }
                if tx.block.spec.is_t3() && aa.signature().is_keychain() {
                    return ensure!(false, "access-key AA transaction executed CREATE on {}", tx.block.spec);
                }
            }
            ensure!(true, "")
        },
    },
    check! {
        id: TIME_WINDOW,
        doc: "Every Tempo AA transaction executes inside its valid_after and valid_before bounds, and from T1 expiring-nonce transactions have valid_before within the fork's expiry window (and nonce zero before T12).",
        covers: ["TEMPO-EXP1", "TEMPO-EXP2", "TEMPO-EXP3", "TEMPO-EXP4"],
        judge: |tx: &Tx| {
            let TempoTxEnvelope::AA(aa) = tx.inner() else {
                return None;
            };
            let aa = aa.tx();
            let now = tx.block.timestamp;
            if let Some(after) = aa.valid_after && now < after.get() {
                return ensure!(false, "block timestamp {now} before valid_after {}", after.get());
            }
            if let Some(before) = aa.valid_before && now >= before.get() {
                return ensure!(false, "block timestamp {now} at or after valid_before {}", before.get());
            }
            if is_expiring_nonce(tx) {
                if !tx.block.spec.is_t12() && aa.nonce != 0 {
                    return ensure!(false, "expiring-nonce tx has non-zero nonce {}", aa.nonce);
                }
                let Some(before) = aa.valid_before else {
                    return ensure!(false, "expiring-nonce tx missing valid_before");
                };
                let max_window = tx.block.spec.expiring_nonce_max_expiry_secs();
                if before.get() - now > max_window {
                    return ensure!(false, "expiring-nonce valid_before {} exceeds max window {max_window}s from timestamp {now}", before.get());
                }
            }
            ensure!(true, "")
        },
    },
    check! {
        id: FEE_PAYER,
        doc: "From T2, a sponsored Tempo AA transaction's fee payer is distinct from its sender.",
        since: TempoHardfork::T2,
        judge: |tx: &Tx| {
            let TempoTxEnvelope::AA(aa) = tx.inner() else {
                return None;
            };
            aa.tx().fee_payer_signature.as_ref()?;
            ensure!(tx.fee_payer != tx.signer(), "self-sponsored AA transaction on {}: fee payer equals sender {}", tx.block.spec, tx.signer())
        },
    },
];

/// Checks over a committed non-system transaction alongside its pre/post account state and effects.
pub const STATE_CHECKS: &[Check<TxState>] = &[
    check! {
        id: PROTOCOL_NONCE,
        doc: "A protocol-nonce transaction matches the sender's pre-transaction nonce and advances it by exactly one, even when a CREATE's initcode reverts or halts, unless the sender has code or the transaction carries an authorization list (it may then advance further) or, on T1/T1A, a CREATE transaction with a key authorization halts (by at most one). An ordinary 2D-nonce transaction matches the sender's pre-transaction 2D nonce for its key and advances it by one, and no transaction changes any other 2D nonce, of its sender or of any other account. A 2D-nonce or expiring-nonce transaction from a sender without code and without an authorization list advances the protocol nonce by one if it is a successful CREATE (none at u64::MAX) and otherwise leaves it unchanged.",
        covers: ["TEMPO-NONCE1", "TEMPO-NONCE2", "TEMPO-TX3", "TEMPO-TX4", "E6", "C7"],
        judge: |state: &TxState| {
            let envelope = state.tx.inner();
            // The ordinary 2D-nonce transaction whose key the sender signs.
            let signed_2d = match envelope {
                TempoTxEnvelope::AA(aa) if !aa.tx().nonce_key.is_zero() && !is_expiring_nonce(&state.tx) => Some(aa.tx()),
                _ => None,
            };
            if let Some((account, key, nonce_2d)) = state.nonces_2d.iter().find(|(account, key, _)| *account != state.tx.signer() || signed_2d.is_none_or(|aa| *key != aa.nonce_key)) {
                return ensure!(false, "tx moved account {account} 2D nonce for key {key} {} -> {}", nonce_2d.before, nonce_2d.after);
            }
            if let Some(aa) = signed_2d {
                // Every other change was rejected above, so any left is the signed key's.
                let Some((_, _, nonce_2d)) = state.nonces_2d.first() else {
                    return ensure!(false, "sender {} 2D nonce for key {} did not advance", state.tx.signer(), aa.nonce_key);
                };
                if nonce_2d.before != aa.nonce {
                    return ensure!(false, "sender {} pre-tx 2D nonce {} for key {} != tx nonce {}", state.tx.signer(), nonce_2d.before, aa.nonce_key, aa.nonce);
                }
                let Some(expected) = nonce_2d.before.checked_add(1) else {
                    return ensure!(false, "sender {} 2D nonce for key {} overflowed u64", state.tx.signer(), aa.nonce_key);
                };
                if nonce_2d.after != expected {
                    return ensure!(false, "sender {} 2D nonce for key {} became {}, expected {expected}", state.tx.signer(), aa.nonce_key, nonce_2d.after);
                }
            }
            let Some(sender) = state.sender else {
                return ensure!(true, "");
            };
            let has_create = match envelope {
                TempoTxEnvelope::AA(aa) => aa.tx().calls.iter().any(|call| call.to.is_create()),
                _ => state.tx.kind().is_create(),
            };
            let has_auth_list = envelope.authorization_list().is_some_and(|list| !list.is_empty())
                || envelope.tempo_authorization_list().is_some_and(|list| !list.is_empty());
            let may_bump_extra = has_auth_list || sender.before.code_hash != KECCAK256_EMPTY;
            if let TempoTxEnvelope::AA(aa) = envelope && !aa.tx().nonce_key.is_zero() {
                if may_bump_extra {
                    return ensure!(true, "");
                }
                let expected = sender.before.nonce.saturating_add(u64::from(has_create && state.tx.success()));
                return ensure!(sender.after.nonce == expected, "non-protocol nonce key {} moved sender {} protocol nonce {} -> {}, expected {expected}", aa.tx().nonce_key, state.tx.signer(), sender.before.nonce, sender.after.nonce);
            }
            if sender.before.nonce != state.tx.nonce() {
                return ensure!(false, "sender {} pre-tx nonce {} != tx nonce {}", state.tx.signer(), sender.before.nonce, state.tx.nonce());
            }
            let t1_key_auth_create_halt = state.tx.block.spec.is_t1()
                && !state.tx.block.spec.is_t1b()
                && matches!(state.tx.outcome, TxOutcome::Halt)
                && matches!(envelope, TempoTxEnvelope::AA(aa) if aa.tx().key_authorization.is_some() && aa.tx().calls.first().is_some_and(|call| call.to.is_create()));
            if t1_key_auth_create_halt {
                return ensure!(sender.after.nonce.checked_sub(sender.before.nonce).is_some_and(|bump| bump <= 1), "sender {} protocol nonce moved {} -> {}, expected at most one bump", state.tx.signer(), sender.before.nonce, sender.after.nonce);
            }
            if may_bump_extra {
                return ensure!(sender.after.nonce > sender.before.nonce, "sender {} protocol nonce did not advance from {}", state.tx.signer(), sender.before.nonce);
            }
            let Some(expected) = sender.before.nonce.checked_add(1) else {
                return ensure!(false, "sender {} protocol nonce overflowed u64", state.tx.signer());
            };
            ensure!(sender.after.nonce == expected, "sender {} protocol nonce became {}, expected {expected}", state.tx.signer(), sender.after.nonce)
        },
    },
    check! {
        id: STATE_CREATION_GAS,
        doc: "From T1, every non-system transaction that creates storage slots or contracts spends at least the hardfork's per-slot, per-contract, and per-byte code-deposit creation gas.",
        tip: "TIP-1000",
        covers: ["TEMPO-GAS1", "TEMPO-GAS5", "TEMPO-GAS8"],
        since: TempoHardfork::T1,
        judge: |state: &TxState| {
            if state.created_slots == 0 && state.created_contracts == 0 && state.created_code_bytes == 0 {
                return None;
            }
            let version = tempo_hardfork::gas_params::version(SpecId::from(state.tx.block.spec), state.tx.block.spec, false);
            let slot_gas = u128::from(state.created_slots) * u128::from(version.gas_params.get(GasId::SstoreSetWithoutLoadCost));
            let create_gas = u128::from(state.created_contracts) * u128::from(version.gas_params.get(GasId::Create));
            let deposit_gas = u128::from(state.created_code_bytes) * u128::from(version.gas_params.get(GasId::CodeDepositCost));
            let required = slot_gas.saturating_add(create_gas).saturating_add(deposit_gas);
            let spent = u128::from(state.tx.gas.spent);
            ensure!(spent >= required, "created {} slots, {} contracts, and {} code bytes requiring at least {required} gas, tx spent only {spent}", state.created_slots, state.created_contracts, state.created_code_bytes)
        },
    },
    check! {
        id: EXPIRING_NONCE_REPLAY,
        doc: "From T1, an expiring-nonce Tempo AA transaction executes only while its replay entry in the nonce manager is unset or expired at the block timestamp, and records its valid_before there. The entry is keyed by the transaction hash before T1B and from T1B by the sender-scoped identifier, which excludes the fee payer's signature.",
        tip: "TIP-1009",
        covers: ["E1"],
        since: TempoHardfork::T1,
        judge: |state: &TxState| {
            let seen = state.expiring_nonce_seen?;
            let TempoTxEnvelope::AA(aa) = state.tx.inner() else {
                return None;
            };
            let valid_before = aa.tx().valid_before?.get();
            let now = state.tx.block.timestamp;
            ensure!(seen.before <= now && seen.after == valid_before, "expiring-nonce entry went from expiry {} to {} at timestamp {now}, want an unset or expired entry recording valid_before {valid_before}", seen.before, seen.after)
        },
    },
    check! {
        id: CREATE_ADDRESS,
        doc: "A CREATE transaction (a legacy or EIP-1559 CREATE, or a Tempo AA transaction whose first call is a CREATE) runs it as its first, top-level frame at the address derived from its sender and pre-transaction protocol nonce; when that frame commits, the account there holds exactly the code it returned unless a later call of the batch destroyed it (EIP-6780). A sender with an exhausted nonce is not judged.",
        covers: ["C5"],
        judge: |state: &TxState| {
            let (frame, target) = state.create.as_ref()?;
            let sender = state.sender.filter(|sender| sender.before.nonce != u64::MAX)?;
            let address = state.tx.signer().create(sender.before.nonce);
            if frame.parent.is_some() || frame.kind != CallKind::Create || frame.target != address {
                return ensure!(false, "first frame is a {:?} at {} with parent {:?}, expected a top-level CREATE at {address}", frame.kind, frame.target, frame.parent);
            }
            let (Outcome::Return(code), true) = (&frame.outcome, frame.committed) else {
                return ensure!(true, "");
            };
            let destroyed_later = target.after == AccountState::EMPTY
                && matches!(state.tx.inner(), TempoTxEnvelope::AA(aa) if aa.tx().calls.len() > 1);
            ensure!(target.after.code_hash == keccak256(code) || destroyed_later, "created account {address} has code hash {}, expected the hash {} of the code its CREATE returned", target.after.code_hash, keccak256(code))
        },
    },
    check! {
        id: ROLLBACK,
        doc: "A reverted or halted transaction leaves no storage its calls wrote, including the calls a Tempo AA batch ran before the one that failed. Only bookkeeping outside its execution checkpoint changes: nonce-precompile 2D and expiring nonces; on the fee token (the first TIP-20 it changes) the fee payer's and fee manager's balances, the opted-in supply, and the reward accrual of the fee payer and its reward recipient; the reserves of the fee swap's pools (direct to the validator's token or, from T5, through the fee token's quote token) and the beneficiary's collected fees in the validator's token (on a zone, instead, the fee payer's, zone fee manager's and beneficiary's balances); access-key spending limits; and, with an inline key authorization, its writes for its key: the key's row and, unless it makes an admin key, the key's spending limits in the authorization's tokens and, from T3, the key's call scope (its scoped flag and the targets, selectors and recipients sets of the authorization's allowed calls).",
        covers: ["M1", "M2"],
        judge: |state: &TxState| {
            if state.tx.success() {
                return None;
            }
            ensure!(state.rollback_writes.is_empty(), "failed transaction changed storage beyond its protocol bookkeeping: {:?}", state.rollback_writes)
        },
    },
];

impl Checked<TempoHardfork> for Tx {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// Sender state and creation counts observed around a committed non-system transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxState {
    pub tx: Arc<Tx>,
    pub sender: Option<Change<AccountState>>,
    /// Every 2D nonce the transaction changed, by account and nonce key, in order.
    pub nonces_2d: Vec<(Address, U256, Change<u64>)>,
    pub created_slots: u64,
    pub created_contracts: u64,
    pub created_code_bytes: u64,
    /// The expiry an expiring-nonce transaction's replay entry held before and after it, `None`
    /// for other transactions or a state that lacks the entry.
    pub expiring_nonce_seen: Option<Change<u64>>,
    /// A CREATE transaction's first call frame and the account that frame targets, `None` for
    /// other transactions, one that ran no frame, or a state that lacks the account.
    pub create: Option<(Frame, Change<AccountState>)>,
    /// The slots a failed transaction changed beyond its protocol bookkeeping (see [`ROLLBACK`]),
    /// empty for a successful one.
    pub rollback_writes: Vec<SlotChange>,
}

impl fmt::Display for TxState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tx)
    }
}

/// Checks transaction invariants that need pre/post account state or step effects alongside [`Tx`].
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    let Some(tx) = diff.ran.tx().filter(|tx| !tx.is_system_tx()) else {
        return;
    };
    let sender = reader.account(tx.signer());
    let nonces_2d = nonce::NonceManager::new()
        .nonces
        .changed(diff)
        .into_iter()
        .flat_map(|(account, keys)| {
            keys.changed(diff)
                .into_iter()
                .filter_map(move |(key, nonce)| Some((account, key, nonce.changed(diff)?)))
        })
        .collect();
    let expiring_nonce_seen = if is_expiring_nonce(tx) {
        let replay_hash = if tx.block.spec.is_t1b() {
            tx.inner().unique_tx_identifier(tx.signer())
        } else {
            *tx.tx_hash()
        };
        model::around(
            reader,
            diff,
            &Slot::<u64>::new(
                replay_hash.mapping_slot(nonce::slots::EXPIRING_NONCE_SEEN),
                NONCE_PRECOMPILE_ADDRESS,
            ),
        )
    } else {
        None
    };
    let create = match diff.calls.as_deref() {
        Some([frame, ..]) if tx.is_create() => reader
            .account(frame.target)
            .map(|target| (frame.clone(), target)),
        _ => None,
    };
    let (created_slots, created_contracts, created_code_bytes) = if tx.block.spec.is_t1() {
        let slots = u64::try_from(
            diff.changes
                .iter()
                .filter(|change| {
                    change.before.is_zero()
                        && !change.after.is_zero()
                        && !storage_credits::is_tip1060_exempt(change.address)
                        && !reader.is_precompile(&change.address)
                })
                .count(),
        )
        .unwrap_or(u64::MAX);
        let (contracts, code_bytes) = match diff.calls.as_deref() {
            Some(frames) => frames
                .iter()
                .filter(|frame| {
                    frame.committed && matches!(frame.kind, CallKind::Create | CallKind::Create2)
                })
                .fold((0u64, 0u64), |(contracts, bytes), frame| {
                    let len = match &frame.outcome {
                        Outcome::Return(code) => u64::try_from(code.len()).unwrap_or(u64::MAX),
                        _ => 0,
                    };
                    (contracts.saturating_add(1), bytes.saturating_add(len))
                }),
            None if tx.success() => (u64::from(tx.kind().is_create()), 0),
            None => (0, 0),
        };
        (slots, contracts, code_bytes)
    } else {
        (0, 0, 0)
    };
    let rollback_writes = if tx.success() {
        Vec::new()
    } else {
        let manager = TipFeeManager::new();
        // The first TIP-20 changed is taken as the fee token, so a change to any other is unexpected.
        let fee_token = diff
            .changes
            .iter()
            .find(|change| change.before != change.after && is_tip20_prefix(change.address))
            .map(|change| change.address);
        // On L1, fee collection moves the fee payer's and fee manager's balances and reward accrual;
        // its swap moves the direct pool to the validator's token or, from T5, the two pools through
        // the fee token's quote token, and credits the beneficiary in the validator's token. A zone
        // escrows the fee in its own fee manager and pays it straight to the beneficiary.
        let fee_writes = fee_token.map(|fee_token| -> Vec<(Address, U256)> {
            let handler = TIP20Token::from_address_unchecked(fee_token);
            if tx.block.kind == TempoEvmKind::Zone {
                return [tx.fee_payer, ZONE_FEE_MANAGER_ADDRESS, tx.block.beneficiary]
                    .map(|account| (fee_token, handler.balances[account].slot()))
                    .into();
            }
            let payer = &handler.user_reward_info[tx.fee_payer];
            // A recipient the state lacks reads as unset, which accrues to no one.
            let delegate = reader.read(&payer.reward_recipient).unwrap_or_default();
            let token_slots = [
                handler.balances[tx.fee_payer].slot(),
                handler.balances[TIP_FEE_MANAGER_ADDRESS].slot(),
                handler.opted_in_supply.slot(),
                payer.reward_per_token.slot(),
                payer.reward_balance.slot(),
                handler.user_reward_info[delegate].reward_balance.slot(),
            ]
            .map(|slot| (fee_token, slot));
            let validator_token = reader
                .read(&manager.validator_tokens[tx.block.beneficiary])
                .filter(|token| !token.is_zero())
                .unwrap_or(DEFAULT_FEE_TOKEN);
            let mut pools = vec![manager.pool_id(fee_token, validator_token)];
            if tx.block.spec.is_t5()
                && let Some(mid) = reader
                    .read(&handler.quote_token)
                    .filter(|mid| !mid.is_zero())
            {
                pools.extend([
                    manager.pool_id(fee_token, mid),
                    manager.pool_id(mid, validator_token),
                ]);
            }
            pools
                .into_iter()
                .map(|pool| manager.pools[pool].reserve_user_token.slot())
                .chain([manager.collected_fees[tx.block.beneficiary][validator_token].slot()])
                .map(|slot| (TIP_FEE_MANAGER_ADDRESS, slot))
                .chain(token_slots)
                .collect()
        });
        // An inline key authorization applies before the checkpoint, writing its key's row and,
        // unless it makes an admin key, which has no restrictions, the key's limits in its tokens
        // and, from T3, the key's call scope.
        let authorization = match tx.inner() {
            TempoTxEnvelope::AA(aa) => aa.tx().key_authorization.as_ref(),
            _ => None,
        };
        let authorization_writes = authorization.map(|authorization| {
            let keychain = AccountKeychain::new();
            let row = &keychain.keys[tx.signer()][authorization.key_id];
            let mut slots: Vec<U256> = (0..AuthorizedKey::SLOTS)
                .map(|offset| row.base_slot() + U256::from(offset))
                .collect();
            if authorization.is_admin() {
                return slots;
            }
            let is_t3 = tx.block.spec.is_t3();
            let limit_key = AccountKeychain::spending_limit_key(tx.signer(), authorization.key_id);
            for limit in authorization.limits.iter().flatten() {
                let state = &keychain.spending_limits[limit_key][limit.token];
                if is_t3 {
                    slots.extend([
                        state.remaining.slot(),
                        state.max.slot(),
                        state.period.slot(),
                        state.period_end.slot(),
                    ]);
                } else {
                    slots.push(state.remaining.slot());
                }
            }
            if is_t3 {
                // The key's sets start empty: `ensure_no_stale_call_scopes` rejects it otherwise.
                let key_scope = &keychain.key_scopes[limit_key];
                let call_scopes = authorization.allowed_calls.as_deref().unwrap_or_default();
                slots.push(key_scope.is_scoped.slot());
                slots.extend(set_slots(
                    &key_scope.targets,
                    call_scopes.iter().map(|call_scope| call_scope.target),
                ));
                for call_scope in call_scopes {
                    let target_scope = &key_scope.target_scopes[call_scope.target];
                    let selectors = call_scope
                        .selector_rules
                        .iter()
                        .map(|rule| FixedBytes::from(rule.selector));
                    slots.extend(set_slots(&target_scope.selectors, selectors));
                    for rule in &call_scope.selector_rules {
                        slots.extend(set_slots(
                            &target_scope.selector_scopes[FixedBytes::from(rule.selector)]
                                .recipients,
                            rule.recipients.iter().copied(),
                        ));
                    }
                }
            }
            slots
        });
        let bookkeeping: BTreeSet<(Address, U256)> = fee_writes
            .into_iter()
            .flatten()
            .chain(
                AccountKeychain::new()
                    .spending_limits
                    .changed(diff)
                    .into_iter()
                    .flat_map(|(_, limits)| limits.changed(diff))
                    // Spending only lowers the remaining amount, and a period rollover also
                    // moves its end.
                    .flat_map(|(_, limit)| {
                        [limit.remaining.slot(), limit.period_end.slot()]
                            .map(|slot| (ACCOUNT_KEYCHAIN_ADDRESS, slot))
                    }),
            )
            .chain(
                authorization_writes
                    .into_iter()
                    .flatten()
                    .map(|slot| (ACCOUNT_KEYCHAIN_ADDRESS, slot)),
            )
            .collect();
        diff.changes
            .iter()
            .filter(|change| change.before != change.after)
            .filter(|change| match change.address {
                NONCE_PRECOMPILE_ADDRESS => false,
                address => !bookkeeping.contains(&(address, change.slot)),
            })
            .copied()
            .collect()
    };
    reader.run(
        STATE_CHECKS,
        &TxState {
            tx: Arc::clone(tx),
            sender,
            nonces_2d,
            created_slots,
            created_contracts,
            created_code_bytes,
            expiring_nonce_seen,
            create,
            rollback_writes,
        },
    );
}

/// The slots of the keychain's `set` that inserting `values` into it, from empty, writes: its
/// length, the words of its first values and the positions of `values`.
fn set_slots<T>(set: &SetHandler<T>, values: impl IntoIterator<Item = T>) -> Vec<U256>
where
    T: StorableType<Handler = Slot<T>> + Storable + StorageKey + Hash + Eq + Clone,
{
    // A set keeps its values' positions in a mapping at the slot after its own.
    let positions = Mapping::<T, u32>::new(set.base_slot() + U256::ONE, ACCOUNT_KEYCHAIN_ADDRESS);
    let mut slots = vec![set.base_slot()];
    for (index, value) in values.into_iter().enumerate() {
        slots.extend([set[index].slot(), positions[value].slot()]);
    }
    slots
}

fn is_expiring_nonce(tx: &Tx) -> bool {
    matches!(
        tx.inner(),
        TempoTxEnvelope::AA(aa)
            if tx.block.spec.is_t1() && aa.tx().nonce_key == TEMPO_EXPIRING_NONCE_KEY
    )
}

fn expected_floor(tx: &Tx) -> Option<u64> {
    let version =
        tempo_hardfork::gas_params::version(SpecId::from(tx.block.spec), tx.block.spec, false);
    if !version.feature(EvmFeatures::EIP7623) {
        return None;
    }
    let params = &version.gas_params;
    let floor_tokens = match tx.inner() {
        TempoTxEnvelope::AA(aa) => aa.tx().calls.iter().try_fold(0u64, |acc, call| {
            acc.checked_add(params.tx_calldata_tokens(&call.input).1)
        })?,
        _ => params.tx_calldata_tokens(tx.input()).1,
    };
    let (accounts, storage_keys) = tx.access_list().map_or((0u64, 0u64), |list| {
        let accounts = u64::try_from(list.0.len()).unwrap_or(u64::MAX);
        let keys = list
            .0
            .iter()
            .map(|item| u64::try_from(item.storage_keys.len()).unwrap_or(u64::MAX))
            .sum();
        (accounts, keys)
    });
    Some(params.tx_floor_cost_with_tokens(floor_tokens, accounts, storage_keys))
}

/// The intrinsic gas `tx`'s envelope implies under its hardfork, less what [`INTRINSIC_GAS`] excludes.
fn min_intrinsic_gas(tx: &Tx) -> u64 {
    let spec = tx.block.spec;
    let version = tempo_hardfork::gas_params::version(SpecId::from(spec), spec, false);
    let params = &version.gas_params;
    let (accounts, storage_keys) = tx.access_list().map_or((0, 0), access_list_counts);
    let TempoTxEnvelope::AA(aa) = tx.inner() else {
        let (mut gas, _) = intrinsic_and_floor_gas(
            &version,
            tx.signer(),
            tx.kind(),
            tx.input(),
            accounts,
            storage_keys,
            tx.value(),
        );
        let authorizations = tx.authorization_list().unwrap_or_default();
        gas = gas.saturating_add(eip7702_authorization_gas(&version, authorizations.len()));
        if spec.is_t1() {
            let new_accounts = authorizations.iter().filter(|auth| auth.nonce == 0).count()
                + usize::from(tx.nonce() == 0);
            gas = gas.saturating_add(
                (new_accounts as u64).saturating_mul(params.get(GasId::NewAccountCost)),
            );
        }
        return gas;
    };
    let aa_tx = aa.tx();
    let warm_account = params.get(GasId::WarmStorageReadCost);
    let account_access = if spec.is_t14() {
        // From T14 a CREATE pays no account access, and a call to a warm target pays only the warm
        // access.
        let calls = aa_tx
            .calls
            .iter()
            .skip(1)
            .filter(|call| !call.to.is_create())
            .count();
        warm_account.saturating_mul(calls as u64)
    } else {
        let cold_account = warm_account + params.get(GasId::ColdAccountAdditionalCost);
        cold_account.saturating_mul(aa_tx.calls.len().saturating_sub(1) as u64)
    };
    let mut gas = params
        .get(GasId::TxBaseStipend)
        .saturating_add(aa.signature().intrinsic_verification_gas())
        .saturating_add(account_access)
        .saturating_add(accounts.saturating_mul(params.get(GasId::TxAccessListAddressCost)))
        .saturating_add(storage_keys.saturating_mul(params.get(GasId::TxAccessListStorageKeyCost)));
    for call in &aa_tx.calls {
        gas = gas.saturating_add(
            params
                .tx_calldata_tokens(&call.input)
                .0
                .saturating_mul(params.get(GasId::TxTokenCost)),
        );
        if call.to.is_create() {
            gas = gas
                .saturating_add(params.get(GasId::Create))
                .saturating_add(params.initcode_cost(call.input.len()));
        }
    }
    for auth in &aa_tx.tempo_authorization_list {
        gas = gas
            .saturating_add(params.get(GasId::TxEip7702PerEmptyAccountCost))
            .saturating_add(auth.signature().intrinsic_verification_gas());
        if spec.is_t1() && auth.nonce == 0 {
            gas = gas.saturating_add(params.get(GasId::NewAccountCost));
        }
    }
    if let Some(key_auth) = &aa_tx.key_authorization {
        // Only a `u64` overflow fails, which no gas limit affords.
        gas = gas.saturating_add(key_auth.signature().verification_gas().unwrap_or(u64::MAX));
    }
    let nonce_gas = if !spec.is_t0() {
        0
    } else if aa_tx.nonce_key == TEMPO_EXPIRING_NONCE_KEY && spec.is_t1() {
        EXPIRING_NONCE_GAS
    } else if spec.is_t1() && aa_tx.nonce == 0 {
        params.get(GasId::NewAccountCost)
    } else if aa_tx.nonce_key.is_zero() {
        0
    } else if aa_tx.nonce == 0 {
        spec.gas_new_nonce_key()
    } else {
        spec.gas_existing_nonce_key()
    };
    gas.saturating_add(nonce_gas)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{cell::RefCell, collections::BTreeMap, num::NonZeroU64};

    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address};
    use invariants_core::{Effects, Report};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_hardfork::constants::gas::{TEMPO_T1_BASE_FEE, TEMPO_T1_TX_GAS_LIMIT_CAP};
    use tempo_precompiles::storage::slot_keys;
    use tempo_primitives::{
        AASigned, TempoSignature, TempoTransaction,
        test_utils::{actors, tokens},
        transaction::{
            Call, CallScope, KeyAuthorization, KeychainSignature, PrimitiveSignature, SelectorRule,
            SignatureType, TokenLimit,
            envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
            tt_signature::{P256SignatureWithPreHash, WebAuthnSignature},
        },
    };

    use super::*;
    use crate::{BlockEnv, Ran, TxGas, storage::Diff, tests::fired, tip20::tests::MemReader};

    pub(crate) const SENDER: Address = address!("1111111111111111111111111111111111111111");
    const SPONSOR: Address = address!("2222222222222222222222222222222222222222");

    fn secp_sig() -> TempoSignature {
        TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature()))
    }

    fn block_env(spec: TempoHardfork) -> BlockEnv {
        BlockEnv {
            spec,
            chain_id: 1,
            timestamp: 100,
            gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
            ..Default::default()
        }
    }

    fn account(nonce: u64) -> AccountState {
        AccountState {
            nonce,
            ..AccountState::EMPTY
        }
    }

    fn nonce_state(tx: Arc<Tx>, before: u64, after: u64) -> TxState {
        TxState {
            tx,
            sender: Some(Change {
                before: account(before),
                after: account(after),
            }),
            nonces_2d: Vec::new(),
            created_slots: 0,
            created_contracts: 0,
            created_code_bytes: 0,
            expiring_nonce_seen: None,
            create: None,
            rollback_writes: Vec::new(),
        }
    }

    pub(crate) fn legacy_tx(block: BlockEnv, legacy: TxLegacy, gas_spent: u64) -> Tx {
        let signed = Signed::new_unchecked(legacy, Signature::test_signature(), B256::ZERO);
        let mut tx = Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), SENDER),
            fee_payer: SENDER,
            block,
            gas: TxGas {
                spent: gas_spent,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
            writes: None,
        };
        tx.gas.floor = expected_floor(&tx).unwrap_or(0);
        tx
    }

    /// A successful legacy transaction with `gas_limit` that spent `gas_spent`.
    pub(crate) fn tx(gas_limit: u64, gas_spent: u64) -> Arc<Tx> {
        Arc::new(legacy_tx(
            BlockEnv {
                spec: TempoHardfork::T4,
                gas_limit: gas_limit.max(TEMPO_T1_TX_GAS_LIMIT_CAP),
                ..Default::default()
            },
            TxLegacy {
                // A zero nonce would also pay TIP-1000's new-account cost.
                nonce: 1,
                gas_limit,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            },
            gas_spent,
        ))
    }

    fn aa_tx(block: BlockEnv, aa: TempoTransaction, sig: TempoSignature, fee_payer: Address) -> Tx {
        let gas_limit = aa.gas_limit;
        let mut tx = Tx {
            tx: Recovered::new_unchecked(
                TempoTxEnvelope::AA(AASigned::new_unhashed(aa, sig)),
                SENDER,
            ),
            fee_payer,
            block,
            gas: TxGas::default(),
            outcome: TxOutcome::Success,
            authority: Default::default(),
            writes: None,
        };
        tx.gas.floor = expected_floor(&tx).unwrap_or(0);
        tx.gas.spent = tx.gas.floor.max(min_intrinsic_gas(&tx)).min(gas_limit);
        tx
    }

    fn fired_tx(tx: &Tx) -> Vec<String> {
        fired(CHECKS, tx, tx.block.spec)
    }

    fn fired_state(state: &TxState) -> Vec<String> {
        fired(STATE_CHECKS, state, state.tx.block.spec)
    }

    #[test]
    fn gas_bounds_and_refund_caps_by_hardfork() {
        assert!(fired_tx(&tx(21_000, 21_000)).is_empty());
        assert_eq!(fired_tx(&tx(21_000, 21_001)), [GAS_LIMIT]);

        let mut wrong_floor = (*tx(21_000, 21_000)).clone();
        wrong_floor.gas.floor = 0;
        assert_eq!(fired_tx(&wrong_floor), [GAS_BOUNDS]);

        let mut over_tx_cap = (*tx(TEMPO_T1_TX_GAS_LIMIT_CAP + 1, 21_000)).clone();
        over_tx_cap.block.gas_limit = 60_000_000;
        assert_eq!(fired_tx(&over_tx_cap), [GAS_BOUNDS]);

        let mut over_refund = (*tx(100_000, 100_000)).clone();
        over_refund.gas.refunded = 25_000;
        over_refund.block.spec = TempoHardfork::T6;
        assert_eq!(fired_tx(&over_refund), [GAS_BOUNDS]);
        over_refund.block.spec = TempoHardfork::T7;
        assert!(fired_tx(&over_refund).is_empty());
    }

    #[test]
    fn intrinsic_gas_check_prices_envelope_costs_per_hardfork() {
        let call = || Call::new(SPONSOR, Bytes::new());
        let aa = |spec, aa: TempoTransaction, sig| {
            aa_tx(
                block_env(spec),
                TempoTransaction {
                    chain_id: 1,
                    gas_limit: 2_000_000,
                    ..aa
                },
                sig,
                SENDER,
            )
        };
        let p256 = TempoSignature::Primitive(PrimitiveSignature::P256(P256SignatureWithPreHash {
            r: B256::ZERO,
            s: B256::ZERO,
            pub_key_x: B256::ZERO,
            pub_key_y: B256::ZERO,
            pre_hash: false,
        }));
        let webauthn = TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            r: B256::ZERO,
            s: B256::ZERO,
            pub_key_x: B256::ZERO,
            pub_key_y: B256::ZERO,
            webauthn_data: Bytes::from_static(&[1, 0]),
        }));
        let keychain = TempoSignature::Keychain(KeychainSignature::new(
            SENDER,
            PrimitiveSignature::Secp256k1(Signature::test_signature()),
        ));
        let existing = |calls| TempoTransaction {
            nonce: 1,
            calls,
            ..Default::default()
        };
        let first_call = || TxLegacy {
            to: TxKind::Call(SPONSOR),
            ..Default::default()
        };
        let cases = [
            // Legacy: 21k base; a zero nonce adds TIP-1000's new-account cost from T1.
            (
                Arc::new(legacy_tx(block_env(TempoHardfork::T0), first_call(), 0)),
                21_000,
            ),
            (
                Arc::new(legacy_tx(block_env(TempoHardfork::T4), first_call(), 0)),
                271_000,
            ),
            // Legacy CREATE: 500k CREATE from T1, 2 gas per initcode word and 16 per non-zero byte.
            (
                Arc::new(legacy_tx(
                    block_env(TempoHardfork::T4),
                    TxLegacy {
                        nonce: 1,
                        to: TxKind::Create,
                        input: Bytes::from_static(&[1]),
                        ..Default::default()
                    },
                    0,
                )),
                21_000 + 500_000 + 2 + 16,
            ),
            // AA calls after the first pay a cold account access, warm only from T14.
            (
                Arc::new(aa(
                    TempoHardfork::T4,
                    existing(vec![call(), call(), call()]),
                    secp_sig(),
                )),
                21_000 + 2 * 2_600,
            ),
            (
                Arc::new(aa(
                    TempoHardfork::T14,
                    existing(vec![call(), call(), call()]),
                    secp_sig(),
                )),
                21_000 + 2 * 100,
            ),
            // AA CREATE pays CREATE and initcode.
            (
                Arc::new(aa(
                    TempoHardfork::T4,
                    existing(vec![Call::new(TxKind::Create, Bytes::from_static(&[0]))]),
                    secp_sig(),
                )),
                21_000 + 500_000 + 2 + 4,
            ),
            // Signature verification beyond the base secp256k1.
            (
                Arc::new(aa(TempoHardfork::T4, existing(vec![call()]), p256)),
                21_000 + 5_000,
            ),
            (
                Arc::new(aa(TempoHardfork::T4, existing(vec![call()]), webauthn)),
                21_000 + 5_000 + 16 + 4,
            ),
            (
                Arc::new(aa(TempoHardfork::T4, existing(vec![call()]), keychain)),
                21_000 + 3_000,
            ),
            // Nonce costs: a zero nonce from T1, an existing 2D key, an expiring nonce, and none
            // at Genesis, which charges 2D nonce gas after validation.
            (
                Arc::new(aa(
                    TempoHardfork::T4,
                    TempoTransaction {
                        calls: vec![call()],
                        ..Default::default()
                    },
                    secp_sig(),
                )),
                271_000,
            ),
            (
                Arc::new(aa(
                    TempoHardfork::T4,
                    TempoTransaction {
                        nonce_key: U256::ONE,
                        ..existing(vec![call()])
                    },
                    secp_sig(),
                )),
                21_000 + TempoHardfork::T4.gas_existing_nonce_key(),
            ),
            (
                Arc::new(aa(
                    TempoHardfork::T4,
                    TempoTransaction {
                        nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                        calls: vec![call()],
                        valid_before: NonZeroU64::new(120),
                        ..Default::default()
                    },
                    secp_sig(),
                )),
                21_000 + EXPIRING_NONCE_GAS,
            ),
            (
                Arc::new(aa(
                    TempoHardfork::Genesis,
                    TempoTransaction {
                        nonce_key: U256::ONE,
                        ..existing(vec![call()])
                    },
                    secp_sig(),
                )),
                21_000,
            ),
        ];
        for (tx, intrinsic) in cases {
            assert_eq!(min_intrinsic_gas(&tx), intrinsic, "{:?}", tx.inner());
            let mut short = (*tx).clone();
            short.gas.spent = intrinsic;
            assert!(
                !fired_tx(&short).iter().any(|id| id == INTRINSIC_GAS),
                "{:?}",
                tx.inner()
            );
            short.gas.spent = intrinsic - 1;
            assert!(
                fired_tx(&short).iter().any(|id| id == INTRINSIC_GAS),
                "{:?}",
                tx.inner()
            );
        }

        let system =
            Signed::new_unchecked(TxLegacy::default(), TEMPO_SYSTEM_TX_SIGNATURE, B256::ZERO);
        let mut system_tx = (*tx(0, 0)).clone();
        system_tx.tx =
            Recovered::new_unchecked(TempoTxEnvelope::Legacy(system), TEMPO_SYSTEM_TX_SENDER);
        assert!(!fired_tx(&system_tx).iter().any(|id| id == INTRINSIC_GAS));
    }

    #[test]
    fn rollback_allows_only_protocol_bookkeeping_after_a_failed_tx() {
        let [validator, delegate, other, access_key] = actors();
        let [other_token, validator_token, mid] = tokens();
        let token = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS);
        let manager = TipFeeManager::new();
        let keychain = AccountKeychain::new();
        let limit_key = B256::repeat_byte(7);
        let reserves = |user, validator| {
            (
                TIP_FEE_MANAGER_ADDRESS,
                manager.pools[manager.pool_id(user, validator)]
                    .reserve_user_token
                    .slot(),
            )
        };
        let keys = RefCell::default();
        let [
            payer_balance,
            manager_balance,
            opted_in_supply,
            payer_reward_per_token,
            payer_reward_balance,
            delegate_reward_balance,
            pool,
            collected_fees,
            spending_limit,
            other_balance,
            other_token_balance,
            other_validator_fees,
            authorized_key,
            off_route_pool,
            leg1,
            leg2,
            fees_in_fee_token,
        ] = slot_keys::record(&keys, || {
            [
                (PATH_USD_ADDRESS, token.balances[SENDER].slot()),
                (
                    PATH_USD_ADDRESS,
                    token.balances[TIP_FEE_MANAGER_ADDRESS].slot(),
                ),
                (PATH_USD_ADDRESS, token.opted_in_supply.slot()),
                (
                    PATH_USD_ADDRESS,
                    token.user_reward_info[SENDER].reward_per_token.slot(),
                ),
                (
                    PATH_USD_ADDRESS,
                    token.user_reward_info[SENDER].reward_balance.slot(),
                ),
                (
                    PATH_USD_ADDRESS,
                    token.user_reward_info[delegate].reward_balance.slot(),
                ),
                reserves(PATH_USD_ADDRESS, validator_token),
                (
                    TIP_FEE_MANAGER_ADDRESS,
                    manager.collected_fees[validator][validator_token].slot(),
                ),
                (
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    keychain.spending_limits[limit_key][PATH_USD_ADDRESS]
                        .remaining
                        .slot(),
                ),
                (PATH_USD_ADDRESS, token.balances[other].slot()),
                (
                    other_token,
                    TIP20Token::from_address_unchecked(other_token).balances[SENDER].slot(),
                ),
                (
                    TIP_FEE_MANAGER_ADDRESS,
                    manager.collected_fees[other][PATH_USD_ADDRESS].slot(),
                ),
                (
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    keychain.keys[SENDER][access_key].expiry.slot(),
                ),
                reserves(other_token, validator_token),
                reserves(PATH_USD_ADDRESS, mid),
                reserves(mid, validator_token),
                (
                    TIP_FEE_MANAGER_ADDRESS,
                    manager.collected_fees[validator][PATH_USD_ADDRESS].slot(),
                ),
            ]
        });
        let keys = keys.into_inner();
        let bookkeeping = [
            payer_balance,
            manager_balance,
            opted_in_supply,
            payer_reward_per_token,
            payer_reward_balance,
            delegate_reward_balance,
            pool,
            collected_fees,
            spending_limit,
            (NONCE_PRECOMPILE_ADDRESS, U256::from(3)),
        ];
        let rollback_writes = |spec: TempoHardfork,
                               outcome,
                               authorization: Option<&KeyAuthorization>,
                               written: &[(Address, U256)]| {
            let aa = TempoTransaction {
                gas_limit: 1_000_000,
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                key_authorization: authorization.map(|authorization| {
                    authorization
                        .clone()
                        .into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature()))
                }),
                ..Default::default()
            };
            let block = BlockEnv {
                beneficiary: validator,
                ..block_env(spec)
            };
            let tx = Tx {
                outcome,
                ..aa_tx(block, aa, secp_sig(), SENDER)
            };
            let changes = bookkeeping
                .iter()
                .chain(written)
                .map(|&(address, slot)| SlotChange {
                    address,
                    slot,
                    before: U256::ONE,
                    after: U256::from(2),
                })
                .collect();
            let effects = Effects {
                changes,
                logs: Vec::new(),
                calls: None,
                ran: Ran::Tx(Arc::new(tx)),
            };
            let diff = Diff::new(effects, &keys, |_| true);
            let mut reader = MemReader {
                storage: BTreeMap::from([
                    (
                        (
                            PATH_USD_ADDRESS,
                            token.user_reward_info[SENDER].reward_recipient.slot(),
                        ),
                        delegate.into_word().into(),
                    ),
                    (
                        (
                            TIP_FEE_MANAGER_ADDRESS,
                            manager.validator_tokens[validator].slot(),
                        ),
                        validator_token.into_word().into(),
                    ),
                    (
                        (PATH_USD_ADDRESS, token.quote_token.slot()),
                        mid.into_word().into(),
                    ),
                ]),
                report: Report::default(),
                spec,
                is_zone: false,
            };
            let scope = Scope {
                tokens: &[],
                holders: &[],
                block: BlockEnv::default(),
                changed: &[],
                diff: Some(&diff),
                selected: &|_| true,
            };
            check(&mut reader, &scope);
            let counts = &reader.report.counts[ROLLBACK];
            (counts.armed, counts.fired)
        };

        let t4 = TempoHardfork::T4;
        assert_eq!(rollback_writes(t4, TxOutcome::Revert, None, &[]), (1, 0));
        for written in [
            other_balance,
            other_token_balance,
            other_validator_fees,
            authorized_key,
            off_route_pool,
            fees_in_fee_token,
            leg1,
            (other, U256::ZERO),
        ] {
            assert_eq!(
                rollback_writes(t4, TxOutcome::Revert, None, &[written]),
                (1, 1),
                "{written:?}"
            );
        }
        assert_eq!(
            rollback_writes(TempoHardfork::T5, TxOutcome::Revert, None, &[leg1, leg2]),
            (1, 0)
        );
        // An inline key authorization keeps only its own key's rows, and burns no witness.
        let t5 = TempoHardfork::T5;
        let selector = [1, 2, 3, 4];
        let witness = B256::repeat_byte(9);
        let authorization = KeyAuthorization::unrestricted(1, SignatureType::Secp256k1, access_key)
            .with_limits(vec![TokenLimit {
                token: other_token,
                limit: U256::ONE,
                period: 0,
            }])
            .with_allowed_calls(vec![CallScope {
                target: other_token,
                selector_rules: vec![SelectorRule {
                    selector,
                    recipients: vec![other],
                }],
            }])
            .with_witness(witness);
        let authorized_limit_key = AccountKeychain::spending_limit_key(SENDER, access_key);
        let authorized_limit = &keychain.spending_limits[authorized_limit_key][other_token];
        let authorized_scope = &keychain.key_scopes[authorized_limit_key];
        let target_scope = &authorized_scope.target_scopes[other_token];
        let limit_max = (ACCOUNT_KEYCHAIN_ADDRESS, authorized_limit.max.slot());
        let is_scoped = (ACCOUNT_KEYCHAIN_ADDRESS, authorized_scope.is_scoped.slot());
        let authorized_writes: Vec<_> = [
            authorized_key.1,
            authorized_limit.remaining.slot(),
            limit_max.1,
            authorized_limit.period.slot(),
            authorized_limit.period_end.slot(),
            is_scoped.1,
        ]
        .into_iter()
        .chain(set_slots(&authorized_scope.targets, [other_token]))
        .chain(set_slots(&target_scope.selectors, [selector.into()]))
        .chain(set_slots(
            &target_scope.selector_scopes[selector.into()].recipients,
            [other],
        ))
        .map(|slot| (ACCOUNT_KEYCHAIN_ADDRESS, slot))
        .collect();
        assert_eq!(
            rollback_writes(
                t5,
                TxOutcome::Revert,
                Some(&authorization),
                &authorized_writes
            ),
            (1, 0)
        );
        let other_limit_key = AccountKeychain::spending_limit_key(SENDER, other);
        for written in [
            keychain.keys[SENDER][other].base_slot(),
            authorized_scope.targets[1].slot(),
            authorized_scope.target_scopes[PATH_USD_ADDRESS]
                .selectors
                .base_slot(),
            keychain.key_scopes[other_limit_key].is_scoped.slot(),
            keychain.key_authorization_witnesses[SENDER][witness].slot(),
        ] {
            assert_eq!(
                rollback_writes(
                    t5,
                    TxOutcome::Revert,
                    Some(&authorization),
                    &[(ACCOUNT_KEYCHAIN_ADDRESS, written)]
                ),
                (1, 1),
                "{written}"
            );
        }
        // Before T3 a limit sets only its remaining amount, and a key has no call scope.
        let t2 = TempoHardfork::T2;
        let unscoped = KeyAuthorization {
            allowed_calls: None,
            witness: None,
            ..authorization
        };
        assert_eq!(
            rollback_writes(
                t2,
                TxOutcome::Revert,
                Some(&unscoped),
                &authorized_writes[..2]
            ),
            (1, 0)
        );
        for written in [limit_max, is_scoped] {
            assert_eq!(
                rollback_writes(t2, TxOutcome::Revert, Some(&unscoped), &[written]),
                (1, 1),
                "{written:?}"
            );
        }
        // An admin key has no restrictions.
        let admin = KeyAuthorization::unrestricted(1, SignatureType::Secp256k1, access_key)
            .into_admin(SENDER);
        let t6 = TempoHardfork::T6;
        assert_eq!(
            rollback_writes(t6, TxOutcome::Revert, Some(&admin), &[authorized_key]),
            (1, 0)
        );
        assert_eq!(
            rollback_writes(t6, TxOutcome::Revert, Some(&admin), &[is_scoped]),
            (1, 1)
        );
        assert_eq!(
            rollback_writes(t4, TxOutcome::Success, None, &[other_balance]),
            (0, 0)
        );
    }

    #[test]
    fn gas_price_value_and_chain_id_checks() {
        let mut underpriced = (*tx(50_000, 21_000)).clone();
        underpriced.block.basefee = TEMPO_T1_BASE_FEE;
        assert_eq!(fired_tx(&underpriced), [GAS_PRICE]);

        let bad = legacy_tx(
            block_env(TempoHardfork::T4),
            TxLegacy {
                chain_id: Some(99),
                nonce: 1,
                gas_limit: 50_000,
                to: TxKind::Call(Address::ZERO),
                value: U256::ONE,
                ..Default::default()
            },
            21_000,
        );
        assert_eq!(fired_tx(&bad), [ZERO_VALUE, CHAIN_ID]);
    }

    #[test]
    fn aa_calls_time_window_and_fee_payer_checks() {
        let block = block_env(TempoHardfork::T4);
        let valid = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 300_000,
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                valid_after: NonZeroU64::new(50),
                valid_before: NonZeroU64::new(150),
                fee_payer_signature: Some(Signature::test_signature()),
                ..Default::default()
            },
            secp_sig(),
            SPONSOR,
        );
        assert!(fired_tx(&valid).is_empty());

        let invalid_batch = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 1_000_000,
                calls: vec![
                    Call::new(SPONSOR, Bytes::new()),
                    Call::new(TxKind::Create, Bytes::from_static(&[0x60, 0x00])),
                ],
                valid_before: NonZeroU64::new(100),
                fee_payer_signature: Some(Signature::test_signature()),
                ..Default::default()
            },
            secp_sig(),
            SENDER,
        );
        assert_eq!(fired_tx(&invalid_batch), [AA_CALLS, TIME_WINDOW, FEE_PAYER]);

        let keychain_sig = TempoSignature::Keychain(KeychainSignature::new(
            SENDER,
            PrimitiveSignature::Secp256k1(Signature::test_signature()),
        ));
        let keychain_create = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 1_000_000,
                calls: vec![Call::new(TxKind::Create, Bytes::from_static(&[0x60, 0x00]))],
                ..Default::default()
            },
            keychain_sig,
            SENDER,
        );
        assert_eq!(fired_tx(&keychain_create), [AA_CALLS]);
    }

    #[test]
    fn expiring_nonce_window_and_t12_nonce_gate() {
        let max_t11 = TempoHardfork::T11.expiring_nonce_max_expiry_secs();
        for (spec, nonce, valid_before, broken) in [
            (TempoHardfork::T11, 0, 120, false),
            (TempoHardfork::T11, 1, 120, true),
            (TempoHardfork::T12, 1, 120, false),
            (TempoHardfork::T11, 0, 100 + max_t11 + 1, true),
        ] {
            let tx = aa_tx(
                block_env(spec),
                TempoTransaction {
                    chain_id: 1,
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    nonce,
                    gas_limit: 100_000,
                    calls: vec![Call::new(SPONSOR, Bytes::new())],
                    valid_before: NonZeroU64::new(valid_before),
                    ..Default::default()
                },
                secp_sig(),
                SENDER,
            );
            assert_eq!(fired_tx(&tx), if broken { &[TIME_WINDOW][..] } else { &[] });
        }
    }

    #[test]
    fn protocol_nonce_check_distinguishes_protocol_and_2d_nonces() {
        use TempoHardfork::*;
        use TxOutcome::*;

        let expect = |broken| if broken { &[PROTOCOL_NONCE][..] } else { &[] };

        let base_tx = tx(21_000, 21_000);
        for (after, broken) in [(2, false), (1, true), (3, true)] {
            assert_eq!(
                fired_state(&nonce_state(Arc::clone(&base_tx), 1, after)),
                expect(broken)
            );
        }

        let mut delegated = nonce_state(base_tx, 1, 3);
        let code = B256::repeat_byte(0x11);
        delegated.sender.as_mut().unwrap().before.code_hash = code;
        delegated.sender.as_mut().unwrap().after.code_hash = code;
        assert!(fired_state(&delegated).is_empty());

        let block = block_env(T4);
        let tx_2d = Arc::new(aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                nonce_key: U256::ONE,
                gas_limit: 100_000,
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                ..Default::default()
            },
            secp_sig(),
            SENDER,
        ));
        for (after, nonce_2d, broken) in [
            (
                7,
                Some(Change {
                    before: 0,
                    after: 1,
                }),
                false,
            ),
            (
                8,
                Some(Change {
                    before: 0,
                    after: 1,
                }),
                true,
            ),
            (7, None, true),
            (
                7,
                Some(Change {
                    before: 1,
                    after: 2,
                }),
                true,
            ),
            (
                7,
                Some(Change {
                    before: 0,
                    after: 2,
                }),
                true,
            ),
        ] {
            let mut state = nonce_state(Arc::clone(&tx_2d), 7, after);
            state.nonces_2d = Vec::from_iter(nonce_2d.map(|nonce| (SENDER, U256::ONE, nonce)));
            assert_eq!(fired_state(&state), expect(broken));
        }
        // Beside the signed key's bump, a change to another key of the sender or to another
        // account's key is unauthorized.
        let [other] = actors();
        let signed_bump = (
            SENDER,
            U256::ONE,
            Change {
                before: 0,
                after: 1,
            },
        );
        let stray_bump = Change {
            before: 4,
            after: 5,
        };
        for (stray, broken) in [
            (None, false),
            (Some((SENDER, U256::from(51), stray_bump)), true),
            (Some((other, U256::ONE, stray_bump)), true),
        ] {
            let mut state = nonce_state(Arc::clone(&tx_2d), 7, 7);
            state.nonces_2d = [signed_bump].into_iter().chain(stray).collect();
            assert_eq!(fired_state(&state), expect(broken));
        }
        let tx_2d_create = Arc::new(aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                nonce_key: U256::ONE,
                gas_limit: 600_000,
                calls: vec![Call::new(TxKind::Create, Bytes::from_static(&[0x60, 0x00]))],
                ..Default::default()
            },
            secp_sig(),
            SENDER,
        ));
        for (nonce_2d, broken) in [
            (
                Some(Change {
                    before: 0,
                    after: 1,
                }),
                false,
            ),
            (None, true),
        ] {
            let mut state = nonce_state(Arc::clone(&tx_2d_create), 7, 8);
            state.nonces_2d = Vec::from_iter(nonce_2d.map(|nonce| (SENDER, U256::ONE, nonce)));
            assert_eq!(fired_state(&state), expect(broken));
        }
        for (outcome, before, after, broken) in [
            (Success, 7, 7, true),
            (Success, u64::MAX, u64::MAX, false),
            (Revert, 7, 7, false),
            (Revert, 7, 8, true),
        ] {
            let mut tx = (*tx_2d_create).clone();
            tx.outcome = outcome;
            let mut state = nonce_state(Arc::new(tx), before, after);
            state.nonces_2d = vec![signed_bump];
            assert_eq!(fired_state(&state), expect(broken));
        }

        // A protocol-nonce CREATE burns exactly one nonce however its initcode ends.
        let legacy_create = legacy_tx(
            block,
            TxLegacy {
                nonce: 5,
                gas_limit: 100_000,
                to: TxKind::Create,
                ..Default::default()
            },
            100_000,
        );
        for (outcome, after, broken) in [(Revert, 6, false), (Revert, 5, true), (Success, 7, true)]
        {
            let mut tx = legacy_create.clone();
            tx.outcome = outcome;
            assert_eq!(
                fired_state(&nonce_state(Arc::new(tx), 5, after)),
                expect(broken)
            );
        }

        let expiring = Arc::new(aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                gas_limit: 100_000,
                valid_before: NonZeroU64::new(110),
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                ..Default::default()
            },
            secp_sig(),
            SENDER,
        ));
        let mut expiring_touched = nonce_state(expiring, 7, 7);
        expiring_touched.nonces_2d = vec![signed_bump];
        assert_eq!(fired_state(&expiring_touched), [PROTOCOL_NONCE]);

        let key_auth = KeyAuthorization::unrestricted(1, SignatureType::Secp256k1, SPONSOR)
            .into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        for (spec, with_key_auth, create, outcome, after, broken) in [
            (T1, true, true, Halt, 5, false),
            (T1, true, true, Halt, 6, false),
            (T1, true, true, Halt, 7, true),
            (T1, true, true, Halt, 4, true),
            (T1A, true, true, Halt, 5, false),
            (T1A, true, true, Halt, 4, true),
            (T1B, true, true, Halt, 5, true),
            (T1, true, true, Revert, 5, true),
            (T1, false, true, Halt, 5, true),
            (T1, true, false, Halt, 5, true),
        ] {
            let to = if create {
                TxKind::Create
            } else {
                TxKind::Call(SPONSOR)
            };
            let mut tx = aa_tx(
                block_env(spec),
                TempoTransaction {
                    chain_id: 1,
                    nonce: 5,
                    gas_limit: 100_000,
                    key_authorization: with_key_auth.then(|| key_auth.clone()),
                    calls: vec![Call::new(to, Bytes::new())],
                    ..Default::default()
                },
                secp_sig(),
                SENDER,
            );
            tx.outcome = outcome;
            assert_eq!(
                fired_state(&nonce_state(Arc::new(tx), 5, after)),
                expect(broken)
            );
        }
    }

    #[test]
    fn expiring_nonce_replay_requires_unset_or_expired_entry() {
        for (before, after, broken) in [
            (0, 110, false),
            (100, 110, false),
            (101, 110, true),
            (0, 0, true),
            (0, 111, true),
        ] {
            let tx = aa_tx(
                block_env(TempoHardfork::T4),
                TempoTransaction {
                    chain_id: 1,
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    gas_limit: 100_000,
                    valid_before: NonZeroU64::new(110),
                    calls: vec![Call::new(SPONSOR, Bytes::new())],
                    ..Default::default()
                },
                secp_sig(),
                SENDER,
            );
            let mut state = nonce_state(Arc::new(tx), 7, 7);
            state.expiring_nonce_seen = Some(Change { before, after });
            assert_eq!(
                fired_state(&state),
                if broken {
                    &[EXPIRING_NONCE_REPLAY][..]
                } else {
                    &[]
                }
            );
        }
    }

    #[test]
    fn create_address_requires_the_derived_address_and_the_returned_code() {
        let code = Bytes::from_static(&[0x00]);
        let address = SENDER.create(5);
        let frame = Frame {
            parent: None,
            kind: CallKind::Create,
            caller: SENDER,
            target: address,
            input: Bytes::new(),
            value: U256::ZERO,
            outcome: Outcome::Return(code.clone()),
            committed: true,
            logs: 0..0,
        };
        let deployed = AccountState {
            nonce: 1,
            code_hash: keccak256(&code),
            ..AccountState::EMPTY
        };
        let legacy = legacy_tx(
            block_env(TempoHardfork::T4),
            TxLegacy {
                nonce: 5,
                gas_limit: 100_000,
                to: TxKind::Create,
                ..Default::default()
            },
            100_000,
        );
        let batch = |calls| {
            aa_tx(
                block_env(TempoHardfork::T4),
                TempoTransaction {
                    chain_id: 1,
                    nonce: 5,
                    gas_limit: 600_000,
                    calls,
                    ..Default::default()
                },
                secp_sig(),
                SENDER,
            )
        };
        let create_call = Call::new(TxKind::Create, Bytes::new());
        let lone_create = batch(vec![create_call.clone()]);
        let create_then_call = batch(vec![create_call, Call::new(address, Bytes::new())]);
        let reverted = Frame {
            outcome: Outcome::Revert(Bytes::new()),
            committed: false,
            ..frame.clone()
        };
        for (tx, frame, after, broken) in [
            (&legacy, frame.clone(), deployed, false),
            (&legacy, reverted.clone(), AccountState::EMPTY, false),
            (&create_then_call, frame.clone(), AccountState::EMPTY, false),
            (&lone_create, frame.clone(), AccountState::EMPTY, true),
            (
                &legacy,
                Frame {
                    target: SENDER.create(6),
                    ..reverted
                },
                AccountState::EMPTY,
                true,
            ),
            (
                &legacy,
                Frame {
                    parent: Some(0),
                    ..frame.clone()
                },
                deployed,
                true,
            ),
            (
                &legacy,
                Frame {
                    kind: CallKind::Create2,
                    ..frame.clone()
                },
                deployed,
                true,
            ),
        ] {
            let mut state = nonce_state(Arc::new(tx.clone()), 5, 6);
            state.create = Some((
                frame,
                Change {
                    before: AccountState::EMPTY,
                    after,
                },
            ));
            assert_eq!(
                fired_state(&state),
                if broken { &[CREATE_ADDRESS][..] } else { &[] }
            );
        }

        // An exhausted creator nonce skips the CREATE and runs the batch's later calls.
        let mut exhausted = nonce_state(
            Arc::new(batch(vec![
                Call::new(TxKind::Create, Bytes::new()),
                Call::new(SPONSOR, Bytes::new()),
            ])),
            u64::MAX,
            u64::MAX,
        );
        exhausted.create = Some((
            Frame {
                kind: CallKind::Call,
                target: SPONSOR,
                ..frame
            },
            Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            },
        ));
        assert!(
            !fired_state(&exhausted)
                .iter()
                .any(|id| id == CREATE_ADDRESS)
        );
    }

    #[test]
    fn state_creation_gas_enforces_slot_and_create_floors() {
        for (spec, gas_spent, created_slots, created_contracts, created_code_bytes, broken) in [
            (TempoHardfork::T4, 249_999, 1, 0, 0, true),
            (TempoHardfork::T4, 250_000, 1, 0, 0, false),
            (TempoHardfork::T4, 749_999, 1, 1, 0, true),
            (TempoHardfork::T4, 750_000, 1, 1, 0, false),
            (TempoHardfork::T4, 599_999, 0, 1, 100, true),
            (TempoHardfork::T4, 600_000, 0, 1, 100, false),
            (TempoHardfork::T7, 4_999, 1, 0, 0, true),
            (TempoHardfork::T7, 5_000, 1, 0, 0, false),
            (TempoHardfork::T7, 504_999, 1, 1, 0, true),
            (TempoHardfork::T7, 505_000, 1, 1, 0, false),
            (TempoHardfork::T7, 604_999, 1, 1, 100, true),
            (TempoHardfork::T7, 605_000, 1, 1, 100, false),
        ] {
            let mut tx = (*tx(2_000_000, gas_spent)).clone();
            tx.block.spec = spec;
            let state = TxState {
                sender: None,
                created_slots,
                created_contracts,
                created_code_bytes,
                ..nonce_state(Arc::new(tx), 0, 0)
            };
            assert_eq!(
                fired_state(&state),
                if broken {
                    &[STATE_CREATION_GAS][..]
                } else {
                    &[]
                }
            );
        }
    }
}
