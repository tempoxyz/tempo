//! A transaction, checked once it has run.

use std::{fmt, sync::Arc};

use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, KECCAK256_EMPTY, U256};
use evm2::{EvmFeatures, SpecId, constants::MAX_INITCODE_SIZE, version::GasId};
use invariants_core::{CallKind, check, ensure, ensure_le};
use tempo_contracts::precompiles::NONCE_PRECOMPILE_ADDRESS;
use tempo_precompiles::{nonce, storage::Mapping};
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{TEMPO_EXPIRING_NONCE_KEY, calc_gas_balance_spending},
};

use crate::{
    AccountState, Change, Check, Checked, TempoHardfork, Tx, TxOutcome,
    model::{Reader, Scope},
    storage::Changed,
    storage_credits,
};

/// EIP-3529 refund quotient applied before T7.
const PRE_T7_REFUND_QUOTIENT: u64 = 5;

pub const GAS_LIMIT: &str = "TEMPO-TX-GAS-LIMIT";
pub const GAS_BOUNDS: &str = "TEMPO-TX-GAS-BOUNDS";
pub const GAS_PRICE: &str = "TEMPO-TX-GAS-PRICE";
pub const ZERO_VALUE: &str = "TEMPO-TX-ZERO-VALUE";
pub const CHAIN_ID: &str = "TEMPO-TX-CHAIN-ID";
pub const AA_CALLS: &str = "TEMPO-TX-AA-CALLS";
pub const TIME_WINDOW: &str = "TEMPO-TX-TIME-WINDOW";
pub const FEE_PAYER: &str = "TEMPO-TX-FEE-PAYER";
pub const PROTOCOL_NONCE: &str = "TEMPO-TX-PROTOCOL-NONCE";
pub const STATE_CREATION_GAS: &str = "TEMPO-TX-STATE-CREATION-GAS";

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
        covers: [
            "BGL4",
            "GP9",
            "GP11",
            "GP12",
            "GP13",
            "TEMPO-GAS2",
            "TEMPO-GAS3",
            "TEMPO-GAS4",
        ],
        judge: |tx: &Tx| {
            if tx.is_system_tx() {
                return None;
            }
            let gas_limit = tx.gas_limit();
            let cap = tx.block.spec.tx_gas_limit_cap().unwrap_or(u64::MAX);
            if gas_limit > cap {
                return ensure!(
                    false,
                    "gas limit {gas_limit} exceeds {} cap {cap}",
                    tx.block.spec
                );
            }
            if gas_limit > tx.block.gas_limit {
                return ensure!(
                    false,
                    "gas limit {gas_limit} exceeds block gas limit {}",
                    tx.block.gas_limit
                );
            }
            if let Some(expected) = expected_floor(tx)
                && tx.gas.floor != expected
            {
                return ensure!(
                    false,
                    "recorded calldata floor {} != expected {expected}",
                    tx.gas.floor
                );
            }
            if tx.gas.floor > gas_limit {
                return ensure!(
                    false,
                    "calldata floor {} exceeds gas limit {gas_limit}",
                    tx.gas.floor
                );
            }
            let max_refund = if tx.block.spec.is_t7() {
                tx.gas.spent
            } else {
                tx.gas.spent / PRE_T7_REFUND_QUOTIENT
            };
            ensure!(
                tx.gas.refunded <= max_refund,
                "refunded {} exceeds {} cap {max_refund} (spent {})",
                tx.gas.refunded,
                tx.block.spec,
                tx.gas.spent
            )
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
            if let Some(priority) = tx.max_priority_fee_per_gas()
                && priority > max_fee
            {
                return ensure!(
                    false,
                    "max priority fee {priority} exceeds max fee {max_fee}"
                );
            }
            if max_fee < basefee {
                return ensure!(false, "max fee {max_fee} below block basefee {basefee}");
            }
            if effective < basefee || effective > max_fee {
                return ensure!(
                    false,
                    "effective gas price {effective} outside [{basefee}, {max_fee}]"
                );
            }
            let actual_fee = calc_gas_balance_spending(tx.gas.used(), effective);
            let limit = tx.fee_limit();
            ensure!(
                actual_fee <= limit,
                "actual fee {actual_fee} exceeds fee limit {limit}"
            )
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
                        return ensure!(
                            false,
                            "AA call {index} carries non-zero value {}",
                            call.value
                        );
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
                Some(id) => ensure!(
                    id == tx.block.chain_id,
                    "tx chain ID {id} != block chain ID {}",
                    tx.block.chain_id
                ),
                None => ensure!(
                    matches!(tx.inner(), TempoTxEnvelope::Legacy(_)),
                    "typed transaction missing chain ID"
                ),
            }
        },
    },
    check! {
        id: AA_CALLS,
        doc: "Every Tempo AA transaction has at least one call, places any CREATE only at index zero without an authorization list or oversized initcode, and from T3 disallows access-key CREATE.",
        covers: [
            "TEMPO-BAT1",
            "TEMPO-CREATE1",
            "TEMPO-CREATE2",
            "TEMPO-CREATE3",
            "TEMPO-CREATE5",
            "TEMPO-7702-4",
        ],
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
                    return ensure!(
                        false,
                        "AA CREATE initcode length {} exceeds {MAX_INITCODE_SIZE}",
                        call.input.len()
                    );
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
        covers: [
            "TEMPO-EXP1",
            "TEMPO-EXP2",
            "TEMPO-EXP3",
            "TEMPO-EXP4",
        ],
        judge: |tx: &Tx| {
            let TempoTxEnvelope::AA(aa) = tx.inner() else {
                return None;
            };
            let inner = aa.tx();
            let now = tx.block.timestamp;
            if let Some(after) = inner.valid_after
                && now < after.get()
            {
                return ensure!(
                    false,
                    "block timestamp {now} before valid_after {}",
                    after.get()
                );
            }
            if let Some(before) = inner.valid_before
                && now >= before.get()
            {
                return ensure!(
                    false,
                    "block timestamp {now} at or after valid_before {}",
                    before.get()
                );
            }
            if tx.block.spec.is_t1() && inner.nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                if !tx.block.spec.is_t12() && inner.nonce != 0 {
                    return ensure!(
                        false,
                        "expiring-nonce tx has non-zero nonce {}",
                        inner.nonce
                    );
                }
                let Some(before) = inner.valid_before else {
                    return ensure!(false, "expiring-nonce tx missing valid_before");
                };
                let max_window = tx.block.spec.expiring_nonce_max_expiry_secs();
                if before.get() - now > max_window {
                    return ensure!(
                        false,
                        "expiring-nonce valid_before {} exceeds max window {max_window}s from timestamp {now}",
                        before.get()
                    );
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
            ensure!(
                tx.fee_payer != tx.signer(),
                "self-sponsored AA transaction on {}: fee payer equals sender {}",
                tx.block.spec,
                tx.signer()
            )
        },
    },
];

pub const STATE_CHECKS: &[Check<TxState>] = &[
    check! {
        id: PROTOCOL_NONCE,
        doc: "A protocol-nonce transaction matches the sender's pre-transaction nonce and advances it by one on plain calls without CREATE, code, or an authorization list (or by at least one otherwise, except on T1/T1A when a CREATE transaction with a key authorization halts during key authorization), a 2D-nonce or expiring-nonce transaction without CREATE, code, or an authorization list leaves the sender's protocol nonce unchanged, and an expiring-nonce transaction leaves the sender's 2D nonces unchanged.",
        covers: ["TEMPO-NONCE1", "TEMPO-NONCE2", "TEMPO-TX3", "TEMPO-TX4", "E6"],
        judge: |state: &TxState| {
            let is_expiring = matches!(
                state.tx.inner(),
                TempoTxEnvelope::AA(aa)
                    if state.tx.block.spec.is_t1()
                        && aa.tx().nonce_key == TEMPO_EXPIRING_NONCE_KEY
            );
            if is_expiring && state.touched_2d_nonce {
                return ensure!(
                    false,
                    "expiring-nonce tx modified sender {} 2D nonce",
                    state.tx.signer()
                );
            }
            let Some(sender) = state.sender else {
                return is_expiring.then(|| ensure!(true, "")).flatten();
            };
            let has_create = match state.tx.inner() {
                TempoTxEnvelope::AA(aa) => aa.tx().calls.iter().any(|call| call.to.is_create()),
                _ => state.tx.kind().is_create(),
            };
            let has_auth_list = state
                .tx
                .inner()
                .authorization_list()
                .is_some_and(|list| !list.is_empty())
                || state
                    .tx
                    .inner()
                    .tempo_authorization_list()
                    .is_some_and(|list| !list.is_empty());
            let may_bump_extra =
                has_create || has_auth_list || sender.before.code_hash != KECCAK256_EMPTY;
            if let TempoTxEnvelope::AA(aa) = state.tx.inner()
                && !aa.tx().nonce_key.is_zero()
            {
                if may_bump_extra {
                    return is_expiring.then(|| ensure!(true, "")).flatten();
                }
                return ensure!(
                    sender.after.nonce == sender.before.nonce,
                    "non-protocol nonce key {} changed sender {} protocol nonce {} -> {}",
                    aa.tx().nonce_key,
                    state.tx.signer(),
                    sender.before.nonce,
                    sender.after.nonce
                );
            }
            if sender.before.nonce != state.tx.nonce() {
                return ensure!(
                    false,
                    "sender {} pre-tx nonce {} != tx nonce {}",
                    state.tx.signer(),
                    sender.before.nonce,
                    state.tx.nonce()
                );
            }
            let t1_key_auth_create_halt = state.tx.block.spec.is_t1()
                && !state.tx.block.spec.is_t1b()
                && matches!(state.tx.outcome, TxOutcome::Halt)
                && matches!(
                    state.tx.inner(),
                    TempoTxEnvelope::AA(aa)
                        if aa.tx().key_authorization.is_some()
                            && aa.tx().calls.first().is_some_and(|c| c.to.is_create())
                );
            if t1_key_auth_create_halt {
                return ensure!(
                    sender.after.nonce >= sender.before.nonce,
                    "sender {} protocol nonce regressed {} -> {}",
                    state.tx.signer(),
                    sender.before.nonce,
                    sender.after.nonce
                );
            }
            if may_bump_extra {
                return ensure!(
                    sender.after.nonce > sender.before.nonce,
                    "sender {} protocol nonce did not advance from {}",
                    state.tx.signer(),
                    sender.before.nonce
                );
            }
            let Some(expected) = sender.before.nonce.checked_add(1) else {
                return ensure!(
                    false,
                    "sender {} protocol nonce overflowed u64",
                    state.tx.signer()
                );
            };
            ensure!(
                sender.after.nonce == expected,
                "sender {} protocol nonce became {}, expected {expected}",
                state.tx.signer(),
                sender.after.nonce
            )
        },
    },
    check! {
        id: STATE_CREATION_GAS,
        doc: "From T1, every non-system transaction that creates storage slots or contracts spends at least the hardfork's per-slot and per-contract creation gas.",
        tip: "TIP-1000",
        covers: ["TEMPO-GAS1", "TEMPO-GAS5", "TEMPO-GAS8"],
        since: TempoHardfork::T1,
        judge: |state: &TxState| {
            if state.created_slots == 0 && state.created_contracts == 0 {
                return None;
            }
            let version = tempo_hardfork::gas_params::version(
                SpecId::from(state.tx.block.spec),
                state.tx.block.spec,
                false,
            );
            let slot_cost = u128::from(version.gas_params.get(GasId::SstoreSetWithoutLoadCost));
            let create_cost = u128::from(version.gas_params.get(GasId::Create));
            let Some(slot_gas) = u128::from(state.created_slots).checked_mul(slot_cost) else {
                return ensure!(false, "created-slot gas overflowed u128");
            };
            let Some(create_gas) = u128::from(state.created_contracts).checked_mul(create_cost)
            else {
                return ensure!(false, "created-contract gas overflowed u128");
            };
            let Some(required) = slot_gas.checked_add(create_gas) else {
                return ensure!(false, "required state creation gas overflowed u128");
            };
            let spent = u128::from(state.tx.gas.spent);
            ensure!(
                spent >= required,
                "created {} slots and {} contracts requiring at least {required} gas, tx spent only {spent}",
                state.created_slots,
                state.created_contracts
            )
        },
    },
];

impl Checked<TempoHardfork> for Tx {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// Sender state and creation counts observed around a committed non-system transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxState {
    /// Committed non-system transaction.
    pub tx: Arc<Tx>,
    /// Sender account state before and after execution, when available.
    pub sender: Option<Change<AccountState>>,
    /// Whether the transaction changed any of the sender's 2D nonces.
    pub touched_2d_nonce: bool,
    /// Non-exempt, non-precompile storage slots transitioned from zero to non-zero.
    pub created_slots: u64,
    /// Committed contract creations executed by the transaction.
    pub created_contracts: u64,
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
    let Some(tx) = diff.ran.tx() else {
        return;
    };
    if tx.is_system_tx() {
        return;
    }
    let sender = reader.account(tx.signer());
    let nonces =
        Mapping::<Address, Mapping<U256, u64>>::new(nonce::slots::NONCES, NONCE_PRECOMPILE_ADDRESS);
    let touched_2d_nonce = nonces.changed(diff).into_iter().any(|(account, keys)| {
        account == tx.signer()
            && keys
                .changed(diff)
                .into_iter()
                .any(|(_, slot)| slot.changed(diff).is_some())
    });
    let created_slots = u64::try_from(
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
    let created_contracts = match diff.calls.as_deref() {
        Some(frames) => u64::try_from(
            frames
                .iter()
                .filter(|frame| {
                    frame.committed && matches!(frame.kind, CallKind::Create | CallKind::Create2)
                })
                .count(),
        )
        .unwrap_or(u64::MAX),
        None if tx.success() => u64::from(tx.kind().is_create()),
        None => 0,
    };
    let state = TxState {
        tx: Arc::clone(tx),
        sender,
        touched_2d_nonce,
        created_slots,
        created_contracts,
    };
    reader.run(STATE_CHECKS, &state);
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

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroU64;

    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address};
    use tempo_hardfork::constants::gas::{TEMPO_T1_BASE_FEE, TEMPO_T1_TX_GAS_LIMIT_CAP};
    use tempo_primitives::{
        AASigned, TempoSignature, TempoTransaction,
        transaction::{
            Call, KeyAuthorization, KeychainSignature, PrimitiveSignature, SignatureType,
        },
    };

    use super::*;
    use crate::{BlockEnv, TxGas};

    const SENDER: Address = address!("1111111111111111111111111111111111111111");
    const SPONSOR: Address = address!("2222222222222222222222222222222222222222");

    pub(crate) fn legacy_tx(block: BlockEnv, inner: TxLegacy, gas_spent: u64) -> Tx {
        let signed = Signed::new_unchecked(inner, Signature::test_signature(), B256::ZERO);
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
                gas_limit,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            },
            gas_spent,
        ))
    }

    fn aa_tx(
        block: BlockEnv,
        inner: TempoTransaction,
        sig: TempoSignature,
        fee_payer: Address,
    ) -> Tx {
        let gas_limit = inner.gas_limit;
        let mut tx = Tx {
            tx: Recovered::new_unchecked(
                TempoTxEnvelope::AA(AASigned::new_unhashed(inner, sig)),
                SENDER,
            ),
            fee_payer,
            block,
            gas: TxGas::default(),
            outcome: TxOutcome::Success,
            authority: Default::default(),
        };
        tx.gas.floor = expected_floor(&tx).unwrap_or(0);
        tx.gas.spent = tx.gas.floor.min(gas_limit);
        tx
    }

    fn fired(tx: &Tx) -> Vec<String> {
        let mut report = crate::Report::default();
        report.run(CHECKS, tx, Some(&tx.block.spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn fired_state(state: &TxState, spec: TempoHardfork) -> Vec<String> {
        let mut report = crate::Report::default();
        report.run(STATE_CHECKS, state, Some(&spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn gas_bounds_and_refund_caps_by_hardfork() {
        assert!(fired(&tx(21_000, 21_000)).is_empty());
        assert_eq!(fired(&tx(21_000, 21_001)), [GAS_LIMIT]);

        let mut wrong_floor = (*tx(21_000, 21_000)).clone();
        wrong_floor.gas.floor = 0;
        assert_eq!(fired(&wrong_floor), [GAS_BOUNDS]);

        let mut over_tx_cap = (*tx(TEMPO_T1_TX_GAS_LIMIT_CAP + 1, 21_000)).clone();
        over_tx_cap.block.gas_limit = 60_000_000;
        assert_eq!(fired(&over_tx_cap), [GAS_BOUNDS]);

        let mut over_refund_cap = (*tx(100_000, 100_000)).clone();
        over_refund_cap.gas.refunded = 25_000;
        over_refund_cap.block.spec = TempoHardfork::T6;
        assert_eq!(fired(&over_refund_cap), [GAS_BOUNDS]);
        over_refund_cap.block.spec = TempoHardfork::T7;
        assert!(fired(&over_refund_cap).is_empty());
    }

    #[test]
    fn gas_price_value_and_chain_id_checks() {
        let mut underpriced = (*tx(50_000, 21_000)).clone();
        underpriced.block.basefee = TEMPO_T1_BASE_FEE;
        assert_eq!(fired(&underpriced), [GAS_PRICE]);

        let wrong_value_and_chain = legacy_tx(
            BlockEnv {
                spec: TempoHardfork::T4,
                chain_id: 1,
                gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                ..Default::default()
            },
            TxLegacy {
                chain_id: Some(99),
                gas_limit: 50_000,
                to: TxKind::Call(Address::ZERO),
                value: U256::from(1),
                ..Default::default()
            },
            21_000,
        );
        assert_eq!(fired(&wrong_value_and_chain), [ZERO_VALUE, CHAIN_ID]);
    }

    #[test]
    fn aa_calls_time_window_and_fee_payer_checks() {
        let block = BlockEnv {
            spec: TempoHardfork::T4,
            chain_id: 1,
            timestamp: 100,
            gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
            ..Default::default()
        };
        let sig =
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        let valid = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 100_000,
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                valid_after: NonZeroU64::new(50),
                valid_before: NonZeroU64::new(150),
                fee_payer_signature: Some(Signature::test_signature()),
                ..Default::default()
            },
            sig.clone(),
            SPONSOR,
        );
        assert!(fired(&valid).is_empty());

        let self_sponsored_invalid_batch = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 100_000,
                calls: vec![
                    Call::new(SPONSOR, Bytes::new()),
                    Call::new(TxKind::Create, Bytes::from_static(&[0x60, 0x00])),
                ],
                valid_before: NonZeroU64::new(100),
                fee_payer_signature: Some(Signature::test_signature()),
                ..Default::default()
            },
            sig,
            SENDER,
        );
        assert_eq!(
            fired(&self_sponsored_invalid_batch),
            [AA_CALLS, TIME_WINDOW, FEE_PAYER]
        );

        let keychain_sig = TempoSignature::Keychain(KeychainSignature::new(
            SENDER,
            PrimitiveSignature::Secp256k1(Signature::test_signature()),
        ));
        let keychain_create = aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                gas_limit: 600_000,
                calls: vec![Call::new(TxKind::Create, Bytes::from_static(&[0x60, 0x00]))],
                ..Default::default()
            },
            keychain_sig,
            SENDER,
        );
        assert_eq!(fired(&keychain_create), [AA_CALLS]);
    }

    #[test]
    fn expiring_nonce_window_and_t12_nonce_gate() {
        let sig =
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        let expiring = |spec, nonce, valid_before| {
            aa_tx(
                BlockEnv {
                    spec,
                    chain_id: 1,
                    timestamp: 100,
                    gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                    ..Default::default()
                },
                TempoTransaction {
                    chain_id: 1,
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    nonce,
                    gas_limit: 100_000,
                    calls: vec![Call::new(SPONSOR, Bytes::new())],
                    valid_before: NonZeroU64::new(valid_before),
                    ..Default::default()
                },
                sig.clone(),
                SENDER,
            )
        };

        assert!(fired(&expiring(TempoHardfork::T11, 0, 120)).is_empty());
        assert_eq!(fired(&expiring(TempoHardfork::T11, 1, 120)), [TIME_WINDOW]);
        assert!(fired(&expiring(TempoHardfork::T12, 1, 120)).is_empty());
        assert_eq!(
            fired(&expiring(
                TempoHardfork::T11,
                0,
                100 + TempoHardfork::T11.expiring_nonce_max_expiry_secs() + 1
            )),
            [TIME_WINDOW]
        );
    }

    #[test]
    fn protocol_nonce_check_distinguishes_protocol_and_2d_nonces() {
        let advanced = TxState {
            tx: tx(21_000, 21_000),
            sender: Some(Change {
                before: AccountState {
                    nonce: 0,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 1,
                    ..AccountState::EMPTY
                },
            }),
            touched_2d_nonce: false,
            created_slots: 0,
            created_contracts: 0,
        };
        assert!(fired_state(&advanced, TempoHardfork::T4).is_empty());

        let stuck = TxState {
            sender: Some(Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            }),
            ..advanced.clone()
        };
        assert_eq!(fired_state(&stuck, TempoHardfork::T4), [PROTOCOL_NONCE]);

        let double_bumped = TxState {
            sender: Some(Change {
                before: AccountState {
                    nonce: 0,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 2,
                    ..AccountState::EMPTY
                },
            }),
            ..advanced.clone()
        };
        assert_eq!(
            fired_state(&double_bumped, TempoHardfork::T4),
            [PROTOCOL_NONCE]
        );

        let delegated_extra_bump = TxState {
            sender: Some(Change {
                before: AccountState {
                    nonce: 0,
                    code_hash: B256::repeat_byte(0x11),
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 2,
                    code_hash: B256::repeat_byte(0x11),
                    ..AccountState::EMPTY
                },
            }),
            ..advanced
        };
        assert!(fired_state(&delegated_extra_bump, TempoHardfork::T4).is_empty());

        let block = BlockEnv {
            spec: TempoHardfork::T4,
            chain_id: 1,
            gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
            ..Default::default()
        };
        let sig =
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        let tx_2d = Arc::new(aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                nonce_key: U256::from(1),
                gas_limit: 100_000,
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                ..Default::default()
            },
            sig.clone(),
            SENDER,
        ));
        let unchanged = TxState {
            tx: Arc::clone(&tx_2d),
            sender: Some(Change {
                before: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
            }),
            touched_2d_nonce: true,
            created_slots: 0,
            created_contracts: 0,
        };
        assert!(fired_state(&unchanged, TempoHardfork::T4).is_empty());

        let mutated = TxState {
            tx: tx_2d,
            sender: Some(Change {
                before: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 8,
                    ..AccountState::EMPTY
                },
            }),
            touched_2d_nonce: true,
            created_slots: 0,
            created_contracts: 0,
        };
        assert_eq!(fired_state(&mutated, TempoHardfork::T4), [PROTOCOL_NONCE]);

        let expiring = Arc::new(aa_tx(
            block,
            TempoTransaction {
                chain_id: 1,
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                gas_limit: 100_000,
                valid_before: NonZeroU64::new(10),
                calls: vec![Call::new(SPONSOR, Bytes::new())],
                ..Default::default()
            },
            sig,
            SENDER,
        ));
        let expiring_touched_2d = TxState {
            tx: expiring,
            sender: Some(Change {
                before: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
            }),
            touched_2d_nonce: true,
            created_slots: 0,
            created_contracts: 0,
        };
        assert_eq!(
            fired_state(&expiring_touched_2d, TempoHardfork::T4),
            [PROTOCOL_NONCE]
        );

        let key_auth = KeyAuthorization::unrestricted(1, SignatureType::Secp256k1, SPONSOR)
            .into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        let make_state = |spec, with_key_auth: bool, create: bool, outcome, after_nonce| {
            let mut inner = aa_tx(
                BlockEnv {
                    spec,
                    chain_id: 1,
                    gas_limit: 60_000_000,
                    ..Default::default()
                },
                TempoTransaction {
                    chain_id: 1,
                    nonce: 5,
                    gas_limit: 100_000,
                    key_authorization: with_key_auth.then(|| key_auth.clone()),
                    calls: vec![Call {
                        to: if create {
                            TxKind::Create
                        } else {
                            TxKind::Call(SPONSOR)
                        },
                        value: U256::ZERO,
                        input: Bytes::new(),
                    }],
                    ..Default::default()
                },
                TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                    Signature::test_signature(),
                )),
                SENDER,
            );
            inner.outcome = outcome;
            TxState {
                tx: Arc::new(inner),
                sender: Some(Change {
                    before: AccountState {
                        nonce: 5,
                        ..AccountState::EMPTY
                    },
                    after: AccountState {
                        nonce: after_nonce,
                        ..AccountState::EMPTY
                    },
                }),
                touched_2d_nonce: false,
                created_slots: 0,
                created_contracts: 0,
            }
        };

        for spec in [TempoHardfork::T1, TempoHardfork::T1A] {
            let halt_unchanged = make_state(spec, true, true, TxOutcome::Halt, 5);
            assert!(fired_state(&halt_unchanged, spec).is_empty());
            let halt_regressed = make_state(spec, true, true, TxOutcome::Halt, 4);
            assert_eq!(fired_state(&halt_regressed, spec), [PROTOCOL_NONCE]);
        }
        assert_eq!(
            fired_state(
                &make_state(TempoHardfork::T1B, true, true, TxOutcome::Halt, 5),
                TempoHardfork::T1B,
            ),
            [PROTOCOL_NONCE]
        );
        assert_eq!(
            fired_state(
                &make_state(TempoHardfork::T1, true, true, TxOutcome::Revert, 5),
                TempoHardfork::T1,
            ),
            [PROTOCOL_NONCE]
        );
        assert_eq!(
            fired_state(
                &make_state(TempoHardfork::T1, false, true, TxOutcome::Halt, 5),
                TempoHardfork::T1,
            ),
            [PROTOCOL_NONCE]
        );
        assert_eq!(
            fired_state(
                &make_state(TempoHardfork::T1, true, false, TxOutcome::Halt, 5),
                TempoHardfork::T1,
            ),
            [PROTOCOL_NONCE]
        );
    }

    #[test]
    fn state_creation_gas_enforces_slot_and_create_floors() {
        let state = |spec, gas_spent, created_slots, created_contracts| {
            let mut inner = (*tx(2_000_000, gas_spent)).clone();
            inner.block.spec = spec;
            TxState {
                tx: Arc::new(inner),
                sender: None,
                touched_2d_nonce: false,
                created_slots,
                created_contracts,
            }
        };

        assert_eq!(
            fired_state(&state(TempoHardfork::T4, 249_999, 1, 0), TempoHardfork::T4),
            [STATE_CREATION_GAS]
        );
        assert!(
            fired_state(&state(TempoHardfork::T4, 250_000, 1, 0), TempoHardfork::T4).is_empty()
        );
        assert_eq!(
            fired_state(&state(TempoHardfork::T4, 749_999, 1, 1), TempoHardfork::T4),
            [STATE_CREATION_GAS]
        );
        assert!(
            fired_state(&state(TempoHardfork::T4, 750_000, 1, 1), TempoHardfork::T4).is_empty()
        );

        assert_eq!(
            fired_state(&state(TempoHardfork::T7, 4_999, 1, 0), TempoHardfork::T7),
            [STATE_CREATION_GAS]
        );
        assert!(fired_state(&state(TempoHardfork::T7, 5_000, 1, 0), TempoHardfork::T7).is_empty());
        assert_eq!(
            fired_state(&state(TempoHardfork::T7, 504_999, 1, 1), TempoHardfork::T7),
            [STATE_CREATION_GAS]
        );
        assert!(
            fired_state(&state(TempoHardfork::T7, 505_000, 1, 1), TempoHardfork::T7).is_empty()
        );
    }
}
