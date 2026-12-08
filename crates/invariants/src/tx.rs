//! A transaction, checked once it has run.

use std::{fmt, sync::Arc};

use alloy_consensus::Transaction as _;
use alloy_primitives::KECCAK256_EMPTY;
use invariants_core::{check, ensure, ensure_le};
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{TEMPO_EXPIRING_NONCE_KEY, calc_gas_balance_spending},
};

use crate::{
    AccountState, Change, Check, Checked, TempoHardfork, Tx,
    model::{Reader, Scope},
};

/// EIP-3860 maximum initcode length in bytes (2 * MAX_CODE_SIZE).
const MAX_INITCODE_SIZE: usize = 49_152;

pub const GAS_LIMIT: &str = "TEMPO-TX-GAS-LIMIT";
pub const GAS_BOUNDS: &str = "TEMPO-TX-GAS-BOUNDS";
pub const GAS_PRICE: &str = "TEMPO-TX-GAS-PRICE";
pub const ZERO_VALUE: &str = "TEMPO-TX-ZERO-VALUE";
pub const CHAIN_ID: &str = "TEMPO-TX-CHAIN-ID";
pub const AA_CALLS: &str = "TEMPO-TX-AA-CALLS";
pub const TIME_WINDOW: &str = "TEMPO-TX-TIME-WINDOW";
pub const FEE_PAYER: &str = "TEMPO-TX-FEE-PAYER";
pub const PROTOCOL_NONCE: &str = "TEMPO-TX-PROTOCOL-NONCE";

pub const CHECKS: &[Check<Tx>] = &[
    check! {
        id: GAS_LIMIT,
        doc: "A transaction never spends more gas than its gas limit.",
        judge: |tx: &Tx| ensure_le!(tx.gas.spent, tx.gas_limit()),
    },
    check! {
        id: GAS_BOUNDS,
        doc: "Every non-system transaction stays within the hardfork per-transaction and block gas caps, charges at least the calldata floor, and respects the fork's refund cap.",
        tip: "TIP-1000",
        covers: [
            "BGL4",
            "GP9",
            "GP11",
            "GP12",
            "GP13",
            "TEMPO-GAS1",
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
            if tx.gas.floor > gas_limit {
                return ensure!(
                    false,
                    "calldata floor {} exceeds gas limit {gas_limit}",
                    tx.gas.floor
                );
            }
            let used = tx.gas.used();
            if used < tx.gas.floor {
                return ensure!(false, "gas used {used} below calldata floor {}", tx.gas.floor);
            }
            let max_refund = if tx.block.spec.is_t7() {
                tx.gas.spent
            } else {
                tx.gas.spent / 5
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
        doc: "Every Tempo AA transaction executes inside its valid_after and valid_before bounds, and from T1 expiring-nonce transactions have nonce zero and valid_before within the fork's expiry window.",
        covers: [
            "TEMPO-VAL1",
            "TEMPO-VAL2",
            "TEMPO-VAL3",
            "TEMPO-VAL4",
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
                if inner.nonce != 0 {
                    return ensure!(
                        false,
                        "expiring-nonce tx has non-zero nonce {}",
                        inner.nonce
                    );
                }
                let Some(before) = inner.valid_before else {
                    return ensure!(false, "expiring-nonce tx missing valid_before");
                };
                let max_before = now.saturating_add(tx.block.spec.expiring_nonce_max_expiry_secs());
                if before.get() > max_before {
                    return ensure!(
                        false,
                        "expiring-nonce valid_before {} exceeds max {max_before} at timestamp {now}",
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
        covers: ["TEMPO-FEE1", "TEMPO-FEE2"],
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

impl Checked<TempoHardfork> for Tx {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// Sender account transition observed around a committed non-system transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxState {
    pub tx: Arc<Tx>,
    pub sender: Change<AccountState>,
}

impl fmt::Display for TxState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tx)
    }
}

pub const STATE_CHECKS: &[Check<TxState>] = &[check! {
    id: PROTOCOL_NONCE,
    doc: "A protocol-nonce transaction matches the sender's pre-transaction nonce and advances it by at least one, while a 2D-nonce or expiring-nonce transaction without CREATE, code, or an authorization list leaves the sender's protocol nonce unchanged.",
    covers: ["TEMPO-NONCE1", "TEMPO-NONCE2", "TEMPO-TX3", "TEMPO-TX4"],
    judge: |s: &TxState| {
        let non_protocol = match s.tx.inner() {
            TempoTxEnvelope::AA(aa) => !aa.tx().nonce_key.is_zero(),
            _ => false,
        };
        if !non_protocol {
            if s.sender.before.nonce != s.tx.nonce() {
                return ensure!(
                    false,
                    "sender {} pre-tx nonce {} != tx nonce {}",
                    s.tx.signer(),
                    s.sender.before.nonce,
                    s.tx.nonce()
                );
            }
            return ensure!(
                s.sender.after.nonce > s.sender.before.nonce,
                "sender {} protocol nonce did not advance from {}",
                s.tx.signer(),
                s.sender.before.nonce
            );
        }
        let TempoTxEnvelope::AA(aa) = s.tx.inner() else {
            return None;
        };
        let has_create = aa.tx().calls.first().is_some_and(|c| c.to.is_create());
        if has_create
            || !aa.tx().tempo_authorization_list.is_empty()
            || s.sender.before.code_hash != KECCAK256_EMPTY
        {
            return None;
        }
        ensure!(
            s.sender.after.nonce == s.sender.before.nonce,
            "non-protocol nonce key {} changed sender {} protocol nonce {} -> {}",
            aa.tx().nonce_key,
            s.tx.signer(),
            s.sender.before.nonce,
            s.sender.after.nonce
        )
    },
}];

/// Checks transaction invariants that need pre/post account state alongside [`Tx`].
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(tx) = scope.diff.and_then(|diff| diff.ran.tx()) else {
        return;
    };
    if tx.is_system_tx() {
        return;
    }
    let Some(sender) = reader.account(tx.signer()) else {
        return;
    };
    let state = TxState {
        tx: Arc::clone(tx),
        sender,
    };
    reader.run(STATE_CHECKS, &state);
}

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroU64;

    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address};
    use tempo_primitives::{
        AASigned, TempoSignature, TempoTransaction,
        transaction::{Call, KeychainSignature, PrimitiveSignature},
    };

    use super::*;
    use crate::{BlockEnv, TxGas, TxOutcome};

    const SENDER: Address = address!("1111111111111111111111111111111111111111");
    const SPONSOR: Address = address!("2222222222222222222222222222222222222222");

    /// A successful legacy transaction with `gas_limit` that spent `gas_spent`.
    pub(crate) fn tx(gas_limit: u64, gas_spent: u64) -> Arc<Tx> {
        let signed = Signed::new_unchecked(
            TxLegacy {
                gas_limit,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            },
            Signature::test_signature(),
            B256::ZERO,
        );
        Arc::new(Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), SENDER),
            fee_payer: SENDER,
            block: BlockEnv {
                spec: TempoHardfork::T4,
                gas_limit: gas_limit.max(30_000_000),
                ..Default::default()
            },
            gas: TxGas {
                spent: gas_spent,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        })
    }

    /// A successful payment-lane transaction calling a TIP-20 `token`.
    pub(crate) fn payment_tx(
        block: BlockEnv,
        token: Address,
        gas_limit: u64,
        gas_spent: u64,
    ) -> Arc<Tx> {
        let signed = Signed::new_unchecked(
            TxLegacy {
                gas_limit,
                to: TxKind::Call(token),
                ..Default::default()
            },
            Signature::test_signature(),
            B256::ZERO,
        );
        Arc::new(Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), SENDER),
            fee_payer: SENDER,
            block,
            gas: TxGas {
                spent: gas_spent,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        })
    }

    fn aa_tx(
        block: BlockEnv,
        inner: TempoTransaction,
        sig: TempoSignature,
        fee_payer: Address,
    ) -> Tx {
        let gas_limit = inner.gas_limit;
        Tx {
            tx: Recovered::new_unchecked(
                TempoTxEnvelope::AA(AASigned::new_unhashed(inner, sig)),
                SENDER,
            ),
            fee_payer,
            block,
            gas: TxGas {
                spent: 21_000.min(gas_limit),
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        }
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

        // Over T1A 30M cap breaks GAS_BOUNDS.
        let mut over_cap = (*tx(30_000_001, 21_000)).clone();
        over_cap.block.gas_limit = 60_000_000;
        assert_eq!(fired(&over_cap), [GAS_BOUNDS]);

        // Refund over 20% breaks pre-T7 but holds on T7.
        let mut refund = (*tx(100_000, 100_000)).clone();
        refund.gas.refunded = 25_000;
        refund.block.spec = TempoHardfork::T6;
        assert_eq!(fired(&refund), [GAS_BOUNDS]);
        refund.block.spec = TempoHardfork::T7;
        assert!(fired(&refund).is_empty());
    }

    #[test]
    fn gas_price_value_and_chain_id_checks() {
        let mut t = (*tx(50_000, 21_000)).clone();
        t.block.basefee = 20_000_000_000;
        assert_eq!(fired(&t), [GAS_PRICE]);

        let signed = Signed::new_unchecked(
            TxLegacy {
                chain_id: Some(99),
                gas_limit: 50_000,
                to: TxKind::Call(Address::ZERO),
                value: U256::from(1),
                ..Default::default()
            },
            Signature::test_signature(),
            B256::ZERO,
        );
        let bad = Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), SENDER),
            fee_payer: SENDER,
            block: BlockEnv {
                spec: TempoHardfork::T4,
                chain_id: 1,
                gas_limit: 30_000_000,
                ..Default::default()
            },
            gas: TxGas {
                spent: 21_000,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        };
        assert_eq!(fired(&bad), [ZERO_VALUE, CHAIN_ID]);
    }

    #[test]
    fn aa_calls_time_window_and_fee_payer_checks() {
        let block = BlockEnv {
            spec: TempoHardfork::T4,
            chain_id: 1,
            timestamp: 100,
            gas_limit: 30_000_000,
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

        // Self-sponsored on T2+ breaks FEE_PAYER, CREATE at index 1 breaks AA_CALLS,
        // and valid_before == timestamp breaks TIME_WINDOW.
        let broken = aa_tx(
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
        assert_eq!(fired(&broken), [AA_CALLS, TIME_WINDOW, FEE_PAYER]);

        // Access-key CREATE breaks AA_CALLS on T3+.
        let keychain_sig = TempoSignature::Keychain(KeychainSignature::new(
            SENDER,
            PrimitiveSignature::Secp256k1(Signature::test_signature()),
        ));
        let kc_create = aa_tx(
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
        assert_eq!(fired(&kc_create), [AA_CALLS]);
    }

    #[test]
    fn protocol_nonce_check_distinguishes_protocol_and_2d_nonces() {
        let base = TxState {
            tx: tx(21_000, 21_000),
            sender: Change {
                before: AccountState {
                    nonce: 0,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 1,
                    ..AccountState::EMPTY
                },
            },
        };
        assert!(fired_state(&base, TempoHardfork::T4).is_empty());

        let stuck = TxState {
            sender: Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            },
            ..base
        };
        assert_eq!(fired_state(&stuck, TempoHardfork::T4), [PROTOCOL_NONCE]);

        let block = BlockEnv {
            spec: TempoHardfork::T4,
            chain_id: 1,
            gas_limit: 30_000_000,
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
            sig,
            SENDER,
        ));
        let unchanged = TxState {
            tx: Arc::clone(&tx_2d),
            sender: Change {
                before: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
            },
        };
        assert!(fired_state(&unchanged, TempoHardfork::T4).is_empty());

        let mutated = TxState {
            tx: tx_2d,
            sender: Change {
                before: AccountState {
                    nonce: 7,
                    ..AccountState::EMPTY
                },
                after: AccountState {
                    nonce: 8,
                    ..AccountState::EMPTY
                },
            },
        };
        assert_eq!(fired_state(&mutated, TempoHardfork::T4), [PROTOCOL_NONCE]);
    }
}
