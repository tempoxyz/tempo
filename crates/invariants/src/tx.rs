//! A transaction, checked once it has run.

use invariants_core::{check, ensure_le};

use crate::{Check, Checked, TempoHardfork, Tx};

pub const GAS_LIMIT: &str = "TEMPO-TX-GAS-LIMIT";

pub const CHECKS: &[Check<Tx>] = &[check! {
    id: GAS_LIMIT,
    doc: "A transaction never spends more gas than its gas limit.",
    judge: |tx: &Tx| ensure_le!(tx.gas.spent, tx.gas_limit()),
}];

impl Checked<TempoHardfork> for Tx {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Signature, TxKind};
    use tempo_primitives::TempoTxEnvelope;

    use super::*;
    use crate::{BlockEnv, TxGas, TxLane, TxOutcome};

    /// A successful transaction with `gas_limit` that spent `gas_spent`.
    pub(crate) fn tx(gas_limit: u64, gas_spent: u64) -> Arc<Tx> {
        let legacy = TxLegacy {
            gas_limit,
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        let signed = Signed::new_unchecked(legacy, Signature::test_signature(), B256::ZERO);
        Arc::new(Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), Address::ZERO),
            fee_payer: Address::ZERO,
            block: BlockEnv::default(),
            gas: TxGas {
                spent: gas_spent,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        })
    }

    #[test]
    fn a_tx_spends_at_most_its_gas_limit() {
        assert!(tx(21_000, 21_000).check().is_empty());
        assert_eq!(
            tx(21_000, 21_001)
                .check()
                .into_iter()
                .map(|v| v.id)
                .collect::<Vec<_>>(),
            [GAS_LIMIT]
        );
    }

    #[test]
    fn tx_gas_used_applies_refund_and_floor() {
        let gas = TxGas {
            spent: 50_000,
            state_spent: 0,
            refunded: 15_000,
            floor: 25_000,
        };
        assert_eq!(gas.used(), 35_000);
        let floored = TxGas {
            floor: 40_000,
            ..gas
        };
        assert_eq!(floored.used(), 40_000);
    }

    #[test]
    fn tx_lane_classifies_general_legacy_tx() {
        assert_eq!(tx(21_000, 21_000).lane(), TxLane::General);
    }
}
