//! A block and its committed transactions, checked once its transactions have run.

use std::sync::Arc;

use invariants_core::{check, ensure};

use crate::{BlockEnv, Check, Checked, TempoHardfork, Tx};

pub const GAS_MONOTONIC: &str = "TEMPO-BLOCK-GAS-MONOTONIC";

/// One committed transaction in a block alongside its receipt's cumulative gas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedTx {
    /// Executed transaction.
    pub tx: Arc<Tx>,
    /// Cumulative gas used recorded on this transaction's receipt.
    pub cumulative_gas_used: u64,
}

/// A block's execution environment and committed transactions, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Pre-execution block context.
    pub env: BlockEnv,
    /// Committed transactions in block order.
    pub txs: Vec<CommittedTx>,
}

pub const CHECKS: &[Check<Block>] = &[check! {
    id: GAS_MONOTONIC,
    doc: "A block's receipts never lower its cumulative gas used.",
    over: |b: &Block| 1..b.txs.len(),
    judge: |b, index| {
        let (before, after) = (
            b.txs[index - 1].cumulative_gas_used,
            b.txs[*index].cumulative_gas_used,
        );
        ensure!(after >= before, "receipt {index}: cumulative gas {before} -> {after}")
    },
}];

impl Checked<TempoHardfork> for Block {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::tests::tx;

    #[test]
    fn cumulative_gas_never_falls() {
        let fired = |gas: Vec<u64>| {
            Block {
                env: BlockEnv::default(),
                txs: gas
                    .into_iter()
                    .map(|cumulative_gas_used| CommittedTx {
                        tx: tx(21_000, 21_000),
                        cumulative_gas_used,
                    })
                    .collect(),
            }
            .check()
            .len()
        };
        assert_eq!(fired(vec![21_000, 21_000, 50_000]), 0);
        assert_eq!(fired(vec![21_000, 20_999]), 1);
    }
}
