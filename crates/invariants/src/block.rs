//! A block and its committed transactions, checked once its transactions have run.

use std::{fmt, sync::Arc};

use alloy_consensus::Transaction as _;
use alloy_primitives::Address;
use invariants_core::{check, ensure};

use crate::{BlockEnv, Check, Checked, TempoHardfork, Tx, TxLane};

pub const GAS_MONOTONIC: &str = "TEMPO-BLOCK-GAS-MONOTONIC";
pub const CUMULATIVE_GAS: &str = "TEMPO-BLOCK-CUMULATIVE-GAS";
pub const NON_SHARED_GAS: &str = "TEMPO-BLOCK-NON-SHARED-GAS";
pub const GENERAL_GAS: &str = "TEMPO-BLOCK-GENERAL-GAS";
pub const SYSTEM_TX_ORDER: &str = "TEMPO-BLOCK-SYSTEM-TX-ORDER";

/// A block's execution environment and committed transactions, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub env: BlockEnv,
    pub txs: Vec<CommittedTx>,
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block {}", self.env.number)
    }
}

pub const CHECKS: &[Check<Block>] = &[
    check! {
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
    },
    check! {
        id: CUMULATIVE_GAS,
        doc: "Each committed transaction advances cumulative gas used by its billed gas, system transactions use zero gas, and block cumulative gas never exceeds the block gas limit.",
        covers: ["BGL3", "BGL5", "BGL6"],
        judge: |b: &Block| {
            if b.txs.is_empty() {
                return None;
            }
            let mut expected = 0u64;
            for (index, committed) in b.txs.iter().enumerate() {
                let used = committed.tx.gas.used();
                if committed.tx.is_system_tx() && used != 0 {
                    return ensure!(false, "tx {index}: system transaction used {used} gas");
                }
                let Some(next) = expected.checked_add(used) else {
                    return ensure!(false, "tx {index}: cumulative gas overflow ({expected} + {used})");
                };
                expected = next;
                if committed.cumulative_gas_used != expected {
                    return ensure!(
                        false,
                        "tx {index}: receipt cumulative gas {} != expected {expected}",
                        committed.cumulative_gas_used
                    );
                }
                if committed.cumulative_gas_used > b.env.gas_limit {
                    return ensure!(
                        false,
                        "tx {index}: cumulative gas {} exceeds block gas limit {}",
                        committed.cumulative_gas_used,
                        b.env.gas_limit
                    );
                }
            }
            ensure!(true, "")
        },
    },
    check! {
        id: NON_SHARED_GAS,
        doc: "Total non-system gas used in a block never exceeds the block gas limit minus its shared gas limit.",
        tip: "TIP-1010",
        covers: ["BGL2", "BGL3", "BGL5", "BGL6"],
        judge: |b: &Block| {
            if b.txs.iter().all(|c| c.tx.is_system_tx()) {
                return None;
            }
            let mut total = 0u64;
            for (index, committed) in b.txs.iter().enumerate() {
                if committed.tx.is_system_tx() {
                    continue;
                }
                let used = committed.tx.gas.used();
                let Some(next) = total.checked_add(used) else {
                    return ensure!(false, "tx {index}: non-system gas overflow");
                };
                total = next;
            }
            let cap = b.env.gas_limit.saturating_sub(b.env.shared_gas_limit);
            ensure!(
                total <= cap,
                "non-system gas used {total} exceeds non-shared limit {cap} (gas_limit {}, shared {})",
                b.env.gas_limit,
                b.env.shared_gas_limit
            )
        },
    },
    check! {
        id: GENERAL_GAS,
        doc: "General-lane gas used in a block never exceeds the block's general gas limit.",
        tip: "TIP-1010",
        covers: ["BGL1", "BGL2", "BGL5", "BGL6", "BGL8"],
        judge: |b: &Block| {
            // Chains without a separate general lane (such as zones) set general_gas_limit to 0.
            if b.env.general_gas_limit == 0 || b.txs.iter().all(|c| c.tx.is_system_tx()) {
                return None;
            }
            let mut general = 0u64;
            for (index, committed) in b.txs.iter().enumerate() {
                if committed.tx.lane() != TxLane::General {
                    continue;
                }
                let used = committed.tx.gas.used();
                let Some(next) = general.checked_add(used) else {
                    return ensure!(false, "tx {index}: general gas overflow");
                };
                general = next;
            }
            ensure!(
                general <= b.env.general_gas_limit,
                "general-lane gas used {general} exceeds general gas limit {}",
                b.env.general_gas_limit
            )
        },
    },
    check! {
        id: SYSTEM_TX_ORDER,
        doc: "No non-system transaction follows an end-of-block subblocks system transaction, at most one appears per block, and none appears from T4.",
        covers: ["BGL7"],
        judge: |b: &Block| {
            if b.txs.is_empty() {
                return None;
            }
            let mut seen_subblocks_system = false;
            for (index, committed) in b.txs.iter().enumerate() {
                let is_subblocks_system =
                    committed.tx.is_system_tx() && committed.tx.to() == Some(Address::ZERO);
                if is_subblocks_system {
                    if b.env.spec.is_t4() {
                        return ensure!(
                            false,
                            "tx {index}: subblocks system transaction present on {}",
                            b.env.spec
                        );
                    }
                    if seen_subblocks_system {
                        return ensure!(
                            false,
                            "tx {index}: duplicate subblocks system transaction"
                        );
                    }
                    seen_subblocks_system = true;
                } else if !committed.tx.is_system_tx() && seen_subblocks_system {
                    return ensure!(
                        false,
                        "tx {index}: non-system transaction after subblocks system transaction"
                    );
                }
            }
            ensure!(true, "")
        },
    },
];

impl Checked<TempoHardfork> for Block {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// One committed transaction in a block alongside its receipt's cumulative gas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedTx {
    pub tx: Arc<Tx>,
    pub cumulative_gas_used: u64,
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{B256, TxKind};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
    };

    use super::*;
    use crate::{
        TxGas, TxOutcome,
        tx::tests::{payment_tx, tx},
    };

    fn block_env(spec: TempoHardfork, gas_limit: u64, general: u64, shared: u64) -> BlockEnv {
        BlockEnv {
            spec,
            gas_limit,
            general_gas_limit: general,
            shared_gas_limit: shared,
            ..Default::default()
        }
    }

    fn system_tx(spec: TempoHardfork, to: Address, spent: u64) -> Arc<Tx> {
        let signed = Signed::new_unchecked(
            TxLegacy {
                to: TxKind::Call(to),
                ..Default::default()
            },
            TEMPO_SYSTEM_TX_SIGNATURE,
            B256::ZERO,
        );
        Arc::new(Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), TEMPO_SYSTEM_TX_SENDER),
            fee_payer: TEMPO_SYSTEM_TX_SENDER,
            block: block_env(spec, 60_000_000, 30_000_000, 0),
            gas: TxGas {
                spent,
                ..Default::default()
            },
            outcome: TxOutcome::Success,
            authority: Default::default(),
        })
    }

    fn fired(block: Block) -> Vec<String> {
        block
            .check()
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn cumulative_gas_never_falls_and_matches_billed_sum() {
        let env = block_env(TempoHardfork::T4, 60_000_000, 30_000_000, 0);
        assert!(
            fired(Block {
                env,
                txs: vec![
                    CommittedTx {
                        tx: tx(21_000, 21_000),
                        cumulative_gas_used: 21_000,
                    },
                    CommittedTx {
                        tx: tx(50_000, 29_000),
                        cumulative_gas_used: 50_000,
                    },
                ],
            })
            .is_empty()
        );

        let broken = fired(Block {
            env,
            txs: vec![
                CommittedTx {
                    tx: tx(21_000, 21_000),
                    cumulative_gas_used: 21_000,
                },
                CommittedTx {
                    tx: tx(21_000, 21_000),
                    cumulative_gas_used: 20_999,
                },
            ],
        });
        assert_eq!(broken, [GAS_MONOTONIC, CUMULATIVE_GAS]);
    }

    #[test]
    fn lane_and_non_shared_limits_enforce_bgl_rules() {
        let env = block_env(TempoHardfork::T4, 60_000_000, 30_000_000, 6_000_000);
        // Payment txs can exceed general_gas_limit while staying under non-shared limit (54M).
        let pay = payment_tx(env, PATH_USD_ADDRESS, 25_000_000, 25_000_000);
        assert!(
            fired(Block {
                env,
                txs: vec![
                    CommittedTx {
                        tx: Arc::clone(&pay),
                        cumulative_gas_used: 25_000_000,
                    },
                    CommittedTx {
                        tx: Arc::clone(&pay),
                        cumulative_gas_used: 50_000_000,
                    },
                ],
            })
            .is_empty()
        );

        // General txs exceeding general_gas_limit (30M) fail GENERAL_GAS even when reverted.
        let mut gen_tx = (*tx(20_000_000, 20_000_000)).clone();
        gen_tx.outcome = TxOutcome::Revert;
        let gen_tx = Arc::new(gen_tx);
        assert_eq!(
            fired(Block {
                env,
                txs: vec![
                    CommittedTx {
                        tx: Arc::clone(&gen_tx),
                        cumulative_gas_used: 20_000_000,
                    },
                    CommittedTx {
                        tx: Arc::clone(&gen_tx),
                        cumulative_gas_used: 40_000_000,
                    },
                ],
            }),
            [GENERAL_GAS]
        );

        // Total non-system gas exceeding non-shared limit (54M) fails NON_SHARED_GAS.
        let pay_big = payment_tx(env, PATH_USD_ADDRESS, 28_000_000, 28_000_000);
        assert_eq!(
            fired(Block {
                env,
                txs: vec![
                    CommittedTx {
                        tx: Arc::clone(&pay_big),
                        cumulative_gas_used: 28_000_000,
                    },
                    CommittedTx {
                        tx: Arc::clone(&pay_big),
                        cumulative_gas_used: 56_000_000,
                    },
                ],
            }),
            [NON_SHARED_GAS]
        );
    }

    #[test]
    fn subblocks_system_tx_order_and_fork_gate() {
        let t3 = block_env(TempoHardfork::T3, 60_000_000, 30_000_000, 6_000_000);
        // Valid on T3: regular tx followed by end-of-block subblocks system tx.
        assert!(
            fired(Block {
                env: t3,
                txs: vec![
                    CommittedTx {
                        tx: tx(21_000, 21_000),
                        cumulative_gas_used: 21_000,
                    },
                    CommittedTx {
                        tx: system_tx(TempoHardfork::T3, Address::ZERO, 0),
                        cumulative_gas_used: 21_000,
                    },
                ],
            })
            .is_empty()
        );

        // Invalid on T3: regular tx after subblocks system tx.
        assert_eq!(
            fired(Block {
                env: t3,
                txs: vec![
                    CommittedTx {
                        tx: system_tx(TempoHardfork::T3, Address::ZERO, 0),
                        cumulative_gas_used: 0,
                    },
                    CommittedTx {
                        tx: tx(21_000, 21_000),
                        cumulative_gas_used: 21_000,
                    },
                ],
            }),
            [SYSTEM_TX_ORDER]
        );

        // Invalid on T4: subblocks system tx is retired from T4.
        let t4 = block_env(TempoHardfork::T4, 60_000_000, 30_000_000, 0);
        assert_eq!(
            fired(Block {
                env: t4,
                txs: vec![CommittedTx {
                    tx: system_tx(TempoHardfork::T4, Address::ZERO, 0),
                    cumulative_gas_used: 0,
                }],
            }),
            [SYSTEM_TX_ORDER]
        );
    }
}
