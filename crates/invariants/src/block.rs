//! A block and its committed transactions, checked once its transactions have run.

use std::{fmt, sync::Arc};

use alloy_consensus::Transaction as _;
use alloy_primitives::Address;
use invariants_core::{check, ensure, ensure_eq};

use crate::{BlockEnv, Check, Checked, TempoEvmKind, TempoHardfork, Tx, TxLane};

pub const GAS_MONOTONIC: &str = "TEMPO-BLOCK-GAS-MONOTONIC";
pub const CUMULATIVE_GAS: &str = "TEMPO-BLOCK-CUMULATIVE-GAS";
pub const NON_SHARED_GAS: &str = "TEMPO-BLOCK-NON-SHARED-GAS";
pub const GENERAL_GAS: &str = "TEMPO-BLOCK-GENERAL-GAS";
pub const LANE_LIMITS: &str = "TEMPO-BLOCK-LANE-LIMITS";
pub const SYSTEM_TX_ORDER: &str = "TEMPO-BLOCK-SYSTEM-TX-ORDER";

pub const CHECKS: &[Check<Block>] = &[
    check! {
        id: GAS_MONOTONIC,
        doc: "A block's receipts never lower its cumulative gas used.",
        over: |block: &Block| 1..block.txs.len(),
        judge: |block, index| {
            let (before, after) = (block.txs[index - 1].cumulative_gas_used, block.txs[*index].cumulative_gas_used);
            ensure!(after >= before, "receipt {index}: cumulative gas {before} -> {after}")
        },
    },
    check! {
        id: CUMULATIVE_GAS,
        doc: "Each committed transaction advances cumulative gas used by its billed gas, system transactions use zero gas, and block cumulative gas never exceeds the block gas limit.",
        covers: ["BGL3", "BGL5", "BGL6"],
        judge: |block: &Block| {
            if block.txs.is_empty() {
                return None;
            }
            let mut expected = 0u128;
            for (index, committed) in block.txs.iter().enumerate() {
                let used = committed.tx.gas.used();
                if committed.tx.is_system_tx() && used != 0 {
                    return ensure!(false, "tx {index}: system transaction used {used} gas");
                }
                expected += u128::from(used);
                if u128::from(committed.cumulative_gas_used) != expected {
                    return ensure!(false, "tx {index}: receipt cumulative gas {} != expected {expected}", committed.cumulative_gas_used);
                }
                if committed.cumulative_gas_used > block.env.gas_limit {
                    return ensure!(false, "tx {index}: cumulative gas {} exceeds block gas limit {}", committed.cumulative_gas_used, block.env.gas_limit);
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
        judge: |block: &Block| {
            let total = block
                .txs
                .iter()
                .filter(|committed| !committed.tx.is_system_tx())
                .map(|committed| u128::from(committed.tx.gas.used()))
                .reduce(|acc, gas| acc + gas)?;
            let Some(cap) = block.env.gas_limit.checked_sub(block.env.shared_gas_limit) else {
                return ensure!(false, "shared gas limit {} exceeds block gas limit {}", block.env.shared_gas_limit, block.env.gas_limit);
            };
            ensure!(total <= u128::from(cap), "non-system gas used {total} exceeds non-shared limit {cap} (gas_limit {}, shared {})", block.env.gas_limit, block.env.shared_gas_limit)
        },
    },
    check! {
        id: GENERAL_GAS,
        doc: "General-lane gas used in a block never exceeds the block's general gas limit.",
        tip: "TIP-1010",
        covers: ["BGL1", "BGL2", "BGL5", "BGL6", "BGL8"],
        judge: |block: &Block| {
            match block.env.kind {
                TempoEvmKind::L1 => {}
                TempoEvmKind::Zone => return None,
            }
            let mut general = None::<u128>;
            for committed in &block.txs {
                match committed.tx.lane() {
                    TxLane::System => continue,
                    TxLane::Payment => {
                        general.get_or_insert(0);
                    }
                    TxLane::General => {
                        *general.get_or_insert(0) += u128::from(committed.tx.gas.used());
                    }
                }
            }
            let general = general?;
            ensure!(general <= u128::from(block.env.general_gas_limit), "general-lane gas used {general} exceeds general gas limit {}", block.env.general_gas_limit)
        },
    },
    check! {
        id: LANE_LIMITS,
        doc: "A block's shared and general gas limits are the ones its hardfork derives from its block gas limit. On Tempo L1 the shared limit is a tenth of the block gas limit before T4 and zero from T4, and the general limit is half the non-shared gas before T1 and fixed from T1; a zone has no lanes, so both are zero. A chain whose genesis overrides the general gas limit is not modelled. The block gas limit and base fee are block inputs and are not pinned.",
        tip: "TIP-1010",
        covers: ["TEMPO-BLOCK2", "TEMPO-BLOCK10"],
        judge: |block: &Block| {
            let env = &block.env;
            let expected = match env.kind {
                TempoEvmKind::L1 => {
                    let shared = env.spec.shared_gas_limit(env.gas_limit);
                    (shared, env.spec.general_gas_limit().unwrap_or((env.gas_limit - shared) / 2))
                }
                TempoEvmKind::Zone => (0, 0),
            };
            ensure_eq!((env.shared_gas_limit, env.general_gas_limit), expected, "(shared, general) gas limits for block gas limit {} on {}", env.gas_limit, env.spec)
        },
    },
    check! {
        id: SYSTEM_TX_ORDER,
        doc: "No non-system transaction follows an end-of-block subblocks system transaction, at most one appears per block, and none appears from T4.",
        covers: ["BGL7"],
        judge: |block: &Block| {
            if block.txs.is_empty() {
                return None;
            }
            let mut seen_subblocks_system = false;
            for (index, committed) in block.txs.iter().enumerate() {
                if committed.tx.is_system_tx() && committed.tx.to() == Some(Address::ZERO) {
                    if block.env.spec.is_t4() {
                        return ensure!(false, "tx {index}: subblocks system transaction present on {}", block.env.spec);
                    }
                    if seen_subblocks_system {
                        return ensure!(false, "tx {index}: duplicate subblocks system transaction");
                    }
                    seen_subblocks_system = true;
                } else if !committed.tx.is_system_tx() && seen_subblocks_system {
                    return ensure!(false, "tx {index}: non-system transaction after subblocks system transaction");
                }
            }
            ensure!(true, "")
        },
    },
];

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
pub(crate) mod tests {
    use alloy_consensus::{Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{B256, TxKind};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_hardfork::constants::gas::TEMPO_T1_GENERAL_GAS_LIMIT;
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
    };

    use super::*;
    use crate::{
        TxGas, TxOutcome,
        tx::tests::{legacy_tx, tx},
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

    fn payment_tx(env: BlockEnv, gas: u64) -> Arc<Tx> {
        Arc::new(legacy_tx(
            env,
            TxLegacy {
                gas_limit: gas,
                to: TxKind::Call(PATH_USD_ADDRESS),
                ..Default::default()
            },
            gas,
        ))
    }

    pub(crate) fn system_tx(spec: TempoHardfork) -> Arc<Tx> {
        let signed = Signed::new_unchecked(
            TxLegacy {
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            },
            TEMPO_SYSTEM_TX_SIGNATURE,
            B256::ZERO,
        );
        Arc::new(Tx {
            tx: Recovered::new_unchecked(TempoTxEnvelope::Legacy(signed), TEMPO_SYSTEM_TX_SENDER),
            fee_payer: TEMPO_SYSTEM_TX_SENDER,
            block: block_env(spec, 60_000_000, 30_000_000, 0),
            gas: TxGas::default(),
            outcome: TxOutcome::Success,
            authority: Default::default(),
            writes: None,
        })
    }

    fn fired(env: BlockEnv, txs: impl IntoIterator<Item = (Arc<Tx>, u64)>) -> Vec<String> {
        let txs = txs
            .into_iter()
            .map(|(tx, cumulative_gas_used)| CommittedTx {
                tx,
                cumulative_gas_used,
            })
            .collect();
        Block { env, txs }
            .check()
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn cumulative_gas_never_falls_and_matches_billed_sum() {
        let env = block_env(TempoHardfork::T4, 60_000_000, 30_000_000, 0);
        let t = tx(21_000, 21_000);
        assert!(
            fired(
                env,
                [(Arc::clone(&t), 21_000), (tx(50_000, 29_000), 50_000)]
            )
            .is_empty()
        );
        assert_eq!(
            fired(env, [(Arc::clone(&t), 21_000), (t, 20_999)]),
            [GAS_MONOTONIC, CUMULATIVE_GAS]
        );
    }

    #[test]
    fn lane_and_non_shared_gas_limits() {
        let env = block_env(TempoHardfork::T3, 60_000_000, 30_000_000, 6_000_000);
        let pay = payment_tx(env, 25_000_000);
        assert!(fired(env, [(Arc::clone(&pay), 25_000_000), (pay, 50_000_000)]).is_empty());

        let mut reverted = (*tx(20_000_000, 20_000_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        let reverted = Arc::new(reverted);
        assert_eq!(
            fired(
                env,
                [(Arc::clone(&reverted), 20_000_000), (reverted, 40_000_000)]
            ),
            [GENERAL_GAS]
        );

        let over = payment_tx(env, 28_000_000);
        assert_eq!(
            fired(env, [(Arc::clone(&over), 28_000_000), (over, 56_000_000)]),
            [NON_SHARED_GAS]
        );

        let bad_shared = block_env(TempoHardfork::T4, 10_000_000, 10_000_000, 20_000_000);
        assert_eq!(
            fired(bad_shared, [(tx(21_000, 21_000), 21_000)]),
            [NON_SHARED_GAS, LANE_LIMITS]
        );

        let zero_gen = block_env(TempoHardfork::T4, 60_000_000, 0, 0);
        assert_eq!(
            fired(zero_gen, [(tx(21_000, 21_000), 21_000)]),
            [GENERAL_GAS, LANE_LIMITS]
        );
        assert_eq!(
            fired(zero_gen, [(payment_tx(zero_gen, 25_000_000), 25_000_000)]),
            [LANE_LIMITS]
        );

        let zone = BlockEnv {
            kind: TempoEvmKind::Zone,
            ..zero_gen
        };
        assert!(fired(zone, [(tx(21_000, 21_000), 21_000)]).is_empty());
    }

    #[test]
    fn lane_limits_follow_the_hardfork() {
        let gas_limit = 500_000_000;
        for (spec, shared, general) in [
            (
                TempoHardfork::T0,
                gas_limit / 10,
                (gas_limit - gas_limit / 10) / 2,
            ),
            (
                TempoHardfork::T1,
                gas_limit / 10,
                TEMPO_T1_GENERAL_GAS_LIMIT,
            ),
            (TempoHardfork::T4, 0, TEMPO_T1_GENERAL_GAS_LIMIT),
        ] {
            let env = block_env(spec, gas_limit, general, shared);
            assert!(fired(env, []).is_empty(), "{spec}");
            for wrong in [
                BlockEnv {
                    shared_gas_limit: shared + 1,
                    ..env
                },
                BlockEnv {
                    general_gas_limit: general + 1,
                    ..env
                },
            ] {
                assert_eq!(fired(wrong, []), [LANE_LIMITS], "{spec}");
            }
        }

        let zone = BlockEnv {
            kind: TempoEvmKind::Zone,
            ..block_env(TempoHardfork::T4, gas_limit, 0, 0)
        };
        assert!(fired(zone, []).is_empty());
        assert_eq!(
            fired(
                BlockEnv {
                    general_gas_limit: TEMPO_T1_GENERAL_GAS_LIMIT,
                    ..zone
                },
                []
            ),
            [LANE_LIMITS]
        );
    }

    #[test]
    fn subblocks_system_tx_order_and_fork_gate() {
        let t3 = block_env(TempoHardfork::T3, 60_000_000, 30_000_000, 6_000_000);
        let t = tx(21_000, 21_000);
        let sys3 = system_tx(TempoHardfork::T3);
        assert!(fired(t3, [(Arc::clone(&t), 21_000), (Arc::clone(&sys3), 21_000)]).is_empty());
        assert_eq!(fired(t3, [(sys3, 0), (t, 21_000)]), [SYSTEM_TX_ORDER]);

        let t4 = block_env(TempoHardfork::T4, 60_000_000, 30_000_000, 0);
        assert_eq!(
            fired(t4, [(system_tx(TempoHardfork::T4), 0)]),
            [SYSTEM_TX_ORDER]
        );
    }
}
