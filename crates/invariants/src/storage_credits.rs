//! Storage credits invariants (TIP-1060).

use std::{collections::BTreeMap, fmt, sync::Arc};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use invariants_core::{check, ensure};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, NONCE_PRECOMPILE_ADDRESS,
    STORAGE_CREDITS_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
};
use tempo_hardfork::constants::gas::STORAGE_CREDIT_VALUE;
use tempo_precompiles::storage_credits::StorageCredits;
use tempo_primitives::is_tip20_prefix;

use crate::{
    Change, Check, TempoHardfork, Tx,
    model::{Reader, Scope},
    storage::Diff,
};

pub const PRE_T7: &str = "TEMPO-SC-PRE-T7";
pub const RESERVED_BITS: &str = "TEMPO-SC-RESERVED-BITS";
pub const REVERT_ATOMICITY: &str = "TEMPO-SC-REVERT-ATOMICITY";
pub const CONSERVATION: &str = "TEMPO-SC-CONSERVATION";

/// Whether `address` can have storage mutated by protocol hooks that bypass TIP-1060 accounting
/// (fee collection, nonce management, key authorization, commitment registration, or the storage
/// credits precompile itself).
fn is_tip1060_exempt(address: Address) -> bool {
    is_tip20_prefix(address)
        || matches!(
            address,
            STORAGE_CREDITS_ADDRESS
                | TIP_FEE_MANAGER_ADDRESS
                | ACCOUNT_KEYCHAIN_ADDRESS
                | NONCE_PRECOMPILE_ADDRESS
                | CONFIGURABLE_ACCOUNT_ADDRESS
        )
}

/// Checks over a step's raw storage diff for [`STORAGE_CREDITS_ADDRESS`].
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    check! {
        id: PRE_T7,
        doc: "Before T7, no step writes storage in the storage credits precompile.",
        tip: "TIP-1060",
        covers: ["SC2"],
        until: TempoHardfork::T7,
        over: |_diff: &Diff| [STORAGE_CREDITS_ADDRESS],
        judge: |diff, _| {
            let written = diff
                .changes
                .iter()
                .find(|c| c.address == STORAGE_CREDITS_ADDRESS && c.before != c.after);
            ensure!(
                written.is_none(),
                "storage credits slot {:#x} changed before T7",
                written.map_or(U256::ZERO, |c| c.slot)
            )
        },
    },
    check! {
        id: RESERVED_BITS,
        doc: "Every changed storage credit slot is keyed by an address other than the precompile itself and stores a uint64 balance with zero upper 192 bits.",
        tip: "TIP-1060",
        covers: ["SC1"],
        since: TempoHardfork::T7,
        over: |diff: &Diff| {
            (0..diff.changes.len()).filter(|&i| {
                let c = &diff.changes[i];
                c.address == STORAGE_CREDITS_ADDRESS && c.before != c.after
            })
        },
        judge: |diff, index| {
            let change = &diff.changes[*index];
            if !(change.slot >> (Address::len_bytes() * 8)).is_zero() {
                return ensure!(
                    false,
                    "storage credit slot {:#x} has non-zero upper 96 bits",
                    change.slot
                );
            }
            let owner = Address::from_word(B256::from(change.slot));
            if owner == STORAGE_CREDITS_ADDRESS {
                return ensure!(
                    false,
                    "storage credits precompile changed its own balance: {} -> {}",
                    change.before,
                    change.after
                );
            }
            ensure!(
                change.after <= U256::from(u64::MAX),
                "account {owner} credit word {:#x} has non-zero upper 192 bits",
                change.after
            )
        },
    },
    check! {
        id: REVERT_ATOMICITY,
        doc: "A reverted or halted transaction never changes any account's storage credit balance.",
        tip: "TIP-1060",
        covers: ["SC5", "SC8"],
        since: TempoHardfork::T7,
        over: |diff: &Diff| {
            diff.ran
                .tx()
                .is_some_and(|tx| !tx.success())
                .then_some(STORAGE_CREDITS_ADDRESS)
        },
        judge: |diff, _| {
            let written = diff
                .changes
                .iter()
                .find(|c| c.address == STORAGE_CREDITS_ADDRESS && c.before != c.after);
            ensure!(
                written.is_none(),
                "non-successful step changed storage credit slot {:#x}: {} -> {}",
                written.map_or(U256::ZERO, |c| c.slot),
                written.map_or(U256::ZERO, |c| c.before),
                written.map_or(U256::ZERO, |c| c.after)
            )
        },
    },
];

/// One non-exempt account's credit and storage-slot transition in a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountCredits {
    pub owner: Address,
    pub credits: Change<u64>,
    pub created: u64,
    pub cleared: u64,
    /// True when the account had empty code both before and after the transaction (so same-tx
    /// EIP-6780 SELFDESTRUCT could have wiped slots created during execution).
    pub destroyed: bool,
}

/// Credit and slot accounting across non-exempt accounts for one committed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditStep {
    pub tx: Arc<Tx>,
    pub accounts: Vec<AccountCredits>,
}

impl fmt::Display for CreditStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tx)
    }
}

pub const CHECKS: &[Check<CreditStep>] = &[check! {
    id: CONSERVATION,
    doc: "For non-exempt accounts across a transaction, net credit consumption never exceeds net slots created, net cleared slots mint credits unless saturated at u64::MAX, and every credit gained beyond net cleared slots is backed by at least 245,000 net gas.",
    tip: "TIP-1060",
    covers: ["SC3", "SC4", "SC6", "SC7", "SC9", "SC10", "SC11"],
    since: TempoHardfork::T7,
    judge: |step: &CreditStep| {
        if step.accounts.is_empty() {
            return None;
        }
        let mut total_paid = 0u128;
        for a in &step.accounts {
            let delta = i128::from(a.credits.after) - i128::from(a.credits.before);
            let net_slots = i128::from(a.created) - i128::from(a.cleared);
            let paid = delta + net_slots;
            if !a.destroyed {
                if delta < -i128::from(a.created) {
                    return ensure!(
                        false,
                        "account {} consumed {} net credits with only {} net created slots",
                        a.owner,
                        -delta,
                        a.created
                    );
                }
                if a.credits.before < u64::MAX && a.credits.after < u64::MAX && paid < 0 {
                    return ensure!(
                        false,
                        "account {} cleared {} and created {} slots but credit delta was {delta}",
                        a.owner,
                        a.cleared,
                        a.created
                    );
                }
            }
            if paid > 0 {
                total_paid = total_paid.saturating_add(paid as u128);
            }
        }
        if !step.tx.is_system_tx() {
            let required_gas = total_paid.saturating_mul(u128::from(STORAGE_CREDIT_VALUE));
            let net_gas = u128::from(step.tx.gas.used());
            return ensure!(
                required_gas <= net_gas,
                "net paid creations {total_paid} require {required_gas} gas, tx used only {net_gas}"
            );
        }
        ensure!(true, "")
    },
}];

/// Checks TIP-1060 storage-credit conservation across every non-exempt account touched by a step.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if !scope.block.spec.is_t7() {
        return;
    }
    let Some(diff) = scope
        .diff
        .filter(|_| (scope.selected)(&STORAGE_CREDITS_ADDRESS))
    else {
        return;
    };
    let Some(tx) = diff.ran.tx() else {
        return;
    };

    // Collect net created and cleared slot counts per non-exempt account in one pass.
    let mut slot_counts: BTreeMap<Address, (u64, u64)> = BTreeMap::new();
    for change in &diff.changes {
        if is_tip1060_exempt(change.address) {
            continue;
        }
        if change.before.is_zero() && !change.after.is_zero() {
            slot_counts.entry(change.address).or_default().0 += 1;
        } else if !change.before.is_zero() && change.after.is_zero() {
            slot_counts.entry(change.address).or_default().1 += 1;
        }
    }

    let mut credit_changes: BTreeMap<Address, Change<u64>> = diff
        .address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
        .filter(|(owner, change)| !is_tip1060_exempt(*owner) && change.before != change.after)
        .collect();

    // Ordinary (non-precompile) contracts that cleared slots must also be checked even if their
    // credit balance did not change, so missed-mint bugs are caught.
    for (&owner, &(_, cleared)) in &slot_counts {
        if cleared == 0 || credit_changes.contains_key(&owner) || reader.is_precompile(&owner) {
            continue;
        }
        let Some(word) = reader.sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner)) else {
            continue;
        };
        let balance = word.saturating_to::<u64>();
        credit_changes.insert(
            owner,
            Change {
                before: balance,
                after: balance,
            },
        );
    }

    if credit_changes.is_empty() {
        return;
    }

    let accounts = credit_changes
        .into_iter()
        .map(|(owner, credits)| {
            let (created, cleared) = slot_counts.get(&owner).copied().unwrap_or_default();
            let destroyed = reader.account(owner).is_some_and(|a| {
                a.before.code_hash == KECCAK256_EMPTY && a.after.code_hash == KECCAK256_EMPTY
            });
            AccountCredits {
                owner,
                credits,
                created,
                cleared,
                destroyed,
            }
        })
        .collect();

    let step = CreditStep {
        tx: Arc::clone(tx),
        accounts,
    };
    reader.run(CHECKS, &step);
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use invariants_core::{Effects, SlotChange};
    use tempo_precompiles::storage::slot_keys::SlotKeys;

    use super::*;
    use crate::{Ran, TxOutcome, tx::tests::tx};

    const CONTRACT: Address = address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    fn diff_with(ran: Ran, changes: Vec<SlotChange>) -> Diff {
        let effects = Effects {
            ran,
            changes,
            logs: Vec::new(),
            calls: None,
        };
        Diff::new(effects, &SlotKeys::default(), |_| true)
    }

    fn fired_diff(diff: &Diff, spec: TempoHardfork) -> Vec<String> {
        let mut report = crate::Report::default();
        report.run(DIFF_CHECKS, diff, Some(&spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn fired_step(step: &CreditStep, spec: TempoHardfork) -> Vec<String> {
        let mut report = crate::Report::default();
        report.run(CHECKS, step, Some(&spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn fork_gate_reserved_bits_and_revert_atomicity() {
        let slot = StorageCredits::slot(CONTRACT);
        let write = SlotChange {
            address: STORAGE_CREDITS_ADDRESS,
            slot,
            before: U256::ZERO,
            after: U256::from(1),
        };

        // Pre-T7 write breaks PRE_T7.
        let pre = diff_with(Ran::Tx(tx(300_000, 21_000)), vec![write]);
        assert_eq!(fired_diff(&pre, TempoHardfork::T6), [PRE_T7]);
        assert!(fired_diff(&pre, TempoHardfork::T7).is_empty());

        // Non-zero upper 192 bits break RESERVED_BITS on T7.
        let dirty = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot,
                before: U256::ZERO,
                after: (U256::ONE << 64) | U256::ONE,
            }],
        );
        assert_eq!(fired_diff(&dirty, TempoHardfork::T7), [RESERVED_BITS]);

        // Self-balance write breaks RESERVED_BITS.
        let self_write = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot: StorageCredits::slot(STORAGE_CREDITS_ADDRESS),
                before: U256::ZERO,
                after: U256::from(1),
            }],
        );
        assert_eq!(fired_diff(&self_write, TempoHardfork::T7), [RESERVED_BITS]);

        // Reverted tx modifying credits breaks REVERT_ATOMICITY.
        let mut reverted = (*tx(300_000, 21_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        let rev_diff = diff_with(Ran::Tx(Arc::new(reverted)), vec![write]);
        assert_eq!(fired_diff(&rev_diff, TempoHardfork::T7), [REVERT_ATOMICITY]);

        // PreBlock is a successful system step and does not arm REVERT_ATOMICITY.
        let pre_block = diff_with(Ran::PreBlock, vec![write]);
        assert!(fired_diff(&pre_block, TempoHardfork::T7).is_empty());
    }

    #[test]
    fn conservation_checks_mint_consume_churn_and_free_credits() {
        // Mint 2 credits by clearing 2 slots: holds.
        let mint = CreditStep {
            tx: tx(100_000, 30_000),
            accounts: vec![AccountCredits {
                owner: CONTRACT,
                credits: Change {
                    before: 0,
                    after: 2,
                },
                created: 0,
                cleared: 2,
                destroyed: false,
            }],
        };
        assert!(fired_step(&mint, TempoHardfork::T7).is_empty());

        // Preserve-mode 0->X->0 churn mints 1 credit with 0 net cleared, backed by >= 245k gas.
        let churn_ok = CreditStep {
            tx: tx(500_000, 271_000),
            accounts: vec![AccountCredits {
                owner: CONTRACT,
                credits: Change {
                    before: 0,
                    after: 1,
                },
                created: 0,
                cleared: 0,
                destroyed: false,
            }],
        };
        assert!(fired_step(&churn_ok, TempoHardfork::T7).is_empty());

        // Minting 1 free credit without clearing a slot or paying 245k gas breaks CONSERVATION.
        let free_credit = CreditStep {
            tx: tx(100_000, 30_000),
            ..churn_ok
        };
        assert_eq!(fired_step(&free_credit, TempoHardfork::T7), [CONSERVATION]);

        // Clearing a slot without minting a credit (when below u64::MAX) breaks CONSERVATION.
        let missed_mint = CreditStep {
            tx: tx(100_000, 30_000),
            accounts: vec![AccountCredits {
                owner: CONTRACT,
                credits: Change {
                    before: 0,
                    after: 0,
                },
                created: 0,
                cleared: 1,
                destroyed: false,
            }],
        };
        assert_eq!(fired_step(&missed_mint, TempoHardfork::T7), [CONSERVATION]);

        // Over-consuming 2 credits for 1 created slot breaks CONSERVATION.
        let over_consume = CreditStep {
            tx: tx(100_000, 30_000),
            accounts: vec![AccountCredits {
                owner: CONTRACT,
                credits: Change {
                    before: 5,
                    after: 3,
                },
                created: 1,
                cleared: 0,
                destroyed: false,
            }],
        };
        assert_eq!(fired_step(&over_consume, TempoHardfork::T7), [CONSERVATION]);

        // Same-tx EIP-6780 SELFDESTRUCT can consume credits with 0 surviving slots.
        let selfdestruct = CreditStep {
            tx: tx(100_000, 30_000),
            accounts: vec![AccountCredits {
                owner: CONTRACT,
                credits: Change {
                    before: 1,
                    after: 0,
                },
                created: 0,
                cleared: 0,
                destroyed: true,
            }],
        };
        assert!(fired_step(&selfdestruct, TempoHardfork::T7).is_empty());
    }
}
