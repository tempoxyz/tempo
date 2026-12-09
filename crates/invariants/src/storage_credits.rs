//! Storage credits invariants (TIP-1060).

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    sync::Arc,
};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use invariants_core::{SlotChange, check, ensure};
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
    storage::{self, Diff},
};

pub const PRE_T7: &str = "TEMPO-SC-PRE-T7";
pub const RESERVED_BITS: &str = "TEMPO-SC-RESERVED-BITS";
pub const REVERT_ATOMICITY: &str = "TEMPO-SC-REVERT-ATOMICITY";
pub const CONSERVATION: &str = "TEMPO-SC-CONSERVATION";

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
            let Some(change) = first_credit_write(diff) else {
                return ensure!(true, "");
            };
            ensure!(
                false,
                "storage credits slot {:#x} changed before T7",
                change.slot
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
                let change = &diff.changes[i];
                change.address == STORAGE_CREDITS_ADDRESS && change.before != change.after
            })
        },
        judge: |diff, index| {
            let change = &diff.changes[*index];
            if !storage::is_address_slot(change.slot) {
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
            let Some(change) = first_credit_write(diff) else {
                return ensure!(true, "");
            };
            ensure!(
                false,
                "failed transaction changed storage credit slot {:#x}: {} -> {}",
                change.slot,
                change.before,
                change.after
            )
        },
    },
];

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
        for account in &step.accounts {
            let delta = i128::from(account.credits.after) - i128::from(account.credits.before);
            let net_slots = i128::from(account.created) - i128::from(account.cleared);
            let paid = delta + net_slots;
            if !account.destroyed {
                if delta < -i128::from(account.created) {
                    return ensure!(
                        false,
                        "account {} consumed {} net credits with only {} net created slots",
                        account.owner,
                        -delta,
                        account.created
                    );
                }
                if account.credits.before < u64::MAX && account.credits.after < u64::MAX && paid < 0 {
                    return ensure!(
                        false,
                        "account {} cleared {} and created {} slots but credit delta was {delta}",
                        account.owner,
                        account.cleared,
                        account.created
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

/// Credit and slot accounting across non-exempt accounts for one committed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditStep {
    /// Committed transaction whose credit and slot deltas were observed.
    pub tx: Arc<Tx>,
    /// Non-exempt accounts with a credit change or cleared storage slot.
    pub accounts: Vec<AccountCredits>,
}

impl fmt::Display for CreditStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tx)
    }
}

/// One non-exempt account's credit and storage-slot transition in a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountCredits {
    /// Account owning the storage slots and credit balance.
    pub owner: Address,
    /// Credit balance before and after the transaction.
    pub credits: Change<u64>,
    /// Storage slots transitioned from zero to non-zero.
    pub created: u64,
    /// Storage slots transitioned from non-zero to zero.
    pub cleared: u64,
    /// Whether the account had empty code before and after (same-tx EIP-6780 SELFDESTRUCT).
    pub destroyed: bool,
}

#[derive(Default, Clone, Copy)]
struct SlotCounts {
    created: u64,
    cleared: u64,
}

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

    let mut slot_counts: BTreeMap<Address, SlotCounts> = BTreeMap::new();
    for change in &diff.changes {
        if is_tip1060_exempt(change.address) {
            continue;
        }
        if change.before.is_zero() && !change.after.is_zero() {
            slot_counts.entry(change.address).or_default().created += 1;
        } else if !change.before.is_zero() && change.after.is_zero() {
            slot_counts.entry(change.address).or_default().cleared += 1;
        }
    }

    let mut credit_changes: BTreeMap<Address, Change<u64>> = diff
        .address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
        .filter(|(owner, change)| !is_tip1060_exempt(*owner) && change.before != change.after)
        .collect();

    // Include non-precompile contracts that cleared slots without a credit write to catch missed mints.
    for (&owner, counts) in &slot_counts {
        if counts.cleared == 0 || reader.is_precompile(&owner) {
            continue;
        }
        if let Entry::Vacant(vacant) = credit_changes.entry(owner)
            && let Some(word) = reader.sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner))
        {
            let balance = word.saturating_to::<u64>();
            vacant.insert(Change {
                before: balance,
                after: balance,
            });
        }
    }

    if credit_changes.is_empty() {
        return;
    }

    let accounts = credit_changes
        .into_iter()
        .map(|(owner, credits)| {
            let counts = slot_counts.get(&owner).copied().unwrap_or_default();
            let destroyed = reader.account(owner).is_some_and(|account| {
                account.before.code_hash == KECCAK256_EMPTY
                    && account.after.code_hash == KECCAK256_EMPTY
            });
            AccountCredits {
                owner,
                credits,
                created: counts.created,
                cleared: counts.cleared,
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

fn first_credit_write(diff: &Diff) -> Option<&SlotChange> {
    diff.changes
        .iter()
        .find(|change| change.address == STORAGE_CREDITS_ADDRESS && change.before != change.after)
}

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

    fn credit_step(gas_limit: u64, gas_spent: u64, account: AccountCredits) -> CreditStep {
        CreditStep {
            tx: tx(gas_limit, gas_spent),
            accounts: vec![account],
        }
    }

    fn account_credits(
        before: u64,
        after: u64,
        created: u64,
        cleared: u64,
        destroyed: bool,
    ) -> AccountCredits {
        AccountCredits {
            owner: CONTRACT,
            credits: Change { before, after },
            created,
            cleared,
            destroyed,
        }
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

        let pre_t7 = diff_with(Ran::Tx(tx(300_000, 21_000)), vec![write]);
        assert_eq!(fired_diff(&pre_t7, TempoHardfork::T6), [PRE_T7]);
        assert!(fired_diff(&pre_t7, TempoHardfork::T7).is_empty());

        let dirty_word = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot,
                before: U256::ZERO,
                after: (U256::ONE << 64) | U256::ONE,
            }],
        );
        assert_eq!(fired_diff(&dirty_word, TempoHardfork::T7), [RESERVED_BITS]);

        let self_balance = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot: StorageCredits::slot(STORAGE_CREDITS_ADDRESS),
                before: U256::ZERO,
                after: U256::from(1),
            }],
        );
        assert_eq!(
            fired_diff(&self_balance, TempoHardfork::T7),
            [RESERVED_BITS]
        );

        let mut reverted = (*tx(300_000, 21_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        let reverted_diff = diff_with(Ran::Tx(Arc::new(reverted)), vec![write]);
        assert_eq!(
            fired_diff(&reverted_diff, TempoHardfork::T7),
            [REVERT_ATOMICITY]
        );

        let pre_block = diff_with(Ran::PreBlock, vec![write]);
        assert!(fired_diff(&pre_block, TempoHardfork::T7).is_empty());
    }

    #[test]
    fn conservation_checks_mint_consume_churn_and_free_credits() {
        let mint = credit_step(100_000, 30_000, account_credits(0, 2, 0, 2, false));
        assert!(fired_step(&mint, TempoHardfork::T7).is_empty());

        let preserve_churn = credit_step(500_000, 271_000, account_credits(0, 1, 0, 0, false));
        assert!(fired_step(&preserve_churn, TempoHardfork::T7).is_empty());

        let free_credit = credit_step(100_000, 30_000, account_credits(0, 1, 0, 0, false));
        assert_eq!(fired_step(&free_credit, TempoHardfork::T7), [CONSERVATION]);

        let missed_mint = credit_step(100_000, 30_000, account_credits(0, 0, 0, 1, false));
        assert_eq!(fired_step(&missed_mint, TempoHardfork::T7), [CONSERVATION]);

        let over_consume = credit_step(100_000, 30_000, account_credits(5, 3, 1, 0, false));
        assert_eq!(fired_step(&over_consume, TempoHardfork::T7), [CONSERVATION]);

        let same_tx_selfdestruct = credit_step(100_000, 30_000, account_credits(1, 0, 0, 0, true));
        assert!(fired_step(&same_tx_selfdestruct, TempoHardfork::T7).is_empty());
    }
}
