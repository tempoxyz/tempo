//! Storage credits invariants (TIP-1060).

use std::{collections::BTreeMap, fmt, sync::Arc};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use invariants_core::{CallKind, SlotChange, check, ensure};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, CURRENT_COMMITTEE_ADDRESS,
    NONCE_PRECOMPILE_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STORAGE_CREDITS_ADDRESS,
    TIP_FEE_MANAGER_ADDRESS,
};
use tempo_hardfork::constants::gas::STORAGE_CREDIT_VALUE;
use tempo_precompiles::storage_credits::StorageCredits;
use tempo_primitives::is_tip20_prefix;

use crate::{
    AccountState, Change, Check, TempoEvmKind, TempoHardfork, Tx,
    model::{Reader, Scope},
    storage::{self, Diff},
};

pub const PRE_T7: &str = "TEMPO-SC-PRE-T7";
pub const RESERVED_BITS: &str = "TEMPO-SC-RESERVED-BITS";
pub const REVERT_ATOMICITY: &str = "TEMPO-SC-REVERT-ATOMICITY";
pub const CONSERVATION: &str = "TEMPO-SC-CONSERVATION";

/// Checks over a step's storage writes for [`STORAGE_CREDITS_ADDRESS`] when running as a precompile.
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    check! {
        id: RESERVED_BITS,
        doc: "Every changed storage credit slot is keyed by an address other than the precompile itself and stores a uint64 balance with zero upper 192 bits.",
        tip: "TIP-1060",
        covers: ["SC1"],
        since: TempoHardfork::T7,
        over: |diff: &Diff| {
            diff.contract_writes(STORAGE_CREDITS_ADDRESS)
                .iter()
                .filter(|write| write.change.before != write.change.after)
        },
        judge: |_, write| {
            let change = write.change;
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
            let Some(write) = diff
                .contract_writes(STORAGE_CREDITS_ADDRESS)
                .iter()
                .find(|write| write.change.before != write.change.after)
            else {
                return ensure!(true, "");
            };
            ensure!(
                false,
                "failed transaction changed storage credit slot {:#x}: {} -> {}",
                write.change.slot,
                write.change.before,
                write.change.after
            )
        },
    },
];

/// Pre-T7 state of the storage credits precompile address observed on one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreT7Step {
    pub has_code: bool,
    pub write: Option<SlotChange>,
}

impl fmt::Display for PreT7Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "storage credits pre-T7")
    }
}

pub const PRE_T7_CHECKS: &[Check<PreT7Step>] = &[check! {
    id: PRE_T7,
    doc: "Before T7, no step writes storage at an empty-code storage credits precompile address.",
    tip: "TIP-1060",
    covers: ["SC2"],
    until: TempoHardfork::T7,
    judge: |step: &PreT7Step| {
        if step.has_code {
            return None;
        }
        let Some(change) = &step.write else {
            return ensure!(true, "");
        };
        ensure!(
            false,
            "storage credits slot {:#x} changed before T7",
            change.slot
        )
    },
}];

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
            let delta = account
                .credits
                .map_or(0, |credits| i128::from(credits.after) - i128::from(credits.before));
            let paid = delta + i128::from(account.created) - i128::from(account.cleared);
            let may_saturate = account.credits.is_none_or(|credits| {
                credits.before == u64::MAX
                    || credits.after == u64::MAX
                    || credits
                        .before
                        .checked_add(step.tx.gas.spent.max(account.cleared))
                        .is_none()
            });
            if !account.destroyed && !may_saturate {
                if delta < -i128::from(account.created) {
                    return ensure!(
                        false,
                        "account {} consumed {} net credits with only {} net created slots",
                        account.owner,
                        -delta,
                        account.created
                    );
                }
                if paid < 0 {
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
                total_paid = total_paid.saturating_add(paid.unsigned_abs());
            }
        }
        if step.tx.is_system_tx() {
            return ensure!(true, "");
        }
        let required_gas = total_paid.saturating_mul(u128::from(STORAGE_CREDIT_VALUE));
        let net_gas = u128::from(step.tx.gas.used());
        ensure!(
            required_gas <= net_gas,
            "net paid creations {total_paid} require {required_gas} gas, tx used only {net_gas}"
        )
    },
}];

/// Credit and slot accounting across non-exempt accounts for one committed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditStep {
    /// Committed transaction whose credit and slot deltas were observed.
    pub tx: Arc<Tx>,
    /// Non-exempt accounts with a credit change or a created or cleared storage slot.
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
    /// Credit balance before and after the transaction, when known.
    pub credits: Option<Change<u64>>,
    /// Storage slots transitioned from zero to non-zero.
    pub created: u64,
    /// Storage slots transitioned from non-zero to zero.
    pub cleared: u64,
    /// Whether the account was created and destroyed in this transaction (EIP-6780).
    pub destroyed: bool,
}

/// Checks TIP-1060 storage-credit invariants across a step.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope
        .diff
        .filter(|_| (scope.selected)(&STORAGE_CREDITS_ADDRESS))
    else {
        return;
    };
    if !scope.block.spec.is_t7() {
        let has_code = reader
            .account(STORAGE_CREDITS_ADDRESS)
            .is_some_and(|account| {
                account.before.code_hash != KECCAK256_EMPTY
                    || account.after.code_hash != KECCAK256_EMPTY
            });
        let write = diff
            .changes
            .iter()
            .find(|change| {
                change.address == STORAGE_CREDITS_ADDRESS && change.before != change.after
            })
            .copied();
        reader.run(PRE_T7_CHECKS, &PreT7Step { has_code, write });
        return;
    }
    if !reader.is_precompile(&STORAGE_CREDITS_ADDRESS) {
        return;
    }
    let Some(tx) = diff.ran.tx() else {
        return;
    };
    let kind = scope.block.kind;

    let mut accounts: BTreeMap<Address, AccountCredits> = diff
        .address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
        .filter(|(owner, change)| !is_exempt(*owner, kind) && change.before != change.after)
        .map(|(owner, change)| {
            (
                owner,
                AccountCredits {
                    owner,
                    credits: Some(change),
                    created: 0,
                    cleared: 0,
                    destroyed: false,
                },
            )
        })
        .collect();

    // Include non-exempt accounts that created or cleared slots without a credit write so
    // missed mints and underpriced creations still trigger conservation.
    for change in &diff.changes {
        let created = change.before.is_zero() && !change.after.is_zero();
        let cleared = !change.before.is_zero() && change.after.is_zero();
        if (!created && !cleared) || is_exempt(change.address, kind) {
            continue;
        }
        let account = accounts
            .entry(change.address)
            .or_insert_with(|| AccountCredits {
                owner: change.address,
                credits: reader
                    .sload(
                        STORAGE_CREDITS_ADDRESS,
                        StorageCredits::slot(change.address),
                    )
                    .and_then(|word| u64::try_from(word).ok())
                    .map(|balance| Change {
                        before: balance,
                        after: balance,
                    }),
                created: 0,
                cleared: 0,
                destroyed: false,
            });
        account.created += u64::from(created);
        account.cleared += u64::from(cleared);
    }

    if accounts.is_empty() {
        return;
    }

    for frame in diff.calls.iter().flatten() {
        if frame.committed
            && matches!(frame.kind, CallKind::Create | CallKind::Create2)
            && let Some(account) = accounts.get_mut(&frame.target)
            && !account.destroyed
        {
            account.destroyed = reader.account(frame.target).is_some_and(|a| {
                a.before.code_hash == KECCAK256_EMPTY && a.after == AccountState::EMPTY
            });
        }
    }

    reader.run(
        CHECKS,
        &CreditStep {
            tx: Arc::clone(tx),
            accounts: accounts.into_values().collect(),
        },
    );
}

/// Whether `address` can have storage mutated by protocol hooks that bypass TIP-1060 accounting
/// (fee collection, nonce management, key authorization, commitment registration, or the storage
/// credits precompile itself).
pub(crate) fn is_tip1060_exempt(address: Address) -> bool {
    is_tip20_prefix(address)
        || matches!(
            address,
            STORAGE_CREDITS_ADDRESS
                | TIP_FEE_MANAGER_ADDRESS
                | ACCOUNT_KEYCHAIN_ADDRESS
                | NONCE_PRECOMPILE_ADDRESS
                | CONFIGURABLE_ACCOUNT_ADDRESS
                | CURRENT_COMMITTEE_ADDRESS
        )
}

fn is_exempt(address: Address, kind: TempoEvmKind) -> bool {
    is_tip1060_exempt(address)
        || match kind {
            TempoEvmKind::L1 => false,
            TempoEvmKind::Zone => address == RECEIVE_POLICY_GUARD_ADDRESS,
        }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, address};
    use invariants_core::{Effects, Frame, Outcome, SlotChange};
    use tempo_precompiles::storage::slot_keys::SlotKeys;

    use super::*;
    use crate::{
        BlockEnv, Checked, Observe, Ran, StepChecked, TxOutcome, tests::fired,
        tip20::tests::NoViews, tx::tests::tx,
    };

    const CONTRACT: Address = address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const EOA: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

    struct MemReader {
        kind: TempoEvmKind,
        spec: TempoHardfork,
        sparse_storage: bool,
        accounts: BTreeMap<Address, Change<AccountState>>,
        report: crate::Report,
    }

    impl MemReader {
        fn new(spec: TempoHardfork) -> Self {
            Self {
                kind: TempoEvmKind::L1,
                spec,
                sparse_storage: false,
                accounts: BTreeMap::new(),
                report: crate::Report::default(),
            }
        }
    }

    impl Reader for MemReader {
        type Views = NoViews;

        fn after(&mut self) -> &mut NoViews {
            unreachable!()
        }

        fn spec(&self) -> TempoHardfork {
            self.spec
        }

        fn is_precompile(&self, address: &Address) -> bool {
            *address == STORAGE_CREDITS_ADDRESS
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
            unreachable!()
        }

        fn sload(&mut self, _: Address, _: U256) -> Option<U256> {
            (!self.sparse_storage).then_some(U256::ZERO)
        }

        fn account(&mut self, address: Address) -> Option<Change<AccountState>> {
            self.accounts.get(&address).copied()
        }

        fn run<C>(&mut self, checks: &[Check<C>], ctx: &C) {
            self.report.run(checks, ctx, Some(&self.spec));
        }

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: invariants_core::Probe + Checked<TempoHardfork>,
        {
            unreachable!()
        }
    }

    fn slot_change(address: Address, slot: U256, before: U256, after: U256) -> SlotChange {
        SlotChange {
            address,
            slot,
            before,
            after,
        }
    }

    fn diff_with(
        ran: Ran,
        changes: Vec<SlotChange>,
        calls: Option<Vec<Frame>>,
        is_precompile: impl Fn(&Address) -> bool,
    ) -> Diff {
        Diff::new(
            Effects {
                ran,
                changes,
                logs: Vec::new(),
                calls,
            },
            &SlotKeys::default(),
            is_precompile,
        )
    }

    fn check_with(
        spec: TempoHardfork,
        diff: &Diff,
        setup: impl FnOnce(&mut MemReader),
    ) -> Vec<String> {
        let mut reader = MemReader::new(spec);
        setup(&mut reader);
        let kind = reader.kind;
        check(
            &mut reader,
            &Scope {
                tokens: &[],
                holders: &[],
                block: BlockEnv {
                    kind,
                    spec,
                    ..Default::default()
                },
                changed: &[],
                diff: Some(diff),
                selected: &|_| true,
            },
        );
        reader
            .report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn reserved_bits_revert_atomicity_and_precompile_gate() {
        let slot = StorageCredits::slot(CONTRACT);
        let dirty = slot_change(
            STORAGE_CREDITS_ADDRESS,
            slot,
            U256::ZERO,
            (U256::ONE << 64) | U256::ONE,
        );
        assert_eq!(
            fired(
                DIFF_CHECKS,
                &diff_with(Ran::Tx(tx(300_000, 21_000)), vec![dirty], None, |_| true),
                TempoHardfork::T7
            ),
            [RESERVED_BITS]
        );
        assert!(
            fired(
                DIFF_CHECKS,
                &diff_with(Ran::Tx(tx(300_000, 21_000)), vec![dirty], None, |_| false),
                TempoHardfork::T7
            )
            .is_empty()
        );

        let self_write = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(STORAGE_CREDITS_ADDRESS),
            U256::ZERO,
            U256::ONE,
        );
        assert_eq!(
            fired(
                DIFF_CHECKS,
                &diff_with(Ran::Tx(tx(300_000, 21_000)), vec![self_write], None, |_| {
                    true
                }),
                TempoHardfork::T7
            ),
            [RESERVED_BITS]
        );

        let write = slot_change(STORAGE_CREDITS_ADDRESS, slot, U256::ZERO, U256::ONE);
        let mut reverted = (*tx(300_000, 21_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        assert_eq!(
            fired(
                DIFF_CHECKS,
                &diff_with(Ran::Tx(Arc::new(reverted)), vec![write], None, |_| true),
                TempoHardfork::T7
            ),
            [REVERT_ATOMICITY]
        );
        assert!(
            fired(
                DIFF_CHECKS,
                &diff_with(Ran::PreBlock, vec![write], None, |_| true),
                TempoHardfork::T7
            )
            .is_empty()
        );
    }

    #[test]
    fn pre_t7_checks_empty_code_and_skips_custom_bytecode() {
        let write = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(CONTRACT),
            U256::ZERO,
            U256::ONE,
        );
        let diff = diff_with(Ran::Tx(tx(300_000, 21_000)), vec![write], None, |_| false);

        assert_eq!(
            check_with(TempoHardfork::T6, &diff, |r| {
                r.accounts.insert(
                    STORAGE_CREDITS_ADDRESS,
                    Change {
                        before: AccountState::EMPTY,
                        after: AccountState::EMPTY,
                    },
                );
            }),
            [PRE_T7]
        );

        let with_code = AccountState {
            code_hash: B256::repeat_byte(0x11),
            ..AccountState::EMPTY
        };
        assert!(
            check_with(TempoHardfork::T6, &diff, |r| {
                r.accounts.insert(
                    STORAGE_CREDITS_ADDRESS,
                    Change {
                        before: with_code,
                        after: with_code,
                    },
                );
            })
            .is_empty()
        );
    }

    #[test]
    fn check_catches_untouched_credit_slot_violations_and_unchanged_eoa_debit() {
        let clear = slot_change(CONTRACT, U256::ZERO, U256::ONE, U256::ZERO);
        let missed_mint = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![clear], None, |_| true);
        assert!(crate::model::touched(&missed_mint, STORAGE_CREDITS_ADDRESS));
        assert_eq!(
            check_with(TempoHardfork::T7, &missed_mint, |_| {}),
            [CONSERVATION]
        );

        let create = slot_change(CONTRACT, U256::ZERO, U256::ZERO, U256::ONE);
        let underpriced = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![create], None, |_| true);
        assert!(crate::model::touched(&underpriced, STORAGE_CREDITS_ADDRESS));
        assert_eq!(
            check_with(TempoHardfork::T7, &underpriced, |_| {}),
            [CONSERVATION]
        );
        assert_eq!(
            check_with(TempoHardfork::T7, &underpriced, |r| r.sparse_storage = true),
            [CONSERVATION]
        );

        let eoa_debit = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(EOA),
            U256::ONE,
            U256::ZERO,
        );
        let empty_eoa = |r: &mut MemReader| {
            r.accounts.insert(
                EOA,
                Change {
                    before: AccountState::EMPTY,
                    after: AccountState::EMPTY,
                },
            );
        };
        assert_eq!(
            check_with(
                TempoHardfork::T7,
                &diff_with(Ran::Tx(tx(100_000, 30_000)), vec![eoa_debit], None, |_| {
                    true
                }),
                empty_eoa,
            ),
            [CONSERVATION]
        );

        let create_frame = Frame {
            parent: None,
            kind: CallKind::Create,
            caller: CONTRACT,
            target: EOA,
            input: Bytes::new(),
            value: U256::ZERO,
            outcome: Outcome::Return(Bytes::new()),
            committed: true,
            logs: 0..0,
        };
        assert!(
            check_with(
                TempoHardfork::T7,
                &diff_with(
                    Ran::Tx(tx(100_000, 30_000)),
                    vec![eoa_debit],
                    Some(vec![create_frame.clone()]),
                    |_| true,
                ),
                empty_eoa,
            )
            .is_empty()
        );

        let empty_runtime_create = diff_with(
            Ran::Tx(tx(100_000, 30_000)),
            vec![
                slot_change(EOA, U256::ZERO, U256::ZERO, U256::ONE),
                slot_change(
                    STORAGE_CREDITS_ADDRESS,
                    StorageCredits::slot(EOA),
                    U256::from(2),
                    U256::ZERO,
                ),
            ],
            Some(vec![create_frame]),
            |_| true,
        );
        assert_eq!(
            check_with(TempoHardfork::T7, &empty_runtime_create, |r| {
                r.accounts.insert(
                    EOA,
                    Change {
                        before: AccountState::EMPTY,
                        after: AccountState {
                            nonce: 1,
                            ..AccountState::EMPTY
                        },
                    },
                );
            }),
            [CONSERVATION]
        );
    }

    #[test]
    fn conservation_checks_mint_consume_churn_and_free_credits() {
        let cases = [
            (100_000, 30_000, 0, 2, 0, 2, false, false),
            (500_000, 271_000, 0, 1, 0, 0, false, false),
            (100_000, 30_000, 0, 1, 0, 0, false, true),
            (100_000, 30_000, 0, 0, 0, 1, false, true),
            (100_000, 30_000, 5, 3, 1, 0, false, true),
            (100_000, 30_000, 1, 0, 0, 0, true, false),
            (
                100_000,
                30_000,
                u64::MAX - 1,
                u64::MAX - 2,
                0,
                0,
                false,
                false,
            ),
        ];
        for (limit, spent, before, after, created, cleared, destroyed, broken) in cases {
            let step = CreditStep {
                tx: tx(limit, spent),
                accounts: vec![AccountCredits {
                    owner: CONTRACT,
                    credits: Some(Change { before, after }),
                    created,
                    cleared,
                    destroyed,
                }],
            };
            let expected: &[&str] = if broken { &[CONSERVATION] } else { &[] };
            assert_eq!(fired(CHECKS, &step, TempoHardfork::T7), expected);
        }
    }

    #[test]
    fn zone_exempts_receive_policy_guard_from_conservation() {
        let diff = diff_with(
            Ran::Tx(tx(100_000, 30_000)),
            vec![slot_change(
                RECEIVE_POLICY_GUARD_ADDRESS,
                U256::ZERO,
                U256::ONE,
                U256::ZERO,
            )],
            None,
            |_| true,
        );
        assert_eq!(check_with(TempoHardfork::T7, &diff, |_| {}), [CONSERVATION]);
        assert!(check_with(TempoHardfork::T13, &diff, |r| r.kind = TempoEvmKind::Zone).is_empty());
    }
}
