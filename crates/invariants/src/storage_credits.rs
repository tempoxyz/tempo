//! Storage credits invariants (TIP-1060).

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    sync::Arc,
};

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
                .filter(|change| change.before != change.after)
                .map(|change| change.slot)
        },
        judge: |diff, slot| {
            let change = diff.contract_write(STORAGE_CREDITS_ADDRESS, *slot)?;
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
            let net_slots = i128::from(account.created) - i128::from(account.cleared);
            let paid = delta + net_slots;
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
                let Ok(paid_u128) = u128::try_from(paid) else {
                    return ensure!(false, "net paid creations {paid} overflowed u128");
                };
                let Some(next) = total_paid.checked_add(paid_u128) else {
                    return ensure!(false, "net paid creations overflowed u128");
                };
                total_paid = next;
            }
        }
        if !step.tx.is_system_tx() {
            let Some(required_gas) = total_paid.checked_mul(u128::from(STORAGE_CREDIT_VALUE))
            else {
                return ensure!(
                    false,
                    "required gas for {total_paid} paid creations overflowed u128"
                );
            };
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

#[derive(Default, Clone, Copy)]
struct SlotCounts {
    created: u64,
    cleared: u64,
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

    let mut slot_counts: BTreeMap<Address, SlotCounts> = BTreeMap::new();
    for change in &diff.changes {
        if is_exempt(change.address, kind) {
            continue;
        }
        if change.before.is_zero() && !change.after.is_zero() {
            slot_counts.entry(change.address).or_default().created += 1;
        } else if !change.before.is_zero() && change.after.is_zero() {
            slot_counts.entry(change.address).or_default().cleared += 1;
        }
    }

    let mut credit_changes: BTreeMap<Address, Option<Change<u64>>> = diff
        .address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
        .filter(|(owner, change)| !is_exempt(*owner, kind) && change.before != change.after)
        .map(|(owner, change)| (owner, Some(change)))
        .collect();

    // Include non-exempt accounts that created or cleared slots without a credit write so
    // missed mints and underpriced creations still trigger conservation.
    for (&owner, counts) in &slot_counts {
        if counts.cleared == 0 && counts.created == 0 {
            continue;
        }
        if let Entry::Vacant(vacant) = credit_changes.entry(owner) {
            let credits = reader
                .sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner))
                .and_then(|word| u64::try_from(word).ok())
                .map(|balance| Change {
                    before: balance,
                    after: balance,
                });
            vacant.insert(credits);
        }
    }

    if credit_changes.is_empty() {
        return;
    }

    let accounts = credit_changes
        .into_iter()
        .map(|(owner, credits)| {
            let counts = slot_counts.get(&owner).copied().unwrap_or_default();
            AccountCredits {
                owner,
                credits,
                created: counts.created,
                cleared: counts.cleared,
                destroyed: destroyed_in_tx(reader, diff, owner),
            }
        })
        .collect();

    let step = CreditStep {
        tx: Arc::clone(tx),
        accounts,
    };
    reader.run(CHECKS, &step);
}

fn destroyed_in_tx<R: Reader>(reader: &mut R, diff: &Diff, owner: Address) -> bool {
    let created_in_tx = diff.calls.as_deref().is_some_and(|frames| {
        frames.iter().any(|frame| {
            frame.committed
                && matches!(frame.kind, CallKind::Create | CallKind::Create2)
                && frame.target == owner
        })
    });
    created_in_tx
        && reader.account(owner).is_some_and(|account| {
            account.before.code_hash == KECCAK256_EMPTY && account.after == AccountState::EMPTY
        })
}

fn first_credit_write(diff: &Diff) -> Option<&SlotChange> {
    diff.contract_writes(STORAGE_CREDITS_ADDRESS)
        .find(|change| change.before != change.after)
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
    use std::collections::BTreeMap;

    use alloy_primitives::{Bytes, address};
    use invariants_core::{Effects, Frame, Outcome, SlotChange};
    use tempo_precompiles::storage::slot_keys::SlotKeys;

    use super::*;
    use crate::{BlockEnv, Checked, Observe, Ran, StepChecked, TxOutcome, Views, tx::tests::tx};

    const CONTRACT: Address = address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const EOA: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

    struct NoViews;

    impl Views for NoViews {
        type Error = std::convert::Infallible;

        fn call(
            &mut self,
            _: &[invariants_core::Call],
        ) -> Result<Vec<Option<Outcome>>, Self::Error> {
            unreachable!()
        }

        fn partial(&self) -> bool {
            false
        }
    }

    struct MemReader {
        kind: TempoEvmKind,
        spec: TempoHardfork,
        precompile_active: bool,
        sparse_storage: bool,
        storage: BTreeMap<(Address, U256), U256>,
        accounts: BTreeMap<Address, Change<AccountState>>,
        report: crate::Report,
    }

    impl MemReader {
        fn new(spec: TempoHardfork) -> Self {
            Self {
                kind: TempoEvmKind::L1,
                spec,
                precompile_active: true,
                sparse_storage: false,
                storage: BTreeMap::new(),
                accounts: BTreeMap::new(),
                report: crate::Report::default(),
            }
        }

        fn fired(&self) -> Vec<String> {
            self.report
                .violations
                .iter()
                .map(|v| v.id.clone().into_owned())
                .collect()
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
            self.precompile_active && *address == STORAGE_CREDITS_ADDRESS
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
            unreachable!()
        }

        fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
            match self.storage.get(&(address, slot)).copied() {
                Some(word) => Some(word),
                None if self.sparse_storage => None,
                None => Some(U256::ZERO),
            }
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

    fn diff_with(
        ran: Ran,
        changes: Vec<SlotChange>,
        calls: Option<Vec<Frame>>,
        is_precompile: impl Fn(&Address) -> bool,
    ) -> Diff {
        let effects = Effects {
            ran,
            changes,
            logs: Vec::new(),
            calls,
        };
        Diff::new(effects, &SlotKeys::default(), is_precompile)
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

    fn run_check(reader: &mut MemReader, diff: &Diff) {
        let scope = Scope {
            tokens: &[],
            holders: &[],
            block: BlockEnv {
                kind: reader.kind,
                spec: reader.spec,
                ..Default::default()
            },
            changed: &[],
            diff: Some(diff),
            selected: &|_| true,
        };
        check(reader, &scope);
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
            credits: Some(Change { before, after }),
            created,
            cleared,
            destroyed,
        }
    }

    #[test]
    fn reserved_bits_revert_atomicity_and_precompile_gate() {
        let slot = StorageCredits::slot(CONTRACT);
        let write = SlotChange {
            address: STORAGE_CREDITS_ADDRESS,
            slot,
            before: U256::ZERO,
            after: U256::from(1),
        };

        let dirty_word = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot,
                before: U256::ZERO,
                after: (U256::ONE << 64) | U256::ONE,
            }],
            None,
            |_| true,
        );
        assert_eq!(fired_diff(&dirty_word, TempoHardfork::T7), [RESERVED_BITS]);

        let custom_code_dirty_word = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot,
                before: U256::ZERO,
                after: (U256::ONE << 64) | U256::ONE,
            }],
            None,
            |_| false,
        );
        assert!(fired_diff(&custom_code_dirty_word, TempoHardfork::T7).is_empty());

        let self_balance = diff_with(
            Ran::Tx(tx(300_000, 21_000)),
            vec![SlotChange {
                address: STORAGE_CREDITS_ADDRESS,
                slot: StorageCredits::slot(STORAGE_CREDITS_ADDRESS),
                before: U256::ZERO,
                after: U256::from(1),
            }],
            None,
            |_| true,
        );
        assert_eq!(
            fired_diff(&self_balance, TempoHardfork::T7),
            [RESERVED_BITS]
        );

        let mut reverted = (*tx(300_000, 21_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        let reverted_diff = diff_with(Ran::Tx(Arc::new(reverted)), vec![write], None, |_| true);
        assert_eq!(
            fired_diff(&reverted_diff, TempoHardfork::T7),
            [REVERT_ATOMICITY]
        );

        let pre_block = diff_with(Ran::PreBlock, vec![write], None, |_| true);
        assert!(fired_diff(&pre_block, TempoHardfork::T7).is_empty());
    }

    #[test]
    fn pre_t7_checks_empty_code_and_skips_custom_bytecode() {
        let write = SlotChange {
            address: STORAGE_CREDITS_ADDRESS,
            slot: StorageCredits::slot(CONTRACT),
            before: U256::ZERO,
            after: U256::from(1),
        };
        let diff = diff_with(Ran::Tx(tx(300_000, 21_000)), vec![write], None, |_| false);

        let mut empty_code = MemReader::new(TempoHardfork::T6);
        empty_code.accounts.insert(
            STORAGE_CREDITS_ADDRESS,
            Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            },
        );
        run_check(&mut empty_code, &diff);
        assert_eq!(empty_code.fired(), [PRE_T7]);

        let mut custom_code = MemReader::new(TempoHardfork::T6);
        let with_code = AccountState {
            code_hash: B256::repeat_byte(0x11),
            ..AccountState::EMPTY
        };
        custom_code.accounts.insert(
            STORAGE_CREDITS_ADDRESS,
            Change {
                before: with_code,
                after: with_code,
            },
        );
        run_check(&mut custom_code, &diff);
        assert!(custom_code.fired().is_empty());
    }

    #[test]
    fn check_catches_untouched_credit_slot_violations_and_unchanged_eoa_debit() {
        let clear = SlotChange {
            address: CONTRACT,
            slot: U256::ZERO,
            before: U256::from(1),
            after: U256::ZERO,
        };
        let missed_mint_diff = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![clear], None, |_| true);
        assert!(crate::model::touched(
            &missed_mint_diff,
            STORAGE_CREDITS_ADDRESS
        ));
        let mut reader = MemReader::new(TempoHardfork::T7);
        run_check(&mut reader, &missed_mint_diff);
        assert_eq!(reader.fired(), [CONSERVATION]);

        let create = SlotChange {
            address: CONTRACT,
            slot: U256::ZERO,
            before: U256::ZERO,
            after: U256::from(1),
        };
        let underpriced_diff =
            diff_with(Ran::Tx(tx(100_000, 30_000)), vec![create], None, |_| true);
        assert!(crate::model::touched(
            &underpriced_diff,
            STORAGE_CREDITS_ADDRESS
        ));
        let mut reader = MemReader::new(TempoHardfork::T7);
        run_check(&mut reader, &underpriced_diff);
        assert_eq!(reader.fired(), [CONSERVATION]);

        let mut sparse_reader = MemReader::new(TempoHardfork::T7);
        sparse_reader.sparse_storage = true;
        run_check(&mut sparse_reader, &underpriced_diff);
        assert_eq!(sparse_reader.fired(), [CONSERVATION]);

        let eoa_debit = SlotChange {
            address: STORAGE_CREDITS_ADDRESS,
            slot: StorageCredits::slot(EOA),
            before: U256::from(1),
            after: U256::ZERO,
        };
        let eoa_diff = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![eoa_debit], None, |_| {
            true
        });
        let mut reader = MemReader::new(TempoHardfork::T7);
        reader.accounts.insert(
            EOA,
            Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            },
        );
        run_check(&mut reader, &eoa_diff);
        assert_eq!(reader.fired(), [CONSERVATION]);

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
        let selfdestruct_diff = diff_with(
            Ran::Tx(tx(100_000, 30_000)),
            vec![eoa_debit],
            Some(vec![create_frame.clone()]),
            |_| true,
        );
        let mut reader = MemReader::new(TempoHardfork::T7);
        reader.accounts.insert(
            EOA,
            Change {
                before: AccountState::EMPTY,
                after: AccountState::EMPTY,
            },
        );
        run_check(&mut reader, &selfdestruct_diff);
        assert!(reader.fired().is_empty());

        let empty_runtime_create_diff = diff_with(
            Ran::Tx(tx(100_000, 30_000)),
            vec![
                SlotChange {
                    address: EOA,
                    slot: U256::ZERO,
                    before: U256::ZERO,
                    after: U256::from(1),
                },
                SlotChange {
                    address: STORAGE_CREDITS_ADDRESS,
                    slot: StorageCredits::slot(EOA),
                    before: U256::from(2),
                    after: U256::ZERO,
                },
            ],
            Some(vec![create_frame]),
            |_| true,
        );
        let mut reader = MemReader::new(TempoHardfork::T7);
        reader.accounts.insert(
            EOA,
            Change {
                before: AccountState::EMPTY,
                after: AccountState {
                    nonce: 1,
                    ..AccountState::EMPTY
                },
            },
        );
        run_check(&mut reader, &empty_runtime_create_diff);
        assert_eq!(reader.fired(), [CONSERVATION]);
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

        let saturate_then_spend = credit_step(
            100_000,
            30_000,
            account_credits(u64::MAX - 1, u64::MAX - 2, 0, 0, false),
        );
        assert!(fired_step(&saturate_then_spend, TempoHardfork::T7).is_empty());
    }

    #[test]
    fn zone_exempts_receive_policy_guard_from_conservation() {
        let clear = SlotChange {
            address: RECEIVE_POLICY_GUARD_ADDRESS,
            slot: U256::ZERO,
            before: U256::from(1),
            after: U256::ZERO,
        };
        let diff = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![clear], None, |_| true);

        let mut l1_reader = MemReader::new(TempoHardfork::T7);
        run_check(&mut l1_reader, &diff);
        assert_eq!(l1_reader.fired(), [CONSERVATION]);

        let mut zone_reader = MemReader::new(TempoHardfork::T13);
        zone_reader.kind = TempoEvmKind::Zone;
        run_check(&mut zone_reader, &diff);
        assert!(zone_reader.fired().is_empty());
    }
}
