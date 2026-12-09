//! Storage credits invariants (TIP-1060).

use std::{collections::BTreeMap, fmt, sync::Arc};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use invariants_core::{CallKind, SlotChange, check, ensure, ensure_eq};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, CURRENT_COMMITTEE_ADDRESS,
    NONCE_PRECOMPILE_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STORAGE_CREDITS_ADDRESS,
    TIP_FEE_MANAGER_ADDRESS,
};
use tempo_hardfork::constants::gas::STORAGE_CREDIT_VALUE;
use tempo_precompiles::storage_credits::{CreditMode, StorageCredits, TransientState};
use tempo_primitives::is_tip20_prefix;

use crate::{
    AccountState, Change, Check, TempoEvmKind, TempoHardfork, Tx, TxWrite, Verdict,
    model::{Reader, Scope},
    storage::{self, Diff},
};

pub const PRE_T7: &str = "TEMPO-SC-PRE-T7";
pub const RESERVED_BITS: &str = "TEMPO-SC-RESERVED-BITS";
pub const REVERT_ATOMICITY: &str = "TEMPO-SC-REVERT-ATOMICITY";
pub const CONSERVATION: &str = "TEMPO-SC-CONSERVATION";
pub const MODEL: &str = "TEMPO-SC-MODEL";
pub const TRANSIENT_RESET: &str = "TEMPO-SC-TRANSIENT-RESET";

/// Checks over a step's storage writes for [`STORAGE_CREDITS_ADDRESS`] when running as a precompile.
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    check! {
        id: RESERVED_BITS,
        doc: "Every changed storage credit slot is keyed by an address other than the precompile itself and stores a uint64 balance with zero upper 192 bits.",
        tip: "TIP-1060",
        covers: ["SC1"],
        since: TempoHardfork::T7,
        over: |diff: &Diff| diff.contract_writes(STORAGE_CREDITS_ADDRESS).iter().filter(|write| write.change.before != write.change.after),
        judge: |_, write| {
            let change = write.change;
            if !storage::is_address_slot(change.slot) {
                return ensure!(false, "storage credit slot {:#x} has non-zero upper 96 bits", change.slot);
            }
            let owner = Address::from_word(B256::from(change.slot));
            if owner == STORAGE_CREDITS_ADDRESS {
                return ensure!(false, "storage credits precompile changed its own balance: {} -> {}", change.before, change.after);
            }
            ensure!(change.after <= U256::from(u64::MAX), "account {owner} credit word {:#x} has non-zero upper 192 bits", change.after)
        },
    },
    check! {
        id: REVERT_ATOMICITY,
        doc: "A reverted or halted transaction never changes any account's storage credit balance.",
        tip: "TIP-1060",
        covers: ["SC8"],
        since: TempoHardfork::T7,
        over: |diff: &Diff| diff.ran.tx().is_some_and(|tx| !tx.success()).then_some(STORAGE_CREDITS_ADDRESS),
        judge: |diff, _| {
            let Some(write) = diff.contract_writes(STORAGE_CREDITS_ADDRESS).iter().find(|write| write.change.before != write.change.after) else {
                return ensure!(true, "");
            };
            ensure!(false, "failed transaction changed storage credit slot {:#x}: {} -> {}", write.change.slot, write.change.before, write.change.after)
        },
    },
];

/// Checks over pre-T7 storage writes at [`STORAGE_CREDITS_ADDRESS`].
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
        ensure!(false, "storage credits slot {:#x} changed before T7", change.slot)
    },
}];

/// Checks over per-transaction storage-credit conservation for non-exempt accounts.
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
            let delta = account.credits.map_or(0, |credits| i128::from(credits.after) - i128::from(credits.before));
            let paid = delta + i128::from(account.created) - i128::from(account.cleared);
            let may_saturate = account.credits.is_none_or(|credits| {
                credits.before == u64::MAX
                    || credits.after == u64::MAX
                    || credits.before.checked_add(step.tx.gas.spent.max(account.cleared)).is_none()
            });
            if !account.destroyed && !may_saturate {
                if delta < -i128::from(account.created) {
                    return ensure!(false, "account {} consumed {} net credits with only {} net created slots", account.owner, -delta, account.created);
                }
                if paid < 0 {
                    return ensure!(false, "account {} cleared {} and created {} slots but credit delta was {delta}", account.owner, account.cleared, account.created);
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
        ensure!(required_gas <= net_gas, "net paid creations {total_paid} require {required_gas} gas, tx used only {net_gas}")
    },
}];

/// Checks each non-exempt account's credits and transient credit state against a replay of a
/// successful transaction's kept storage writes.
pub const MODEL_CHECKS: &[Check<CreditLedger>] = &[
    check! {
        id: MODEL,
        doc: "Replaying a successful transaction's kept storage writes in order from the default transient state (Refund mode, no budget, no pending refunds), a non-exempt account's credit balance changes only right after one of its own slots crosses zero, and exactly as TIP-1060 prices that crossing: x->0 mints one credit, saturating at u64::MAX; 0->x in Direct mode with credits and budget left spends one credit and one unit of a budget other than u64::MAX, in Refund mode records one pending refund, and in Preserve or exhausted Direct mode changes nothing. Its transient state otherwise changes only as a mode or budget setter changes it, keeping pending refunds and a zero budget outside Direct mode. The balance the transaction commits is the replayed one less min(pending refunds, replayed balance), the refunds settled at its end; a system transaction, which bypasses the handler that settles them, settles none.",
        tip: "TIP-1060",
        covers: ["SC1", "SC2", "SC3", "SC4"],
        since: TempoHardfork::T7,
        over: |ledger: &CreditLedger| ledger.accounts.iter(),
        judge: |ledger, account| account.replay(!ledger.tx.is_system_tx()),
    },
    check! {
        id: TRANSIENT_RESET,
        doc: "A successful transaction's first write of a non-exempt account's transient credit state replaces the default (Refund mode, no budget, no pending refunds): the mode, budget and pending refunds an earlier transaction set never carry into a later one.",
        tip: "TIP-1060",
        covers: ["SC5"],
        since: TempoHardfork::T7,
        over: |ledger: &CreditLedger| ledger.accounts.iter(),
        judge: |_, account| {
            let first = account.events.iter().find_map(|event| match event {
                CreditEvent::State(change) => Some(change.before),
                _ => None,
            })?;
            let default: U256 = TransientState::default().into();
            ensure_eq!(first, default, "{} transient credit state at its first write", account.owner)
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

/// One non-exempt account's credit and storage-slot transition in a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountCredits {
    pub owner: Address,
    pub credits: Option<Change<u64>>,
    pub created: u64,
    pub cleared: u64,
    pub destroyed: bool,
}

/// The kept storage writes of a successful transaction that bear on non-exempt accounts' credits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditLedger {
    pub tx: Arc<Tx>,
    pub accounts: Vec<AccountLedger>,
}

impl fmt::Display for CreditLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.tx)
    }
}

/// One non-exempt account's credit balance across a transaction and, in the order the transaction
/// made them, the kept writes that bear on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLedger {
    pub owner: Address,
    pub credits: Change<u64>,
    pub events: Vec<CreditEvent>,
}

impl fmt::Display for AccountLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account {}", self.owner)
    }
}

/// A kept write that bears on one account's credits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditEvent {
    /// One of the account's own storage slots crossed zero.
    Crossing(Change<U256>),
    /// The account's persistent credit word changed.
    Credits(Change<U256>),
    /// The account's transient credit state word changed.
    State(Change<U256>),
}

impl AccountLedger {
    /// Replays the events against the TIP-1060 credit model, failing at the first one it does not
    /// predict, then settles pending refunds when `settles`.
    fn replay(&self, settles: bool) -> Option<Verdict> {
        let owner = self.owner;
        let mut credits = self.credits.before;
        let mut state = TransientState::default();
        // The model runs ahead of `credits` and `state` between a crossing and the writes that
        // account for it.
        let (mut model_credits, mut model_state) = (credits, state);
        for event in &self.events {
            match *event {
                CreditEvent::Crossing(change) => {
                    if (credits, state) != (model_credits, model_state) {
                        return ensure!(
                            false,
                            "{owner} crossed zero at a slot before its previous crossing was accounted: credits {credits}, state {state:?}, model {model_credits}, {model_state:?}"
                        );
                    }
                    if change.after.is_zero() {
                        model_credits = model_credits.saturating_add(1);
                        continue;
                    }
                    match model_state.mode {
                        CreditMode::Direct if model_credits > 0 && model_state.budget > 0 => {
                            model_credits -= 1;
                            if model_state.budget != u64::MAX {
                                model_state.budget -= 1;
                            }
                        }
                        CreditMode::Direct | CreditMode::Preserve => {}
                        CreditMode::Refund => {
                            model_state.pending_refunds =
                                model_state.pending_refunds.saturating_add(1);
                        }
                    }
                }
                CreditEvent::Credits(change) => {
                    let Ok(after) = u64::try_from(change.after) else {
                        return ensure!(
                            false,
                            "{owner} credit word {:#x} is not a uint64",
                            change.after
                        );
                    };
                    if credits == model_credits {
                        return ensure!(
                            false,
                            "{owner} credits changed {credits} -> {after} with no zero crossing of its own storage to account for"
                        );
                    }
                    if after != model_credits {
                        return ensure!(
                            false,
                            "{owner} credits changed {credits} -> {after}, model expects {model_credits}"
                        );
                    }
                    credits = after;
                }
                CreditEvent::State(change) => {
                    let (Ok(before), Ok(after)) = (
                        TransientState::try_from(change.before),
                        TransientState::try_from(change.after),
                    ) else {
                        return ensure!(
                            false,
                            "{owner} transient credit state {:#x} -> {:#x} does not decode",
                            change.before,
                            change.after
                        );
                    };
                    // Between a crossing and its accounting no setter runs.
                    if (credits, state) != (model_credits, model_state) {
                        if after != model_state {
                            return ensure!(
                                false,
                                "{owner} transient credit state changed {before:?} -> {after:?}, model expects {model_state:?}"
                            );
                        }
                    } else if after.pending_refunds != before.pending_refunds
                        || (after.mode != CreditMode::Direct && after.budget != 0)
                    {
                        return ensure!(
                            false,
                            "{owner} transient credit state changed {before:?} -> {after:?} with no zero crossing to account for, as no mode or budget setter does"
                        );
                    } else {
                        model_state = after;
                    }
                    state = after;
                }
            }
        }
        if (credits, state) != (model_credits, model_state) {
            return ensure!(
                false,
                "{owner}'s last zero crossing was never accounted: credits {credits}, state {state:?}, model {model_credits}, {model_state:?}"
            );
        }
        let settled = if settles {
            model_state.pending_refunds.min(model_credits)
        } else {
            0
        };
        ensure_eq!(
            self.credits.after,
            model_credits - settled,
            "{owner} committed credits after settling {settled} of {} pending refunds",
            model_state.pending_refunds
        )
    }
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
    let changed_credits: BTreeMap<Address, Change<u64>> = diff
        .address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
        .filter(|(owner, change)| !is_exempt(*owner, kind) && change.before != change.after)
        .collect();
    // The account's credit balance across the step, `None` when the state lacks it.
    let credits_of = |reader: &mut R, owner: Address| {
        changed_credits.get(&owner).copied().or_else(|| {
            reader
                .sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner))
                .and_then(|word| u64::try_from(word).ok())
                .map(|balance| Change {
                    before: balance,
                    after: balance,
                })
        })
    };

    if let Some(writes) = &tx.writes {
        let mut ledgers = BTreeMap::<Address, Vec<CreditEvent>>::new();
        for owner in changed_credits.keys() {
            ledgers.entry(*owner).or_default();
        }
        for write in writes {
            let (TxWrite::Persistent(change) | TxWrite::Transient(change)) = *write;
            let word = Change {
                before: change.before,
                after: change.after,
            };
            let (owner, event) = match write {
                TxWrite::Persistent(_) if change.address == STORAGE_CREDITS_ADDRESS => {
                    let Some(owner) = credit_owner(change.slot) else {
                        continue;
                    };
                    (owner, CreditEvent::Credits(word))
                }
                TxWrite::Persistent(_) if word.before.is_zero() != word.after.is_zero() => {
                    (change.address, CreditEvent::Crossing(word))
                }
                TxWrite::Transient(_) if change.address == STORAGE_CREDITS_ADDRESS => {
                    let Some(owner) = credit_owner(change.slot) else {
                        continue;
                    };
                    (owner, CreditEvent::State(word))
                }
                _ => continue,
            };
            if !is_exempt(owner, kind) {
                ledgers.entry(owner).or_default().push(event);
            }
        }
        let accounts = ledgers
            .into_iter()
            .filter_map(|(owner, events)| {
                Some(AccountLedger {
                    owner,
                    credits: credits_of(reader, owner)?,
                    events,
                })
            })
            .collect::<Vec<_>>();
        if !accounts.is_empty() {
            reader.run(
                MODEL_CHECKS,
                &CreditLedger {
                    tx: Arc::clone(tx),
                    accounts,
                },
            );
        }
    }

    let mut accounts: BTreeMap<Address, AccountCredits> = changed_credits
        .iter()
        .map(|(&owner, &change)| {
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
                credits: credits_of(reader, change.address),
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
            account.destroyed = reader.account(frame.target).is_some_and(|account| {
                account.before.code_hash == KECCAK256_EMPTY && account.after == AccountState::EMPTY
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

/// The account a storage credits precompile slot belongs to, `None` for a stray slot.
fn credit_owner(slot: U256) -> Option<Address> {
    storage::is_address_slot(slot).then(|| Address::from_word(B256::from(slot)))
}

/// Whether `address` can have storage mutated by protocol hooks that bypass TIP-1060 accounting.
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
        active: bool,
    ) -> Diff {
        Diff::new(
            Effects {
                ran,
                changes,
                logs: Vec::new(),
                calls,
            },
            &SlotKeys::default(),
            |_| active,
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

    fn replay(credits: (u64, u64), events: Vec<CreditEvent>) -> Vec<String> {
        replay_in(tx(300_000, 21_000), credits, events)
    }

    fn replay_in(tx: Arc<Tx>, credits: (u64, u64), events: Vec<CreditEvent>) -> Vec<String> {
        fired(
            MODEL_CHECKS,
            &CreditLedger {
                tx,
                accounts: vec![AccountLedger {
                    owner: CONTRACT,
                    credits: Change {
                        before: credits.0,
                        after: credits.1,
                    },
                    events,
                }],
            },
            TempoHardfork::T7,
        )
    }

    fn word(before: U256, after: U256) -> Change<U256> {
        Change { before, after }
    }

    fn small(before: u64, after: u64) -> Change<U256> {
        word(U256::from(before), U256::from(after))
    }

    fn state(mode: CreditMode, budget: u64, pending_refunds: u64) -> U256 {
        TransientState {
            mode,
            budget,
            pending_refunds,
        }
        .into()
    }

    #[test]
    fn model_replays_each_credit_mode_exactly() {
        use CreditEvent::{Credits, Crossing, State};
        use CreditMode::{Direct, Preserve, Refund};
        let create = Crossing(small(0, 1));
        let clear = Crossing(small(1, 0));
        let none: [&str; 0] = [];

        // Refund: a creation is refunded from credits at the end, a clear mints, and a slot cleared
        // and refilled within the transaction counts both crossings.
        let refund = State(word(U256::ZERO, state(Refund, 0, 1)));
        assert_eq!(replay((3, 2), vec![create, refund]), none);
        assert_eq!(replay((3, 3), vec![create, refund]), [MODEL]);
        let dirty = vec![
            clear,
            Credits(small(3, 4)),
            create,
            State(word(U256::ZERO, state(Refund, 0, 1))),
        ];
        assert_eq!(replay((3, 3), dirty.clone()), none);
        assert_eq!(replay((3, 4), dirty), [MODEL]);
        // Settlement burns no more credits than the account has.
        assert_eq!(replay((0, 0), vec![create, refund]), none);
        // A system transaction settles no refunds.
        let system = crate::block::tests::system_tx(TempoHardfork::T7);
        assert_eq!(
            replay_in(Arc::clone(&system), (3, 3), vec![create, refund]),
            none
        );
        assert_eq!(replay_in(system, (3, 2), vec![create, refund]), [MODEL]);

        // Minting saturates at u64::MAX.
        assert_eq!(replay((u64::MAX, u64::MAX), vec![clear]), none);
        assert_eq!(
            replay((u64::MAX, 0), vec![clear, Credits(small(u64::MAX, 0))]),
            [MODEL]
        );
        assert_eq!(replay((3, 3), vec![clear]), [MODEL]);

        // Preserve: creations leave credits alone.
        let preserve = State(word(U256::ZERO, state(Preserve, 0, 0)));
        assert_eq!(replay((3, 3), vec![preserve, create]), none);
        assert_eq!(
            replay((3, 2), vec![preserve, create, Credits(small(3, 2))]),
            [MODEL]
        );

        // Bounded Direct spends a credit per creation until the budget runs out.
        let direct = vec![
            State(word(U256::ZERO, state(Direct, 1, 0))),
            create,
            State(word(state(Direct, 1, 0), state(Direct, 0, 0))),
            Credits(small(3, 2)),
            create,
        ];
        assert_eq!(replay((3, 2), direct.clone()), none);
        let mut overspent = direct;
        overspent.push(Credits(small(2, 1)));
        assert_eq!(replay((3, 1), overspent), [MODEL]);
        // An unbounded Direct budget is never decremented, and a Direct creation with no credits
        // left is paid in gas.
        let unbounded = State(word(U256::ZERO, state(Direct, u64::MAX, 0)));
        assert_eq!(
            replay(
                (1, 0),
                vec![unbounded, create, Credits(small(1, 0)), create]
            ),
            none
        );
        assert_eq!(
            replay(
                (1, 0),
                vec![
                    unbounded,
                    create,
                    State(word(
                        state(Direct, u64::MAX, 0),
                        state(Direct, u64::MAX - 1, 0)
                    )),
                    Credits(small(1, 0)),
                ]
            ),
            [MODEL]
        );

        // Locality: credits move only right after one of the account's own crossings.
        assert_eq!(replay((3, 4), vec![Credits(small(3, 4))]), [MODEL]);
        // Setters cannot touch pending refunds or give a budget outside Direct mode.
        assert_eq!(
            replay((3, 3), vec![State(word(U256::ZERO, state(Refund, 0, 1)))]),
            [MODEL]
        );
        assert_eq!(
            replay((3, 3), vec![State(word(U256::ZERO, state(Preserve, 5, 0)))]),
            [MODEL]
        );
        assert_eq!(
            replay((3, 3), vec![State(word(U256::ZERO, U256::from(3u64)))]),
            [MODEL]
        );
    }

    #[test]
    fn transient_reset_fires_on_state_carried_into_the_transaction() {
        let leaked = CreditEvent::State(word(state(CreditMode::Direct, 5, 0), U256::ZERO));
        assert_eq!(replay((3, 3), vec![leaked]), [TRANSIENT_RESET]);
        let fresh = CreditEvent::State(word(U256::ZERO, state(CreditMode::Preserve, 0, 0)));
        assert!(replay((3, 3), vec![fresh]).is_empty());
    }

    #[test]
    fn check_runs_the_model_over_each_accounts_kept_writes() {
        let credit_slot = |owner| StorageCredits::slot(owner);
        let with_writes = |writes| {
            let mut tx = (*tx(300_000, 21_000)).clone();
            tx.writes = Some(writes);
            Ran::Tx(Arc::new(tx))
        };
        let clear = slot_change(CONTRACT, U256::ZERO, U256::ONE, U256::ZERO);
        let mint = |owner| {
            slot_change(
                STORAGE_CREDITS_ADDRESS,
                credit_slot(owner),
                U256::ZERO,
                U256::ONE,
            )
        };
        let run = |writes: Vec<SlotChange>| {
            let changes = writes.clone();
            let writes = writes.into_iter().map(TxWrite::Persistent).collect();
            check_with(
                TempoHardfork::T7,
                &diff_with(with_writes(writes), changes, None, true),
                |_| {},
            )
        };
        assert!(run(vec![clear, mint(CONTRACT)]).is_empty());
        // The clear minted for another account instead of its own.
        let misdirected = run(vec![clear, mint(EOA)]);
        assert_eq!(
            misdirected.iter().filter(|id| *id == MODEL).count(),
            2,
            "{misdirected:?}"
        );
    }

    #[test]
    fn reserved_bits_revert_atomicity_and_precompile_gate() {
        let slot = StorageCredits::slot(CONTRACT);
        let ok_tx = || Ran::Tx(tx(300_000, 21_000));
        let run = |ran, change, active| {
            fired(
                DIFF_CHECKS,
                &diff_with(ran, vec![change], None, active),
                TempoHardfork::T7,
            )
        };

        let dirty = slot_change(
            STORAGE_CREDITS_ADDRESS,
            slot,
            U256::ZERO,
            (U256::ONE << 64) | U256::ONE,
        );
        assert_eq!(run(ok_tx(), dirty, true), [RESERVED_BITS]);
        assert!(run(ok_tx(), dirty, false).is_empty());

        let self_write = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(STORAGE_CREDITS_ADDRESS),
            U256::ZERO,
            U256::ONE,
        );
        assert_eq!(run(ok_tx(), self_write, true), [RESERVED_BITS]);

        let write = slot_change(STORAGE_CREDITS_ADDRESS, slot, U256::ZERO, U256::ONE);
        let mut reverted = (*tx(300_000, 21_000)).clone();
        reverted.outcome = TxOutcome::Revert;
        assert_eq!(
            run(Ran::Tx(Arc::new(reverted)), write, true),
            [REVERT_ATOMICITY]
        );
        assert!(run(Ran::PreBlock, write, true).is_empty());
    }

    #[test]
    fn pre_t7_checks_empty_code_and_skips_custom_bytecode() {
        let write = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(CONTRACT),
            U256::ZERO,
            U256::ONE,
        );
        let diff = diff_with(Ran::Tx(tx(300_000, 21_000)), vec![write], None, false);
        let with_account = |account| {
            move |reader: &mut MemReader| {
                reader.accounts.insert(
                    STORAGE_CREDITS_ADDRESS,
                    Change {
                        before: account,
                        after: account,
                    },
                );
            }
        };
        assert_eq!(
            check_with(TempoHardfork::T6, &diff, with_account(AccountState::EMPTY)),
            [PRE_T7]
        );
        let with_code = AccountState {
            code_hash: B256::repeat_byte(0x11),
            ..AccountState::EMPTY
        };
        assert!(check_with(TempoHardfork::T6, &diff, with_account(with_code)).is_empty());
    }

    #[test]
    fn check_catches_untouched_credit_slot_violations_and_unchanged_eoa_debit() {
        let t7_diff =
            |changes, calls| diff_with(Ran::Tx(tx(100_000, 30_000)), changes, calls, true);

        let missed_mint = t7_diff(
            vec![slot_change(CONTRACT, U256::ZERO, U256::ONE, U256::ZERO)],
            None,
        );
        assert!(crate::model::touched(&missed_mint, STORAGE_CREDITS_ADDRESS));
        assert_eq!(
            check_with(TempoHardfork::T7, &missed_mint, |_| {}),
            [CONSERVATION]
        );

        let underpriced = t7_diff(
            vec![slot_change(CONTRACT, U256::ZERO, U256::ZERO, U256::ONE)],
            None,
        );
        assert!(crate::model::touched(&underpriced, STORAGE_CREDITS_ADDRESS));
        assert_eq!(
            check_with(TempoHardfork::T7, &underpriced, |_| {}),
            [CONSERVATION]
        );
        assert_eq!(
            check_with(TempoHardfork::T7, &underpriced, |reader| {
                reader.sparse_storage = true
            }),
            [CONSERVATION]
        );

        let eoa_debit = slot_change(
            STORAGE_CREDITS_ADDRESS,
            StorageCredits::slot(EOA),
            U256::ONE,
            U256::ZERO,
        );
        let set_eoa = |after| {
            move |reader: &mut MemReader| {
                reader.accounts.insert(
                    EOA,
                    Change {
                        before: AccountState::EMPTY,
                        after,
                    },
                );
            }
        };
        assert_eq!(
            check_with(
                TempoHardfork::T7,
                &t7_diff(vec![eoa_debit], None),
                set_eoa(AccountState::EMPTY)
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
                &t7_diff(vec![eoa_debit], Some(vec![create_frame.clone()])),
                set_eoa(AccountState::EMPTY)
            )
            .is_empty()
        );

        let empty_runtime_create = t7_diff(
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
        );
        let survived = AccountState {
            nonce: 1,
            ..AccountState::EMPTY
        };
        assert_eq!(
            check_with(TempoHardfork::T7, &empty_runtime_create, set_eoa(survived)),
            [CONSERVATION]
        );
    }

    #[test]
    fn conservation_checks_mint_consume_churn_and_free_credits() {
        let max = u64::MAX;
        for (limit, spent, before, after, created, cleared, destroyed, broken) in [
            (100_000, 30_000, 0, 2, 0, 2, false, false),
            (500_000, 271_000, 0, 1, 0, 0, false, false),
            (100_000, 30_000, 0, 1, 0, 0, false, true),
            (100_000, 30_000, 0, 0, 0, 1, false, true),
            (100_000, 30_000, 5, 3, 1, 0, false, true),
            (100_000, 30_000, 1, 0, 0, 0, true, false),
            (100_000, 30_000, max - 1, max - 2, 0, 0, false, false),
        ] {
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
            assert_eq!(
                fired(CHECKS, &step, TempoHardfork::T7),
                if broken { &[CONSERVATION][..] } else { &[] }
            );
        }
    }

    #[test]
    fn zone_exempts_receive_policy_guard_from_conservation() {
        let change = slot_change(
            RECEIVE_POLICY_GUARD_ADDRESS,
            U256::ZERO,
            U256::ONE,
            U256::ZERO,
        );
        let diff = diff_with(Ran::Tx(tx(100_000, 30_000)), vec![change], None, true);
        assert_eq!(check_with(TempoHardfork::T7, &diff, |_| {}), [CONSERVATION]);
        assert!(
            check_with(TempoHardfork::T13, &diff, |reader| {
                reader.kind = TempoEvmKind::Zone
            })
            .is_empty()
        );
    }
}
