//! TIP-403 transfer policy registry and TIP-1015 compound policies: counter monotonicity, policy
//! creation, admin and membership updates, built-in policies 0 and 1, directional authorization
//! equivalence, compound policy delegation, and reward distribution/claim directional checks.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Log};
use alloy_sol_types::SolEventInterface;
use tempo_contracts::precompiles::RECEIVE_POLICY_GUARD_ADDRESS;
use tempo_precompiles::tip403_registry::{
    ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry,
};

pub use tempo_contracts::precompiles::{
    ITIP403Registry::{self, ITIP403RegistryEvents, PolicyType},
    TIP403_REGISTRY_ADDRESS,
};

use crate::{
    model::{self, Reader, Scope},
    storage::{Change, Changed, Diff},
};

mod calls;
mod checks;
pub mod probe;
pub mod rewards;

pub use calls::{Called, RegistryCall};
pub use checks::{ADMIN_EVENTS, CALL, CHECKS, COMPOUND_REFS, COUNTER, IMMUTABLE, SET_EVENTS};

/// Counter of TIP-403 registry view or probe reads that failed unexpectedly.
pub const VIEW: &str = "TEMPO-TIP403-VIEW";

/// Maximum number of policies probed per step or standalone state check.
const MAX_PROBED_POLICIES: usize = 16;

/// Maximum number of accounts checked per policy in a probe.
const MAX_PROBED_ACCOUNTS: usize = 16;

/// Checks TIP-403 registry storage diffs, events, committed calls, view/rejection probes, and
/// TIP-1015 reward distribution/claim directional authorization.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if let Some(diff) = scope.diff {
        rewards::check(reader, diff);
        if !(scope.selected)(&TIP403_REGISTRY_ADDRESS) || !policy_touched(diff) {
            return;
        }
        let flows = Flows::read(reader, diff);
        let at = probe_at_step(reader, &flows, scope.holders);
        reader.run(CHECKS, &flows);
        reader.probe::<probe::PolicyProbe>(&at, TIP403_REGISTRY_ADDRESS, VIEW);
        return;
    }

    if !(scope.selected)(&TIP403_REGISTRY_ADDRESS) {
        return;
    }
    let at = probe_at_state(reader, scope.holders);
    reader.probe::<probe::PolicyProbe>(&at, TIP403_REGISTRY_ADDRESS, VIEW);
}

/// What a step changed in the TIP-403 registry's policy state, events, and committed calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Whether the step ran a transaction (system steps drop logs).
    pub is_tx: bool,
    /// Raw stored `policy_id_counter` before and after the step, `None` when absent from state.
    pub counter: Option<Change<u64>>,
    /// Policy IDs announced by `PolicyCreated` or `CompoundPolicyCreated` in log order.
    pub created_ids: Vec<u64>,
    /// Every policy ID whose `policy_records` or `policy_set` changed in the step.
    pub records: Vec<RecordFlow>,
    /// Membership set changes and `WhitelistUpdated`/`BlacklistUpdated` events per policy.
    pub sets: Vec<SetFlow>,
    /// Admin changes and `PolicyAdminUpdated` events per policy.
    pub admins: Vec<AdminFlow>,
    /// Committed policy-mutating calls into the registry, empty when calls were not traced.
    pub calls: Vec<calls::RegistryCall>,
}

impl Flows {
    /// Reads the registry's policy diff, events, and committed calls for `diff`.
    fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Self {
        let registry = TIP403Registry::new();
        let counter = model::around(reader, diff, &registry.policy_id_counter);
        let events = policy_events(diff.logs_from(TIP403_REGISTRY_ADDRESS));

        let mut created_ids = Vec::new();
        let mut set_events: BTreeMap<u64, SetEventSummary> = BTreeMap::new();
        let mut admin_events: BTreeMap<u64, Address> = BTreeMap::new();
        let mut compound_events: BTreeMap<u64, [u64; 3]> = BTreeMap::new();

        for event in &events {
            match event {
                ITIP403RegistryEvents::PolicyCreated(e) => created_ids.push(e.policyId),
                ITIP403RegistryEvents::CompoundPolicyCreated(e) => {
                    created_ids.push(e.policyId);
                    compound_events.insert(
                        e.policyId,
                        [
                            e.senderPolicyId,
                            e.recipientPolicyId,
                            e.mintRecipientPolicyId,
                        ],
                    );
                }
                ITIP403RegistryEvents::PolicyAdminUpdated(e) => {
                    admin_events.insert(e.policyId, e.admin);
                }
                ITIP403RegistryEvents::WhitelistUpdated(e) => {
                    let entry = set_events.entry(e.policyId).or_default();
                    entry.whitelist += 1;
                    entry.last.insert(e.account, e.allowed);
                }
                ITIP403RegistryEvents::BlacklistUpdated(e) => {
                    let entry = set_events.entry(e.policyId).or_default();
                    entry.blacklist += 1;
                    entry.last.insert(e.account, e.restricted);
                }
                ITIP403RegistryEvents::ReceivePolicyUpdated(_) => {}
            }
        }

        let record_changes: BTreeMap<u64, _> =
            registry.policy_records.changed(diff).into_iter().collect();
        let set_changes: BTreeMap<u64, _> = registry.policy_set.changed(diff).into_iter().collect();

        let mut written_ids: BTreeSet<u64> = record_changes.keys().copied().collect();
        written_ids.extend(set_changes.keys().copied());

        let mut records = Vec::with_capacity(written_ids.len());
        for id in written_ids {
            let handler = &registry.policy_records[id];
            let type_change = handler.base.policy_type.changed(diff);
            let admin_change = handler.base.admin.changed(diff);
            let type_around = model::around(reader, diff, &handler.base.policy_type);
            let admin_around = model::around(reader, diff, &handler.base.admin);
            let compound_changed = handler.compound.sender_policy_id.changed(diff).is_some()
                || handler.compound.recipient_policy_id.changed(diff).is_some()
                || handler
                    .compound
                    .mint_recipient_policy_id
                    .changed(diff)
                    .is_some();

            let after_type = type_around.map(|c| c.after);
            let (compound_after, sub_types) = if after_type == Some(PolicyType::COMPOUND as u8) {
                let subs = read_compound_subs(reader, diff, id);
                let types = match subs {
                    Some(ids) => ids.map(|sub| {
                        (sub >= 2)
                            .then(|| reader.read(&registry.policy_records[sub].base.policy_type))?
                    }),
                    None => [None; 3],
                };
                (subs, types)
            } else {
                (None, [None; 3])
            };

            records.push(RecordFlow {
                id,
                set_written: set_changes.contains_key(&id),
                type_change,
                admin_change,
                before_type: type_around.map(|c| c.before),
                after_type,
                after_admin: admin_around.map(|c| c.after),
                compound_changed,
                compound_after,
                compound_event: compound_events.get(&id).copied(),
                sub_types,
            });
        }

        let mut set_ids: BTreeSet<u64> = set_changes.keys().copied().collect();
        set_ids.extend(set_events.keys().copied());
        let mut sets = Vec::with_capacity(set_ids.len());
        for id in set_ids {
            let policy_type = reader.read(&registry.policy_records[id].base.policy_type);
            let ev = set_events.remove(&id).unwrap_or_default();
            let mut accounts: BTreeMap<Address, AccountSetFlow> = BTreeMap::new();
            if let Some(mapping) = set_changes.get(&id) {
                for (account, slot) in mapping.changed(diff) {
                    if let Some(change) = slot.changed(diff) {
                        accounts.insert(
                            account,
                            AccountSetFlow {
                                change: Some(change),
                                stored: Some(change.after),
                                last_event: None,
                            },
                        );
                    }
                }
            }
            for (account, value) in ev.last {
                let entry = accounts.entry(account).or_insert_with(|| AccountSetFlow {
                    change: None,
                    stored: reader.read(&registry.policy_set[id][account]),
                    last_event: None,
                });
                entry.last_event = Some(value);
            }
            sets.push(SetFlow {
                id,
                policy_type,
                whitelist_events: ev.whitelist,
                blacklist_events: ev.blacklist,
                accounts,
            });
        }

        let mut admin_ids: BTreeSet<u64> = record_changes
            .iter()
            .filter_map(|(&id, handler)| handler.base.admin.changed(diff).map(|_| id))
            .collect();
        admin_ids.extend(admin_events.keys().copied());
        let mut admins = Vec::with_capacity(admin_ids.len());
        for id in admin_ids {
            let slot = &registry.policy_records[id].base.admin;
            let change = slot.changed(diff);
            let stored = change.map(|c| c.after).or_else(|| reader.read(slot));
            admins.push(AdminFlow {
                id,
                change,
                stored,
                last_event: admin_events.get(&id).copied(),
            });
        }

        let calls = calls::read(reader, diff).unwrap_or_default();

        Self {
            is_tx: diff.ran.tx().is_some(),
            counter,
            created_ids,
            records,
            sets,
            admins,
            calls,
        }
    }
}

/// Storage writes to a single policy ID in a step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordFlow {
    /// The policy ID written.
    pub id: u64,
    /// Whether `policy_set[id]` was written.
    pub set_written: bool,
    /// Change to `base.policy_type`, if any.
    pub type_change: Option<Change<u8>>,
    /// Change to `base.admin`, if any.
    pub admin_change: Option<Change<Address>>,
    /// Policy type before the step.
    pub before_type: Option<u8>,
    /// Policy type after the step.
    pub after_type: Option<u8>,
    /// Policy admin after the step.
    pub after_admin: Option<Address>,
    /// Whether any field of `compound` changed.
    pub compound_changed: bool,
    /// Compound sub-policy IDs `[sender, recipient, mint_recipient]` after the step.
    pub compound_after: Option<[u64; 3]>,
    /// Compound sub-policy IDs announced by `CompoundPolicyCreated` in the step, if any.
    pub compound_event: Option<[u64; 3]>,
    /// Stored policy types of the three sub-policies (`None` for built-ins or absent state).
    pub sub_types: [Option<u8>; 3],
}

/// Membership set changes and events for one policy in a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetFlow {
    /// The policy ID.
    pub id: u64,
    /// Stored policy type after the step.
    pub policy_type: Option<u8>,
    /// Number of `WhitelistUpdated` events emitted for this policy.
    pub whitelist_events: usize,
    /// Number of `BlacklistUpdated` events emitted for this policy.
    pub blacklist_events: usize,
    /// Per-account membership changes and final event values.
    pub accounts: BTreeMap<Address, AccountSetFlow>,
}

/// Membership change and event outcome for one `(policy, account)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountSetFlow {
    /// Storage change to `policy_set[id][account]`, if the bit flipped.
    pub change: Option<Change<bool>>,
    /// Stored membership boolean after the step.
    pub stored: Option<bool>,
    /// Last `allowed`/`restricted` value emitted by an event in the step.
    pub last_event: Option<bool>,
}

/// Admin changes and `PolicyAdminUpdated` events for one policy in a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminFlow {
    /// The policy ID.
    pub id: u64,
    /// Storage change to `base.admin`, if it changed.
    pub change: Option<Change<Address>>,
    /// Stored admin after the step.
    pub stored: Option<Address>,
    /// Last `admin` emitted by `PolicyAdminUpdated` in the step.
    pub last_event: Option<Address>,
}

#[derive(Default)]
struct SetEventSummary {
    whitelist: usize,
    blacklist: usize,
    last: BTreeMap<Address, bool>,
}

/// Whether `ty` is a simple policy type (`WHITELIST` or `BLACKLIST`).
pub(crate) const fn is_simple_type(ty: u8) -> bool {
    ty == PolicyType::WHITELIST as u8 || ty == PolicyType::BLACKLIST as u8
}

/// Whether `id` is a built-in policy ID (0 or 1).
pub(crate) const fn is_builtin(id: u64) -> bool {
    id == REJECT_ALL_POLICY_ID || id == ALLOW_ALL_POLICY_ID
}

/// Decodes the TIP-403 policy events (excluding receive-policy updates) from `logs`.
pub(crate) fn policy_events<'a>(
    logs: impl IntoIterator<Item = &'a Log>,
) -> Vec<ITIP403RegistryEvents> {
    logs.into_iter()
        .filter_map(|log| ITIP403RegistryEvents::decode_raw_log(log.topics(), &log.data.data).ok())
        .filter(|event| !matches!(event, ITIP403RegistryEvents::ReceivePolicyUpdated(_)))
        .collect()
}

/// Whether `diff` touched policy-registry state, events, or committed policy-mutating calls.
fn policy_touched(diff: &Diff) -> bool {
    let registry = TIP403Registry::new();
    registry.policy_id_counter.changed(diff).is_some()
        || !registry.policy_records.changed(diff).is_empty()
        || !registry.policy_set.changed(diff).is_empty()
        || !policy_events(diff.logs_from(TIP403_REGISTRY_ADDRESS)).is_empty()
        || diff
            .calls_to(TIP403_REGISTRY_ADDRESS)
            .any(|frame| frame.committed && calls::is_policy_call(frame))
}

/// Reads `compound` sub-policy IDs after the step.
fn read_compound_subs<R: Reader>(reader: &mut R, diff: &Diff, id: u64) -> Option<[u64; 3]> {
    let compound = &TIP403Registry::new().policy_records[id].compound;
    Some([
        model::around(reader, diff, &compound.sender_policy_id)?.after,
        model::around(reader, diff, &compound.recipient_policy_id)?.after,
        model::around(reader, diff, &compound.mint_recipient_policy_id)?.after,
    ])
}

/// Builds probe targets from a step's `flows` and `holders`.
fn probe_at_step<R: Reader>(reader: &mut R, flows: &Flows, holders: &[Address]) -> probe::At {
    let eff_after = flows.counter.map(|c| c.after.max(2));
    let mut ids: BTreeSet<u64> = flows
        .created_ids
        .iter()
        .copied()
        .chain(flows.records.iter().map(|r| r.id))
        .chain(flows.sets.iter().map(|s| s.id))
        .chain(flows.admins.iter().map(|a| a.id))
        .filter(|&id| id >= 2 && eff_after.is_none_or(|c| id < c))
        .collect();
    if let Some(c) = flows.counter {
        let before = c.before.max(2);
        let after = c.after.max(2);
        for id in before..after.min(before.saturating_add(MAX_PROBED_POLICIES as u64)) {
            ids.insert(id);
        }
    }

    let mut touched_accounts: BTreeMap<u64, Vec<Address>> = BTreeMap::new();
    for set in &flows.sets {
        let list: Vec<Address> = set
            .accounts
            .keys()
            .copied()
            .filter(|&a| a != RECEIVE_POLICY_GUARD_ADDRESS)
            .take(MAX_PROBED_ACCOUNTS - 1)
            .collect();
        touched_accounts.insert(set.id, list);
    }

    build_probe_at(
        reader,
        eff_after,
        ids.into_iter().take(MAX_PROBED_POLICIES),
        &touched_accounts,
        holders,
    )
}

/// Builds probe targets for a standalone state check.
fn probe_at_state<R: Reader>(reader: &mut R, holders: &[Address]) -> probe::At {
    let registry = TIP403Registry::new();
    let counter = reader.read(&registry.policy_id_counter).map(|c| c.max(2));
    let ids = counter
        .map(|c| c.saturating_sub(8).max(2)..c)
        .into_iter()
        .flatten();
    build_probe_at(reader, counter, ids, &BTreeMap::new(), holders)
}

/// Populates `probe::At` with stored metadata and membership reads for each sampled policy.
fn build_probe_at<R: Reader>(
    reader: &mut R,
    counter: Option<u64>,
    ids: impl IntoIterator<Item = u64>,
    touched_accounts: &BTreeMap<u64, Vec<Address>>,
    holders: &[Address],
) -> probe::At {
    let registry = TIP403Registry::new();
    let extra_holder = holders
        .iter()
        .copied()
        .find(|&a| a != RECEIVE_POLICY_GUARD_ADDRESS && a != probe::PROBE_ACCOUNT);
    let mut policies = Vec::new();

    for id in ids {
        let handler = &registry.policy_records[id];
        let policy_type = reader.read(&handler.base.policy_type);
        let admin = reader.read(&handler.base.admin);
        let compound = if policy_type == Some(PolicyType::COMPOUND as u8) {
            match (
                reader.read(&handler.compound.sender_policy_id),
                reader.read(&handler.compound.recipient_policy_id),
                reader.read(&handler.compound.mint_recipient_policy_id),
            ) {
                (Some(s), Some(r), Some(m)) => Some([s, r, m]),
                _ => None,
            }
        } else {
            None
        };

        let mut accounts = Vec::new();
        if let Some(list) = touched_accounts.get(&id) {
            accounts.extend(list.iter().copied());
        }
        if !accounts.contains(&probe::PROBE_ACCOUNT) && accounts.len() < MAX_PROBED_ACCOUNTS {
            accounts.push(probe::PROBE_ACCOUNT);
        }
        if let Some(holder) = extra_holder
            && !accounts.contains(&holder)
            && accounts.len() < MAX_PROBED_ACCOUNTS
        {
            accounts.push(holder);
        }

        let mut stored_set = BTreeMap::new();
        if policy_type.is_some_and(is_simple_type) {
            for &account in &accounts {
                if let Some(in_set) = reader.read(&registry.policy_set[id][account]) {
                    stored_set.insert(account, in_set);
                }
            }
        }

        policies.push(probe::TargetPolicy {
            id,
            policy_type,
            admin,
            compound,
            accounts,
            stored_set,
        });
    }

    probe::At { counter, policies }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::address;
    use test_case::test_case;

    use crate::{Report, TempoHardfork};

    const ALICE: Address = address!("0x000000000000000000000000000000000000a11c");
    const BOB: Address = address!("0x0000000000000000000000000000000000000b0b");

    fn empty_flows() -> Flows {
        Flows {
            is_tx: true,
            counter: None,
            created_ids: Vec::new(),
            records: Vec::new(),
            sets: Vec::new(),
            admins: Vec::new(),
            calls: Vec::new(),
        }
    }

    fn judged(id: &str, flows: &Flows, spec: Option<TempoHardfork>) -> (u64, u64) {
        let mut report = Report::default();
        report.run(CHECKS, flows, spec.as_ref());
        let counts = report.counts[id];
        (counts.armed, counts.fired)
    }

    #[test_case(0, 3, vec![2] => (1, 0) ; "first policy from genesis")]
    #[test_case(2, 4, vec![2, 3] => (1, 0) ; "two sequential policies")]
    #[test_case(3, 2, vec![] => (1, 1) ; "counter decreased")]
    #[test_case(2, 3, vec![3] => (1, 1) ; "wrong created id")]
    #[test_case(2, 3, vec![] => (1, 1) ; "missing creation event")]
    #[test_case(2, 2, vec![2] => (1, 1) ; "event without counter increment")]
    #[test_case(2, u64::MAX, vec![] => (1, 1) ; "huge counter jump")]
    fn counter_check_judges_monotonicity_and_created_ids(
        before: u64,
        after: u64,
        created_ids: Vec<u64>,
    ) -> (u64, u64) {
        let flows = Flows {
            counter: Some(Change { before, after }),
            created_ids,
            ..empty_flows()
        };
        judged(COUNTER, &flows, Some(TempoHardfork::T2))
    }

    #[test_case(RecordFlow { id: 0, ..Default::default() } => (1, 1) ; "builtin 0 written")]
    #[test_case(RecordFlow { id: 1, set_written: true, ..Default::default() } => (1, 1) ; "builtin 1 set written")]
    #[test_case(RecordFlow { id: 5, after_type: Some(0), after_admin: Some(ALICE), ..Default::default() } => (1, 1) ; "uncreated policy written")]
    #[test_case(RecordFlow { id: 2, type_change: Some(Change { before: 0, after: 1 }), before_type: Some(0), after_type: Some(1), after_admin: Some(ALICE), ..Default::default() } => (1, 1) ; "existing policy type mutated")]
    #[test_case(RecordFlow { id: 2, admin_change: Some(Change { before: ALICE, after: BOB }), before_type: Some(0), after_type: Some(0), after_admin: Some(BOB), ..Default::default() } => (1, 0) ; "simple policy admin transfer")]
    #[test_case(RecordFlow { id: 2, admin_change: Some(Change { before: Address::ZERO, after: ALICE }), before_type: Some(2), after_type: Some(2), after_admin: Some(ALICE), ..Default::default() } => (1, 1) ; "compound admin mutated")]
    #[test_case(RecordFlow { id: 2, before_type: Some(2), after_type: Some(2), after_admin: Some(Address::ZERO), compound_changed: true, ..Default::default() } => (1, 1) ; "compound sub policies mutated")]
    #[test_case(RecordFlow { id: 2, set_written: true, before_type: Some(2), after_type: Some(2), after_admin: Some(Address::ZERO), ..Default::default() } => (1, 1) ; "compound set written")]
    #[test_case(RecordFlow { id: 3, type_change: Some(Change { before: 0, after: 2 }), before_type: Some(0), after_type: Some(2), after_admin: Some(Address::ZERO), compound_changed: true, ..Default::default() } => (1, 0) ; "newly created compound policy")]
    fn immutable_check_guards_builtins_types_and_compounds(record: RecordFlow) -> (u64, u64) {
        let flows = Flows {
            counter: Some(Change {
                before: 3,
                after: 4,
            }),
            records: vec![record],
            ..empty_flows()
        };
        judged(IMMUTABLE, &flows, Some(TempoHardfork::T2))
    }

    #[test_case([0, 1, 2], Some([0, 1, 2]), [None, None, Some(0)] => (1, 0) ; "builtins and simple")]
    #[test_case([0, 1, 2], Some([1, 0, 2]), [None, None, Some(0)] => (1, 1) ; "swapped compound sub policies")]
    #[test_case([2, 1, 0], None, [Some(2), None, None] => (1, 1) ; "nested compound")]
    #[test_case([4, 1, 0], None, [Some(0), None, None] => (1, 1) ; "future sub policy")]
    fn compound_refs_allows_only_prior_builtins_or_simple_policies(
        subs: [u64; 3],
        compound_event: Option<[u64; 3]>,
        sub_types: [Option<u8>; 3],
    ) -> (u64, u64) {
        let flows = Flows {
            counter: Some(Change {
                before: 4,
                after: 5,
            }),
            records: vec![RecordFlow {
                id: 4,
                set_written: false,
                type_change: Some(Change {
                    before: 0,
                    after: PolicyType::COMPOUND as u8,
                }),
                admin_change: None,
                before_type: Some(0),
                after_type: Some(PolicyType::COMPOUND as u8),
                after_admin: Some(Address::ZERO),
                compound_changed: true,
                compound_after: Some(subs),
                compound_event,
                sub_types,
            }],
            ..empty_flows()
        };
        judged(COMPOUND_REFS, &flows, Some(TempoHardfork::T2))
    }
}
