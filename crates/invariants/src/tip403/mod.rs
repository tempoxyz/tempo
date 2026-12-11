//! TIP-403 transfer policy registry and TIP-1015 compound policies: counter monotonicity, policy
//! creation, admin and membership updates, built-in policies 0 and 1, directional authorization
//! equivalence, compound policy delegation, and reward distribution/claim directional checks.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Log};
use alloy_sol_types::SolEventInterface;
use invariants_core::Frame;
use tempo_contracts::precompiles::RECEIVE_POLICY_GUARD_ADDRESS;
use tempo_precompiles::{
    storage::{Slot, Storable},
    tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
};

pub use tempo_contracts::precompiles::{
    ITIP403Registry::{self, ITIP403RegistryEvents, PolicyType},
    TIP403_REGISTRY_ADDRESS,
};

use crate::{
    model::{Reader, Scope},
    storage::{Change, Changed, Diff},
};

mod calls;
mod checks;
pub mod probe;
pub mod rewards;

pub use checks::{ADMIN_EVENTS, CALL, CHECKS, COMPOUND_REFS, COUNTER, IMMUTABLE, SET_EVENTS};

/// Counter of TIP-403 registry view or probe reads that failed unexpectedly.
pub const VIEW: &str = "TEMPO-TIP403-VIEW";

const MAX_PROBED_POLICIES: usize = 16;
const MAX_PROBED_ACCOUNTS: usize = 16;

/// Checks TIP-403 registry storage diffs, events, committed calls, view/rejection probes, and
/// TIP-1015 reward distribution/claim directional authorization.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if let Some(diff) = scope.diff {
        rewards::check(reader, diff);
        if let Some(flows) = Flows::read(reader, diff) {
            let at = probe_at_step(reader, &flows, scope.holders);
            reader.run(CHECKS, &flows);
            reader.probe::<probe::PolicyProbe>(&at, TIP403_REGISTRY_ADDRESS, VIEW);
        }
        return;
    }

    if !(scope.selected)(&TIP403_REGISTRY_ADDRESS) {
        return;
    }
    let counter = reader
        .read(&TIP403Registry::new().policy_id_counter)
        .map(|c| c.max(2));
    let ids = counter
        .map(|c| c.saturating_sub(8).max(2)..c)
        .into_iter()
        .flatten();
    let at = build_probe_at(reader, counter, ids, &[], scope.holders);
    reader.probe::<probe::PolicyProbe>(&at, TIP403_REGISTRY_ADDRESS, VIEW);
}

/// What a step changed in the TIP-403 registry's policy state, events, and committed calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flows {
    is_tx: bool,
    counter: Option<Change<u64>>,
    created_ids: Vec<u64>,
    records: Vec<RecordFlow>,
    sets: Vec<SetFlow>,
    admins: Vec<AdminFlow>,
    calls: Vec<calls::RegistryCall>,
}

impl Flows {
    /// Reads the registry's policy diff, events, and committed calls, returning `None` when the
    /// step did not touch policy-registry state, policy events, or committed policy calls.
    fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Option<Self> {
        let has_writes = diff.contracts().any(|c| c == TIP403_REGISTRY_ADDRESS);
        let has_logs = diff.logs_from(TIP403_REGISTRY_ADDRESS).next().is_some();
        let has_calls = diff
            .calls_to(TIP403_REGISTRY_ADDRESS)
            .any(|f| f.committed && calls::is_policy_call(f));
        if !has_writes && !has_logs && !has_calls {
            return None;
        }

        let registry = TIP403Registry::new();
        let counter_changed = registry.policy_id_counter.changed(diff).is_some();
        let record_ids: Vec<u64> = registry
            .policy_records
            .changed(diff)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let set_changes: BTreeMap<u64, _> = registry.policy_set.changed(diff).into_iter().collect();

        let mut created_ids = Vec::new();
        let mut set_events: BTreeMap<u64, SetEventSummary> = BTreeMap::new();
        let mut admin_events: BTreeMap<u64, Address> = BTreeMap::new();
        let mut compound_events: BTreeMap<u64, [u64; 3]> = BTreeMap::new();
        for event in policy_events(diff.logs_from(TIP403_REGISTRY_ADDRESS)) {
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

        let calls = if has_calls {
            calls::read(reader, diff)
        } else {
            Vec::new()
        };
        if !counter_changed
            && record_ids.is_empty()
            && set_changes.is_empty()
            && created_ids.is_empty()
            && set_events.is_empty()
            && admin_events.is_empty()
            && calls.is_empty()
        {
            return None;
        }

        let written_ids: BTreeSet<u64> = record_ids
            .into_iter()
            .chain(set_changes.keys().copied())
            .collect();
        let mut records = Vec::with_capacity(written_ids.len());
        for id in written_ids {
            let handler = &registry.policy_records[id];
            let policy_type = around(reader, diff, &handler.base.policy_type);
            let admin = around(reader, diff, &handler.base.admin);
            let compound_changed = handler.compound.sender_policy_id.changed(diff).is_some()
                || handler.compound.recipient_policy_id.changed(diff).is_some()
                || handler
                    .compound
                    .mint_recipient_policy_id
                    .changed(diff)
                    .is_some();

            let (compound_after, sub_types) = if policy_type
                .is_some_and(|c| c.after == PolicyType::COMPOUND as u8)
            {
                let subs = read_compound_subs(reader, diff, id);
                let types = subs.map_or([None; 3], |ids| {
                    ids.map(|sub| {
                        (sub >= 2)
                            .then(|| reader.read(&registry.policy_records[sub].base.policy_type))
                            .flatten()
                    })
                });
                (subs, types)
            } else {
                (None, [None; 3])
            };

            records.push(RecordFlow {
                id,
                set_written: set_changes.contains_key(&id),
                policy_type,
                admin,
                compound_changed,
                compound_after,
                compound_event: compound_events.get(&id).copied(),
                sub_types,
            });
        }

        let set_ids: BTreeSet<u64> = set_changes
            .keys()
            .copied()
            .chain(set_events.keys().copied())
            .collect();
        let mut sets = Vec::with_capacity(set_ids.len());
        for id in set_ids {
            let ev = set_events.remove(&id).unwrap_or_default();
            let mut accounts: BTreeMap<Address, AccountSetFlow> = BTreeMap::new();
            if let Some(mapping) = set_changes.get(&id) {
                for (account, slot) in mapping.changed(diff) {
                    if let Some(change) = slot.changed(diff) {
                        accounts.insert(
                            account,
                            AccountSetFlow {
                                in_set: Some(change),
                                last_event: None,
                            },
                        );
                    }
                }
            }
            for (account, value) in ev.last {
                accounts
                    .entry(account)
                    .or_insert_with(|| AccountSetFlow {
                        in_set: around(reader, diff, &registry.policy_set[id][account]),
                        last_event: None,
                    })
                    .last_event = Some(value);
            }
            sets.push(SetFlow {
                id,
                policy_type: reader.read(&registry.policy_records[id].base.policy_type),
                whitelist_events: ev.whitelist,
                blacklist_events: ev.blacklist,
                accounts,
            });
        }

        let mut admins: Vec<AdminFlow> = records
            .iter()
            .filter(|r| r.admin.is_some_and(|a| a.before != a.after))
            .map(|r| AdminFlow {
                id: r.id,
                admin: r.admin,
                last_event: admin_events.remove(&r.id),
            })
            .collect();
        for (id, last_event) in admin_events {
            admins.push(AdminFlow {
                id,
                admin: around(reader, diff, &registry.policy_records[id].base.admin),
                last_event: Some(last_event),
            });
        }

        Some(Self {
            is_tx: diff.ran.tx().is_some(),
            counter: around(reader, diff, &registry.policy_id_counter),
            created_ids,
            records,
            sets,
            admins,
            calls,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RecordFlow {
    id: u64,
    set_written: bool,
    policy_type: Option<Change<u8>>,
    admin: Option<Change<Address>>,
    compound_changed: bool,
    compound_after: Option<[u64; 3]>,
    compound_event: Option<[u64; 3]>,
    sub_types: [Option<u8>; 3],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SetFlow {
    id: u64,
    policy_type: Option<u8>,
    whitelist_events: usize,
    blacklist_events: usize,
    accounts: BTreeMap<Address, AccountSetFlow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccountSetFlow {
    in_set: Option<Change<bool>>,
    last_event: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdminFlow {
    id: u64,
    admin: Option<Change<Address>>,
    last_event: Option<Address>,
}

#[derive(Default)]
struct SetEventSummary {
    whitelist: usize,
    blacklist: usize,
    last: BTreeMap<Address, bool>,
}

const fn is_simple_type(ty: u8) -> bool {
    ty == PolicyType::WHITELIST as u8 || ty == PolicyType::BLACKLIST as u8
}

const fn is_builtin(id: u64) -> bool {
    id == REJECT_ALL_POLICY_ID || id == ALLOW_ALL_POLICY_ID
}

/// `slot`'s value before and after the step, `None` when the state lacks it.
fn around<R: Reader, T: Storable + Copy>(
    reader: &mut R,
    diff: &Diff,
    slot: &Slot<T>,
) -> Option<Change<T>> {
    slot.changed(diff).or_else(|| {
        reader.read(slot).map(|value| Change {
            before: value,
            after: value,
        })
    })
}

/// Decodes TIP-403 policy events (excluding receive-policy updates) lazily from `logs`.
fn policy_events<'a>(
    logs: impl IntoIterator<Item = &'a Log> + 'a,
) -> impl Iterator<Item = ITIP403RegistryEvents> + 'a {
    logs.into_iter()
        .filter_map(|log| ITIP403RegistryEvents::decode_raw_log(log.topics(), &log.data.data).ok())
        .filter(|event| !matches!(event, ITIP403RegistryEvents::ReceivePolicyUpdated(_)))
}

/// Decodes TIP-403 registry events before `frame` in reverse order, without allocating.
fn prior_events<'a>(
    diff: &'a Diff,
    frame: &Frame,
) -> impl Iterator<Item = ITIP403RegistryEvents> + 'a {
    policy_events(
        diff.logs
            .get(..frame.logs.start)
            .unwrap_or_default()
            .iter()
            .rev()
            .filter(|log| log.address == TIP403_REGISTRY_ADDRESS),
    )
}

fn read_compound_subs<R: Reader>(reader: &mut R, diff: &Diff, id: u64) -> Option<[u64; 3]> {
    let compound = &TIP403Registry::new().policy_records[id].compound;
    Some([
        around(reader, diff, &compound.sender_policy_id)?.after,
        around(reader, diff, &compound.recipient_policy_id)?.after,
        around(reader, diff, &compound.mint_recipient_policy_id)?.after,
    ])
}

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
        ids.extend(
            before
                ..c.after
                    .max(2)
                    .min(before.saturating_add(MAX_PROBED_POLICIES as u64)),
        );
    }
    build_probe_at(
        reader,
        eff_after,
        ids.into_iter().take(MAX_PROBED_POLICIES),
        &flows.sets,
        holders,
    )
}

fn build_probe_at<R: Reader>(
    reader: &mut R,
    counter: Option<u64>,
    ids: impl IntoIterator<Item = u64>,
    sets: &[SetFlow],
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

        let mut accounts: Vec<Address> = sets
            .iter()
            .find(|s| s.id == id)
            .into_iter()
            .flat_map(|s| s.accounts.keys().copied())
            .filter(|&a| a != RECEIVE_POLICY_GUARD_ADDRESS)
            .take(MAX_PROBED_ACCOUNTS - 1)
            .collect();
        for candidate in [Some(probe::PROBE_ACCOUNT), extra_holder]
            .into_iter()
            .flatten()
        {
            if !accounts.contains(&candidate) && accounts.len() < MAX_PROBED_ACCOUNTS {
                accounts.push(candidate);
            }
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

    use crate::{MIN_JUDGED_HARDFORK, Report};

    const ALICE: Address = address!("0x000000000000000000000000000000000000a11c");
    const BOB: Address = address!("0x0000000000000000000000000000000000000b0b");

    fn judged(id: &str, flows: &Flows) -> (u64, u64) {
        let mut report = Report::default();
        report.run(CHECKS, flows, Some(&MIN_JUDGED_HARDFORK));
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
            is_tx: true,
            counter: Some(Change { before, after }),
            created_ids,
            ..Default::default()
        };
        judged(COUNTER, &flows)
    }

    const fn same<T: Copy>(v: T) -> Option<Change<T>> {
        Some(Change {
            before: v,
            after: v,
        })
    }

    #[test_case(RecordFlow { id: 0, ..Default::default() } => (1, 1) ; "builtin 0 written")]
    #[test_case(RecordFlow { id: 1, set_written: true, ..Default::default() } => (1, 1) ; "builtin 1 set written")]
    #[test_case(RecordFlow { id: 5, policy_type: same(0), admin: same(ALICE), ..Default::default() } => (1, 1) ; "uncreated policy written")]
    #[test_case(RecordFlow { id: 2, policy_type: Some(Change { before: 0, after: 1 }), admin: same(ALICE), ..Default::default() } => (1, 1) ; "existing policy type mutated")]
    #[test_case(RecordFlow { id: 2, policy_type: same(0), admin: Some(Change { before: ALICE, after: BOB }), ..Default::default() } => (1, 0) ; "simple policy admin transfer")]
    #[test_case(RecordFlow { id: 2, policy_type: same(2), admin: Some(Change { before: Address::ZERO, after: ALICE }), ..Default::default() } => (1, 1) ; "compound admin mutated")]
    #[test_case(RecordFlow { id: 2, policy_type: same(2), admin: same(Address::ZERO), compound_changed: true, ..Default::default() } => (1, 1) ; "compound sub policies mutated")]
    #[test_case(RecordFlow { id: 2, set_written: true, policy_type: same(2), admin: same(Address::ZERO), ..Default::default() } => (1, 1) ; "compound set written")]
    #[test_case(RecordFlow { id: 3, policy_type: Some(Change { before: 0, after: 2 }), admin: same(Address::ZERO), compound_changed: true, ..Default::default() } => (1, 0) ; "newly created compound policy")]
    fn immutable_check_guards_builtins_types_and_compounds(record: RecordFlow) -> (u64, u64) {
        let flows = Flows {
            is_tx: true,
            counter: Some(Change {
                before: 3,
                after: 4,
            }),
            records: vec![record],
            ..Default::default()
        };
        judged(IMMUTABLE, &flows)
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
            is_tx: true,
            counter: Some(Change {
                before: 4,
                after: 5,
            }),
            records: vec![RecordFlow {
                id: 4,
                policy_type: Some(Change {
                    before: 0,
                    after: PolicyType::COMPOUND as u8,
                }),
                admin: same(Address::ZERO),
                compound_changed: true,
                compound_after: Some(subs),
                compound_event,
                sub_types,
                ..Default::default()
            }],
            ..Default::default()
        };
        judged(COMPOUND_REFS, &flows)
    }
}
