//! The TIP-403 storage-diff, event, and call invariants.

use std::fmt;

use invariants_core::{check, ensure};

use super::{AdminFlow, Flows, PolicyType, RecordFlow, SetFlow, calls, is_builtin, is_simple_type};
use crate::{Check, Checked, TempoHardfork, Verdict};

pub const COUNTER: &str = "TEMPO-TIP403-COUNTER";
pub const IMMUTABLE: &str = "TEMPO-TIP403-IMMUTABLE";
pub const COMPOUND_REFS: &str = "TEMPO-TIP403-COMPOUND-REFS";
pub const SET_EVENTS: &str = "TEMPO-TIP403-SET-EVENTS";
pub const ADMIN_EVENTS: &str = "TEMPO-TIP403-ADMIN-EVENTS";
pub const CALL: &str = "TEMPO-TIP403-CALL";

/// Checks over a step's writes, events, and committed calls to the TIP-403 registry.
pub const CHECKS: &[Check<Flows>] = &[
    check! {
        id: COUNTER,
        doc: "The policy ID counter never decreases, starts at 2, and grows by one for each policy created, assigning sequential IDs from its prior value.",
        covers: ["TEMPO-REG1", "TEMPO-REG2", "TEMPO-REG15"],
        judge: |f: &Flows| {
            let c = f.counter?;
            if c.before == c.after && f.created_ids.is_empty() {
                return None;
            }
            if c.after < c.before {
                return Some(Verdict::Broken(format!(
                    "policyIdCounter decreased: {} -> {}",
                    c.before, c.after
                )));
            }
            let eff_before = c.before.max(2);
            let eff_after = c.after.max(2);
            if c.after != c.before && c.after < eff_before {
                return Some(Verdict::Broken(format!(
                    "policyIdCounter written below 2: {} -> {}",
                    c.before, c.after
                )));
            }
            if !f.is_tx {
                return Some(Verdict::Holds);
            }
            let expected_len = eff_after - eff_before;
            ensure!(
                f.created_ids.len() as u64 == expected_len
                    && f.created_ids.iter().copied().eq(eff_before..eff_after),
                "policyIdCounter {} -> {} expects {expected_len} sequential IDs from {eff_before}, creation events emitted {:?}",
                c.before,
                c.after,
                f.created_ids
            )
        },
    },
    check! {
        id: IMMUTABLE,
        doc: "Built-in policies 0 and 1 and uncreated policy IDs are never written, a policy's type never changes once created, and a compound policy keeps zero admin, immutable sub-policies, and no membership entries.",
        covers: ["TEMPO-REG16", "TEMPO-REG17", "TEMPO-REG18", "TEMPO-1015-2"],
        over: |f: &Flows| f.records.iter(),
        judge: |f, r| {
            if is_builtin(r.id) {
                return Some(Verdict::Broken(format!(
                    "built-in policy {} was written",
                    r.id
                )));
            }
            let c = f.counter?;
            let eff_before = c.before.max(2);
            let eff_after = c.after.max(2);
            if r.id >= eff_after {
                return Some(Verdict::Broken(format!(
                    "uncreated policy {} written with counter {eff_after}",
                    r.id
                )));
            }
            let existed = r.id < eff_before;
            if existed {
                if let Some(change) = r.type_change {
                    return Some(Verdict::Broken(format!(
                        "policy type changed: {} -> {}",
                        change.before, change.after
                    )));
                }
                if r.before_type == Some(PolicyType::COMPOUND as u8) {
                    if let Some(change) = r.admin_change {
                        return Some(Verdict::Broken(format!(
                            "compound policy admin changed: {} -> {}",
                            change.before, change.after
                        )));
                    }
                    if r.compound_changed {
                        return Some(Verdict::Broken(
                            "compound policy sub-policies changed".to_string(),
                        ));
                    }
                }
            }
            if r.after_type == Some(PolicyType::COMPOUND as u8) {
                if let Some(admin) = r.after_admin
                    && !admin.is_zero()
                {
                    return Some(Verdict::Broken(format!(
                        "compound policy has non-zero admin {admin}"
                    )));
                }
                if r.set_written {
                    return Some(Verdict::Broken(
                        "compound policy membership set was written".to_string(),
                    ));
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: COMPOUND_REFS,
        doc: "Every compound policy references only existing built-in (0 or 1) or simple (whitelist or blacklist) sub-policies, never a compound or uncreated policy.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-1", "TEMPO-1015-3", "TEMPO-1015-6"],
        since: TempoHardfork::T2,
        over: |f: &Flows| {
            f.records
                .iter()
                .filter(|r| r.after_type == Some(PolicyType::COMPOUND as u8))
        },
        judge: |_, r| {
            let subs = r.compound_after?;
            if let Some(ev_subs) = r.compound_event
                && subs != ev_subs
            {
                return Some(Verdict::Broken(format!(
                    "stored compound sub-policies {subs:?} != CompoundPolicyCreated {ev_subs:?}"
                )));
            }
            let labels = ["sender", "recipient", "mintRecipient"];
            for ((label, sub), sub_type) in labels.into_iter().zip(subs).zip(r.sub_types) {
                if sub >= r.id {
                    return Some(Verdict::Broken(format!(
                        "{label} sub-policy {sub} did not exist before compound policy {}",
                        r.id
                    )));
                }
                if !is_builtin(sub) {
                    let ty = sub_type?;
                    if !is_simple_type(ty) {
                        return Some(Verdict::Broken(format!(
                            "{label} sub-policy {sub} has non-simple type {ty}"
                        )));
                    }
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: SET_EVENTS,
        doc: "Every change to a policy's membership set matches its `WhitelistUpdated` or `BlacklistUpdated` events, using only the event kind that matches the policy's type.",
        covers: [
            "TEMPO-REG5",
            "TEMPO-REG8",
            "TEMPO-REG9",
            "TEMPO-REG10",
            "TEMPO-REG19",
        ],
        when: |f: &Flows| f.is_tx,
        over: |f: &Flows| f.sets.iter(),
        judge: |_, s| {
            if let Some(ty) = s.policy_type {
                if ty == PolicyType::WHITELIST as u8 && s.blacklist_events > 0 {
                    return Some(Verdict::Broken(format!(
                        "whitelist policy emitted {} BlacklistUpdated events",
                        s.blacklist_events
                    )));
                }
                if ty == PolicyType::BLACKLIST as u8 && s.whitelist_events > 0 {
                    return Some(Verdict::Broken(format!(
                        "blacklist policy emitted {} WhitelistUpdated events",
                        s.whitelist_events
                    )));
                }
                if ty == PolicyType::COMPOUND as u8
                    && (s.whitelist_events > 0 || s.blacklist_events > 0)
                {
                    return Some(Verdict::Broken(format!(
                        "compound policy emitted {} whitelist and {} blacklist events",
                        s.whitelist_events, s.blacklist_events
                    )));
                }
            }
            for (account, acc) in &s.accounts {
                match (acc.change, acc.last_event, acc.stored) {
                    (Some(change), None, _) => {
                        return Some(Verdict::Broken(format!(
                            "{account} changed {} -> {} without an event",
                            change.before, change.after
                        )));
                    }
                    (Some(change), Some(ev), _) if ev != change.after => {
                        return Some(Verdict::Broken(format!(
                            "{account} changed {} -> {}, last event said {ev}",
                            change.before, change.after
                        )));
                    }
                    (None, Some(ev), Some(stored)) if ev != stored => {
                        return Some(Verdict::Broken(format!(
                            "{account} stored {stored}, last event said {ev}"
                        )));
                    }
                    _ => {}
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: ADMIN_EVENTS,
        doc: "Every policy admin change matches its `PolicyAdminUpdated` events.",
        covers: ["TEMPO-REG4", "TEMPO-REG6"],
        when: |f: &Flows| f.is_tx,
        over: |f: &Flows| f.admins.iter(),
        judge: |_, a| match (a.change, a.last_event, a.stored) {
            (Some(change), None, _) => Some(Verdict::Broken(format!(
                "admin changed {} -> {} without PolicyAdminUpdated",
                change.before, change.after
            ))),
            (Some(change), Some(ev), _) => ensure!(
                ev == change.after,
                "admin changed {} -> {}, last PolicyAdminUpdated said {ev}",
                change.before,
                change.after
            ),
            (None, Some(ev), Some(stored)) => ensure!(
                ev == stored,
                "admin stored {stored}, last PolicyAdminUpdated said {ev}"
            ),
            _ => None,
        },
    },
    check! {
        id: CALL,
        doc: "Each committed policy creation returns its created ID and emits its creation, initial-account and admin events, and each admin, whitelist or blacklist update is called by the policy's current admin, matches its policy type, and emits its matching event.",
        covers: [
            "TEMPO-REG1",
            "TEMPO-REG2",
            "TEMPO-REG4",
            "TEMPO-REG5",
            "TEMPO-REG6",
            "TEMPO-REG7",
            "TEMPO-REG8",
            "TEMPO-REG9",
            "TEMPO-REG10",
            "TEMPO-1015-1",
            "TEMPO-1015-2",
            "TEMPO-1015-3",
            "TEMPO-1015-6",
        ],
        over: |f: &Flows| f.calls.iter(),
        judge: |_, call| calls::judge(call),
    },
];

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TIP-403 registry")
    }
}

impl fmt::Display for RecordFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy {}", self.id)
    }
}

impl fmt::Display for SetFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy {}", self.id)
    }
}

impl fmt::Display for AdminFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy {}", self.id)
    }
}

impl Checked<TempoHardfork> for Flows {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
