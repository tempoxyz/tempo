//! View and rejection probes against the TIP-403 registry on a throwaway copy of the state after
//! a step.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::Address;
use alloy_sol_types::SolCall;
use invariants_core::{Answers, Handle, Outcome, Probe, Simulate, check, ensure, ensure_eq};
use tempo_contracts::precompiles::ITIP403Registry::{
    ITIP403RegistryErrors::{
        self, IncompatiblePolicyType, PolicyNotFound, PolicyNotSimple, Unauthorized,
    },
    PolicyType, compoundPolicyDataCall, createCompoundPolicyCall, isAuthorizedCall,
    isAuthorizedMintRecipientCall, isAuthorizedRecipientCall, isAuthorizedSenderCall,
    modifyPolicyBlacklistCall, modifyPolicyWhitelistCall, policyDataCall, policyExistsCall,
    policyIdCounterCall, setPolicyAdminCall,
};
use tempo_precompiles::tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID};

use super::{TIP403_REGISTRY_ADDRESS as REG, is_simple_type};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const BUILTINS: &str = "TEMPO-TIP403-BUILTINS";
pub const POLICY_VIEWS: &str = "TEMPO-TIP403-POLICY-VIEWS";
pub const COMPOUND_VIEWS: &str = "TEMPO-TIP403-COMPOUND-VIEWS";
pub const NO_COMPOUND_PRE_T2: &str = "TEMPO-TIP403-NO-COMPOUND-PRE-T2";
pub const NON_EXISTENT_AUTH: &str = "TEMPO-TIP403-NON-EXISTENT-AUTH";
pub const NON_EXISTENT_REVERT: &str = "TEMPO-TIP403-NON-EXISTENT-REVERT";
pub const AUTH_SET: &str = "TEMPO-TIP403-AUTH-SET";
pub const SIMPLE_EQUIV: &str = "TEMPO-TIP403-SIMPLE-EQUIV";
pub const AUTH_EQUIV: &str = "TEMPO-TIP403-AUTH-EQUIV";
pub const COMPOUND_DELEGATION: &str = "TEMPO-TIP403-COMPOUND-DELEGATION";
pub const REJECT_MUTATION: &str = "TEMPO-TIP403-REJECT-MUTATION";
pub const REJECT_COMPOUND: &str = "TEMPO-TIP403-REJECT-COMPOUND";

pub(super) const PROBE_ACCOUNT: Address = Address::repeat_byte(0x5a);
const PROBE_ALT: Address = Address::repeat_byte(0x5b);

/// Probe inputs: sampled policies along with their stored metadata and membership values.
#[derive(Debug, Clone)]
pub struct At {
    pub(super) counter: Option<u64>,
    pub(super) policies: Vec<TargetPolicy>,
}

#[derive(Debug, Clone)]
pub(super) struct TargetPolicy {
    pub(super) id: u64,
    pub(super) policy_type: Option<u8>,
    pub(super) admin: Option<Address>,
    pub(super) compound: Option<[u64; 3]>,
    pub(super) accounts: Vec<Address>,
    pub(super) stored_set: BTreeMap<Address, bool>,
}

/// Observations from read-only views and throwaway mutation simulations against the registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyProbe {
    stored_counter: Option<u64>,
    view_counter: Option<Outcome>,
    non_existent_id: Option<u64>,
    builtin_exists: [Option<bool>; 2],
    non_existent_exists: Option<Outcome>,
    non_existent_auth: Option<Outcome>,
    policies: Vec<ProbedPolicy>,
    auths: Vec<AuthCheck>,
    delegations: Vec<DelegationCheck>,
    mutation_rejections: Vec<RejectionProbe>,
    compound_rejections: Vec<RejectionProbe>,
}

impl Probe for PolicyProbe {
    type At<'a> = &'a At;

    fn probe<V: Simulate>(views: &mut V, at: &At) -> Result<Self, ObserveError<V::Error>> {
        let mut batch = Batch::default();
        let h_counter = batch.push(None, REG, &policyIdCounterCall {});
        let h_builtin_exists = [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID]
            .map(|id| batch.push(None, REG, &policyExistsCall { policyId: id }));
        let h_builtin_auth = [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID]
            .map(|id| push_auth(&mut batch, id, PROBE_ACCOUNT));
        let h_non_existent = at.counter.map(|id| {
            (
                batch.push(None, REG, &policyExistsCall { policyId: id }),
                batch.push(
                    None,
                    REG,
                    &isAuthorizedCall {
                        policyId: id,
                        user: PROBE_ACCOUNT,
                    },
                ),
            )
        });

        let mut policy_handles = Vec::with_capacity(at.policies.len());
        let mut auth_handles = Vec::new();
        let mut delegation_handles = Vec::new();
        for target in &at.policies {
            let id = target.id;
            let h_exists = batch.push(None, REG, &policyExistsCall { policyId: id });
            let h_data = batch.push(None, REG, &policyDataCall { policyId: id });
            let h_compound = (target.policy_type == Some(PolicyType::COMPOUND as u8))
                .then(|| batch.push(None, REG, &compoundPolicyDataCall { policyId: id }));
            policy_handles.push((target, h_exists, h_data, h_compound));

            if !target
                .policy_type
                .is_some_and(|t| is_simple_type(t) || t == PolicyType::COMPOUND as u8)
            {
                continue;
            }
            for &account in &target.accounts {
                let auth_idx = auth_handles.len() + 2;
                let h = push_auth(&mut batch, id, account);
                auth_handles.push((
                    id,
                    account,
                    target.policy_type,
                    target.stored_set.get(&account).copied(),
                    h,
                ));
                if let Some(subs) = target.compound {
                    let sub_h = subs.map(|sub| {
                        batch.push(
                            None,
                            REG,
                            &isAuthorizedCall {
                                policyId: sub,
                                user: account,
                            },
                        )
                    });
                    delegation_handles.push((id, account, subs, auth_idx, sub_h));
                }
            }
        }

        let answers = batch.run(views)?;
        let view_counter = answers.outcome(&h_counter).cloned();
        let builtin_exists = h_builtin_exists.map(|h| ret(&answers, &h));
        let (non_existent_id, non_existent_exists, non_existent_auth) =
            if let Some((h_ex, h_au)) = h_non_existent {
                (
                    at.counter,
                    answers.outcome(&h_ex).cloned(),
                    answers.outcome(&h_au).cloned(),
                )
            } else if let Some(id) = view_counter
                .as_ref()
                .and_then(Outcome::returns::<policyIdCounterCall>)
            {
                let mut fb = Batch::default();
                let h_ex = fb.push(None, REG, &policyExistsCall { policyId: id });
                let h_au = fb.push(
                    None,
                    REG,
                    &isAuthorizedCall {
                        policyId: id,
                        user: PROBE_ACCOUNT,
                    },
                );
                let fb_ans = fb.run(views)?;
                (
                    Some(id),
                    fb_ans.outcome(&h_ex).cloned(),
                    fb_ans.outcome(&h_au).cloned(),
                )
            } else {
                (None, None, None)
            };

        let policies = policy_handles
            .into_iter()
            .map(|(target, h_exists, h_data, h_compound)| ProbedPolicy {
                id: target.id,
                stored_type: target.policy_type,
                stored_admin: target.admin,
                stored_compound: target.compound,
                exists: answers.outcome(&h_exists).cloned(),
                view_data: answers.outcome(&h_data).cloned(),
                view_compound: h_compound
                    .as_ref()
                    .and_then(|h| answers.outcome(h).cloned()),
            })
            .collect();

        let mut auths = Vec::with_capacity(2 + auth_handles.len());
        for ((policy_id, ty), h) in [
            (REJECT_ALL_POLICY_ID, PolicyType::WHITELIST as u8),
            (ALLOW_ALL_POLICY_ID, PolicyType::BLACKLIST as u8),
        ]
        .into_iter()
        .zip(h_builtin_auth)
        {
            auths.push(AuthCheck {
                policy_id,
                account: PROBE_ACCOUNT,
                policy_type: Some(ty),
                is_simple: true,
                stored_in_set: None,
                auth: read_auth(&answers, &h),
            });
        }
        for (policy_id, account, policy_type, stored_in_set, h) in auth_handles {
            auths.push(AuthCheck {
                policy_id,
                account,
                policy_type,
                is_simple: policy_type.is_some_and(is_simple_type),
                stored_in_set,
                auth: read_auth(&answers, &h),
            });
        }

        let delegations = delegation_handles
            .into_iter()
            .map(
                |(policy_id, account, subs, auth_idx, sub_h)| DelegationCheck {
                    policy_id,
                    account,
                    subs,
                    actual: auths[auth_idx].auth,
                    expected: sub_h.map(|sh| ret(&answers, &sh)),
                },
            )
            .collect();

        let mut mutation_rejections = Vec::new();
        let mut compound_rejections = Vec::new();
        for id in [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID] {
            reject_immutable(views, &mut mutation_rejections, id)?;
        }
        if let Some(id) = non_existent_id {
            reject_compound_sub(
                views,
                &mut compound_rejections,
                id,
                ExpectedError::PolicyNotFound,
            )?;
        }
        for target in &at.policies {
            let id = target.id;
            match (target.policy_type, target.admin) {
                (Some(ty), Some(admin)) if is_simple_type(ty) => {
                    let non_admin = if admin == PROBE_ACCOUNT {
                        PROBE_ALT
                    } else {
                        PROBE_ACCOUNT
                    };
                    mutation_rejections.push(simulate_rejection(
                        views,
                        RejectionKind::SetAdmin,
                        id,
                        non_admin,
                        &setPolicyAdminCall {
                            policyId: id,
                            admin: non_admin,
                        },
                        ExpectedError::Unauthorized,
                    )?);
                    let wrong_type = if ty == PolicyType::WHITELIST as u8 {
                        simulate_rejection(
                            views,
                            RejectionKind::ModifyBlacklist,
                            id,
                            admin,
                            &modifyPolicyBlacklistCall {
                                policyId: id,
                                account: PROBE_ACCOUNT,
                                restricted: true,
                            },
                            ExpectedError::IncompatiblePolicyType,
                        )?
                    } else {
                        simulate_rejection(
                            views,
                            RejectionKind::ModifyWhitelist,
                            id,
                            admin,
                            &modifyPolicyWhitelistCall {
                                policyId: id,
                                account: PROBE_ACCOUNT,
                                allowed: true,
                            },
                            ExpectedError::IncompatiblePolicyType,
                        )?
                    };
                    mutation_rejections.push(wrong_type);
                }
                (Some(ty), _) if ty == PolicyType::COMPOUND as u8 => {
                    reject_immutable(views, &mut compound_rejections, id)?;
                    reject_compound_sub(
                        views,
                        &mut compound_rejections,
                        id,
                        ExpectedError::PolicyNotSimple,
                    )?;
                }
                _ => {}
            }
        }

        Ok(Self {
            stored_counter: at.counter,
            view_counter,
            non_existent_id,
            builtin_exists,
            non_existent_exists,
            non_existent_auth,
            policies,
            auths,
            delegations,
            mutation_rejections,
            compound_rejections,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AuthTuple {
    transfer: Option<bool>,
    sender: Option<bool>,
    recipient: Option<bool>,
    mint: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedPolicy {
    id: u64,
    stored_type: Option<u8>,
    stored_admin: Option<Address>,
    stored_compound: Option<[u64; 3]>,
    exists: Option<Outcome>,
    view_data: Option<Outcome>,
    view_compound: Option<Outcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthCheck {
    policy_id: u64,
    account: Address,
    policy_type: Option<u8>,
    is_simple: bool,
    stored_in_set: Option<bool>,
    auth: AuthTuple,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DelegationCheck {
    policy_id: u64,
    account: Address,
    subs: [u64; 3],
    actual: AuthTuple,
    expected: [Option<bool>; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedError {
    Unauthorized,
    IncompatiblePolicyType,
    PolicyNotSimple,
    PolicyNotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RejectionKind {
    ModifyWhitelist,
    ModifyBlacklist,
    SetAdmin,
    CompoundSender,
    CompoundRecipient,
    CompoundMint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RejectionProbe {
    kind: RejectionKind,
    id: u64,
    expected: ExpectedError,
    outcome: Option<Outcome>,
}

/// Checks over TIP-403 registry view calls and throwaway mutation probes.
pub const CHECKS: &[Check<PolicyProbe>] = &[
    check! {
        id: BUILTINS,
        doc: "Built-in policies 0 and 1 always exist, policy 0 always rejects non-exempt accounts, and policy 1 always allows.",
        covers: ["TEMPO-REG11", "TEMPO-REG12", "TEMPO-REG13"],
        judge: |p: &PolicyProbe| {
            let (ex0, ex1) = (p.builtin_exists[0]?, p.builtin_exists[1]?);
            if !ex0 || !ex1 {
                return Some(Verdict::Broken(format!(
                    "policyExists(0)={ex0}, policyExists(1)={ex1}"
                )));
            }
            let [b0, b1, ..] = p.auths.as_slice() else {
                return None;
            };
            let (a0, a1) = (b0.auth.transfer?, b1.auth.transfer?);
            ensure!(!a0 && a1, "isAuthorized(0)={a0}, isAuthorized(1)={a1}")
        },
    },
    check! {
        id: POLICY_VIEWS,
        doc: "Every created policy exists with simple policy metadata (`policyData`) matching storage, `policyIdCounter` agrees with storage, and policy IDs at or above the counter do not exist.",
        covers: ["TEMPO-REG3", "TEMPO-REG4", "TEMPO-REG14"],
        judge: |p: &PolicyProbe| {
            let mut armed = false;
            if let (Some(stored), Some(outcome)) = (p.stored_counter, p.view_counter.as_ref()) {
                armed = true;
                if outcome.returns::<policyIdCounterCall>() != Some(stored) {
                    return Some(Verdict::Broken(format!(
                        "policyIdCounter() ended with {outcome:?}, stored counter is {stored}"
                    )));
                }
            }
            if let Some(outcome) = p.non_existent_exists.as_ref() {
                armed = true;
                if outcome.returns::<policyExistsCall>() != Some(false) {
                    return Some(Verdict::Broken(format!(
                        "policyExists({:?}) ended with {outcome:?}, expected false",
                        p.non_existent_id
                    )));
                }
            }
            for pol in &p.policies {
                if let Some(outcome) = pol.exists.as_ref() {
                    armed = true;
                    if outcome.returns::<policyExistsCall>() != Some(true) {
                        return Some(Verdict::Broken(format!(
                            "created policy {} policyExists ended with {outcome:?}, expected true",
                            pol.id
                        )));
                    }
                }
                if let (Some(stored_type), Some(stored_admin), Some(outcome)) =
                    (pol.stored_type, pol.stored_admin, pol.view_data.as_ref())
                    && is_simple_type(stored_type)
                {
                    armed = true;
                    let Some(data) = outcome.returns::<policyDataCall>() else {
                        return Some(Verdict::Broken(format!(
                            "policy {} policyData failed: {outcome:?}",
                            pol.id
                        )));
                    };
                    if (data.policyType as u8, data.admin) != (stored_type, stored_admin) {
                        return Some(Verdict::Broken(format!(
                            "policy {} policyData=({}, {}) != stored ({stored_type}, {stored_admin})",
                            pol.id, data.policyType as u8, data.admin
                        )));
                    }
                }
            }
            armed.then_some(Verdict::Holds)
        },
    },
    check! {
        id: COMPOUND_VIEWS,
        doc: "From T2, every created compound policy's `policyData` (with zero admin) and `compoundPolicyData` agree with storage.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-2", "TEMPO-1015-3"],
        since: TempoHardfork::T2,
        judge: |p: &PolicyProbe| {
            let mut armed = false;
            for pol in &p.policies {
                if let (Some(stored_type), Some(stored_admin), Some(outcome)) =
                    (pol.stored_type, pol.stored_admin, pol.view_data.as_ref())
                    && stored_type == PolicyType::COMPOUND as u8
                {
                    armed = true;
                    let Some(data) = outcome.returns::<policyDataCall>() else {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} policyData failed: {outcome:?}",
                            pol.id
                        )));
                    };
                    if (data.policyType as u8, data.admin) != (stored_type, stored_admin) {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} policyData=({}, {}) != stored ({stored_type}, {stored_admin})",
                            pol.id, data.policyType as u8, data.admin
                        )));
                    }
                    if !data.admin.is_zero() {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} has non-zero view admin {}",
                            pol.id, data.admin
                        )));
                    }
                }
                if let (Some(stored_c), Some(outcome)) =
                    (pol.stored_compound, pol.view_compound.as_ref())
                {
                    armed = true;
                    let Some(data) = outcome.returns::<compoundPolicyDataCall>() else {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} compoundPolicyData failed: {outcome:?}",
                            pol.id
                        )));
                    };
                    let view_c = [
                        data.senderPolicyId,
                        data.recipientPolicyId,
                        data.mintRecipientPolicyId,
                    ];
                    if view_c != stored_c {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} compoundPolicyData={view_c:?} != stored {stored_c:?}",
                            pol.id
                        )));
                    }
                }
            }
            armed.then_some(Verdict::Holds)
        },
    },
    check! {
        id: NO_COMPOUND_PRE_T2,
        doc: "Before T2, no stored policy record has `PolicyType::COMPOUND`.",
        tip: "TIP-1015",
        until: TempoHardfork::T2,
        judge: |p: &PolicyProbe| {
            let mut armed = false;
            for pol in &p.policies {
                let Some(stored_type) = pol.stored_type else {
                    continue;
                };
                armed = true;
                if stored_type == PolicyType::COMPOUND as u8 {
                    return Some(Verdict::Broken(format!(
                        "compound policy {} exists before T2",
                        pol.id
                    )));
                }
            }
            armed.then_some(Verdict::Holds)
        },
    },
    check! {
        id: NON_EXISTENT_AUTH,
        doc: "Before T2, `isAuthorized` returns false for non-existent policy IDs.",
        covers: ["TEMPO-REG20"],
        until: TempoHardfork::T2,
        judge: |p: &PolicyProbe| {
            let outcome = p.non_existent_auth.as_ref()?;
            ensure!(
                outcome.returns::<isAuthorizedCall>() == Some(false),
                "isAuthorized({:?}) ended with {outcome:?}",
                p.non_existent_id
            )
        },
    },
    check! {
        id: NON_EXISTENT_REVERT,
        doc: "From T2, `isAuthorized` reverts with `PolicyNotFound` for non-existent policy IDs.",
        tip: "TIP-1015",
        covers: ["TEMPO-REG20"],
        since: TempoHardfork::T2,
        judge: |p: &PolicyProbe| {
            let outcome = p.non_existent_auth.as_ref()?;
            ensure!(
                matches!(outcome.revert::<ITIP403RegistryErrors>(), Some(PolicyNotFound(_))),
                "isAuthorized({:?}) ended with {outcome:?}",
                p.non_existent_id
            )
        },
    },
    check! {
        id: AUTH_SET,
        doc: "For simple policies, `isAuthorized` matches stored membership: whitelists allow members and blacklists reject members.",
        covers: ["TEMPO-REG5", "TEMPO-REG8", "TEMPO-REG9", "TEMPO-REG19"],
        over: |p: &PolicyProbe| p.auths.iter().filter(|a| a.stored_in_set.is_some()),
        judge: |_, a| {
            let in_set = a.stored_in_set?;
            let expected = match a.policy_type? {
                t if t == PolicyType::WHITELIST as u8 => in_set,
                t if t == PolicyType::BLACKLIST as u8 => !in_set,
                _ => return None,
            };
            ensure_eq!(a.auth.transfer?, expected, "in_set={in_set} for policy type {:?}", a.policy_type)
        },
    },
    check! {
        id: SIMPLE_EQUIV,
        doc: "From T2, built-in and simple policies return the same result across `isAuthorized`, `isAuthorizedSender`, `isAuthorizedRecipient`, and `isAuthorizedMintRecipient`.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-4"],
        since: TempoHardfork::T2,
        over: |p: &PolicyProbe| p.auths.iter().filter(|a| a.is_simple),
        judge: |_, a| {
            let (t, s, r, m) = (a.auth.transfer?, a.auth.sender?, a.auth.recipient?, a.auth.mint?);
            ensure!(t == s && s == r && r == m, "transfer={t}, sender={s}, recipient={r}, mint={m}")
        },
    },
    check! {
        id: AUTH_EQUIV,
        doc: "From T2, `isAuthorized(p, u)` equals `isAuthorizedSender(p, u) && isAuthorizedRecipient(p, u)`.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-5"],
        since: TempoHardfork::T2,
        over: |p: &PolicyProbe| p.auths.iter(),
        judge: |_, a| {
            let (t, s, r) = (a.auth.transfer?, a.auth.sender?, a.auth.recipient?);
            ensure_eq!(t, s && r, "sender={s}, recipient={r}")
        },
    },
    check! {
        id: COMPOUND_DELEGATION,
        doc: "From T2, a compound policy's sender, recipient, and mint-recipient checks delegate to `isAuthorized` on its respective sub-policies, including built-ins 0 and 1.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-6"],
        since: TempoHardfork::T2,
        over: |p: &PolicyProbe| p.delegations.iter(),
        judge: |_, d| {
            let mut armed = false;
            for (role, actual, expected) in [
                ("sender", d.actual.sender, d.expected[0]),
                ("recipient", d.actual.recipient, d.expected[1]),
                ("mint", d.actual.mint, d.expected[2]),
            ] {
                if let (Some(a), Some(e)) = (actual, expected) {
                    armed = true;
                    if a != e {
                        return Some(Verdict::Broken(format!(
                            "compound subs {:?} disagreed on {role} auth: actual={a}, expected={e}",
                            d.subs
                        )));
                    }
                }
            }
            armed.then_some(Verdict::Holds)
        },
    },
    check! {
        id: REJECT_MUTATION,
        doc: "Non-admins cannot change a policy's admin, wrong-type whitelist/blacklist updates revert with `IncompatiblePolicyType`, and built-in policies (0 and 1) reject admin and membership mutations.",
        covers: ["TEMPO-REG7", "TEMPO-REG10", "TEMPO-REG17", "TEMPO-REG18"],
        over: |p: &PolicyProbe| p.mutation_rejections.iter(),
        judge: |_, r| judge_rejection(r),
    },
    check! {
        id: REJECT_COMPOUND,
        doc: "From T2, compound policies reject admin and membership mutations, and `createCompoundPolicy` reverts with `PolicyNotSimple` when referencing a compound policy and `PolicyNotFound` when referencing a non-existent policy.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-1", "TEMPO-1015-2", "TEMPO-1015-3"],
        since: TempoHardfork::T2,
        over: |p: &PolicyProbe| p.compound_rejections.iter(),
        judge: |_, r| judge_rejection(r),
    },
];

impl fmt::Display for PolicyProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TIP-403 registry ({} policies)", self.policies.len())
    }
}

impl fmt::Display for AuthCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy {} account {}", self.policy_id, self.account)
    }
}

impl fmt::Display for DelegationCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "compound {} account {}", self.policy_id, self.account)
    }
}

impl fmt::Display for RejectionProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = match self.kind {
            RejectionKind::ModifyWhitelist => "modifyPolicyWhitelist",
            RejectionKind::ModifyBlacklist => "modifyPolicyBlacklist",
            RejectionKind::SetAdmin => "setPolicyAdmin",
            RejectionKind::CompoundSender => "createCompoundPolicy(sender)",
            RejectionKind::CompoundRecipient => "createCompoundPolicy(recipient)",
            RejectionKind::CompoundMint => "createCompoundPolicy(mint)",
        };
        write!(f, "{op}({})", self.id)
    }
}

impl Checked<TempoHardfork> for PolicyProbe {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

struct AuthHandles {
    transfer: Handle<isAuthorizedCall>,
    sender: Handle<isAuthorizedSenderCall>,
    recipient: Handle<isAuthorizedRecipientCall>,
    mint: Handle<isAuthorizedMintRecipientCall>,
}

fn push_auth(batch: &mut Batch, id: u64, user: Address) -> AuthHandles {
    AuthHandles {
        transfer: batch.push(None, REG, &isAuthorizedCall { policyId: id, user }),
        sender: batch.push(None, REG, &isAuthorizedSenderCall { policyId: id, user }),
        recipient: batch.push(None, REG, &isAuthorizedRecipientCall { policyId: id, user }),
        mint: batch.push(
            None,
            REG,
            &isAuthorizedMintRecipientCall { policyId: id, user },
        ),
    }
}

fn ret<C: SolCall>(answers: &Answers, handle: &Handle<C>) -> Option<C::Return> {
    answers.outcome(handle).and_then(Outcome::returns::<C>)
}

fn read_auth(answers: &Answers, h: &AuthHandles) -> AuthTuple {
    AuthTuple {
        transfer: ret(answers, &h.transfer),
        sender: ret(answers, &h.sender),
        recipient: ret(answers, &h.recipient),
        mint: ret(answers, &h.mint),
    }
}

fn reject_immutable<V: Simulate>(
    views: &mut V,
    out: &mut Vec<RejectionProbe>,
    id: u64,
) -> Result<(), ObserveError<V::Error>> {
    out.push(simulate_rejection(
        views,
        RejectionKind::ModifyWhitelist,
        id,
        PROBE_ACCOUNT,
        &modifyPolicyWhitelistCall {
            policyId: id,
            account: PROBE_ACCOUNT,
            allowed: true,
        },
        ExpectedError::Unauthorized,
    )?);
    out.push(simulate_rejection(
        views,
        RejectionKind::ModifyBlacklist,
        id,
        PROBE_ACCOUNT,
        &modifyPolicyBlacklistCall {
            policyId: id,
            account: PROBE_ACCOUNT,
            restricted: true,
        },
        ExpectedError::Unauthorized,
    )?);
    out.push(simulate_rejection(
        views,
        RejectionKind::SetAdmin,
        id,
        PROBE_ACCOUNT,
        &setPolicyAdminCall {
            policyId: id,
            admin: PROBE_ACCOUNT,
        },
        ExpectedError::Unauthorized,
    )?);
    Ok(())
}

fn reject_compound_sub<V: Simulate>(
    views: &mut V,
    out: &mut Vec<RejectionProbe>,
    bad_id: u64,
    expected: ExpectedError,
) -> Result<(), ObserveError<V::Error>> {
    for (kind, s, r, m) in [
        (
            RejectionKind::CompoundSender,
            bad_id,
            ALLOW_ALL_POLICY_ID,
            ALLOW_ALL_POLICY_ID,
        ),
        (
            RejectionKind::CompoundRecipient,
            ALLOW_ALL_POLICY_ID,
            bad_id,
            ALLOW_ALL_POLICY_ID,
        ),
        (
            RejectionKind::CompoundMint,
            ALLOW_ALL_POLICY_ID,
            ALLOW_ALL_POLICY_ID,
            bad_id,
        ),
    ] {
        out.push(simulate_rejection(
            views,
            kind,
            bad_id,
            PROBE_ACCOUNT,
            &createCompoundPolicyCall {
                senderPolicyId: s,
                recipientPolicyId: r,
                mintRecipientPolicyId: m,
            },
            expected,
        )?);
    }
    Ok(())
}

/// Runs one isolated mutation simulation on its own throwaway overlay.
fn simulate_rejection<V: Simulate, C: SolCall>(
    views: &mut V,
    kind: RejectionKind,
    id: u64,
    caller: Address,
    call: &C,
    expected: ExpectedError,
) -> Result<RejectionProbe, ObserveError<V::Error>> {
    let mut batch = Batch::default();
    let handle = batch.push(Some(caller), REG, call);
    let outcome = batch.simulate(views)?.outcome(&handle).cloned();
    Ok(RejectionProbe {
        kind,
        id,
        expected,
        outcome,
    })
}

fn judge_rejection(r: &RejectionProbe) -> Option<Verdict> {
    let outcome = r.outcome.as_ref()?;
    let err = outcome.revert::<ITIP403RegistryErrors>();
    let matched = match r.expected {
        ExpectedError::Unauthorized => matches!(err, Some(Unauthorized(_))),
        ExpectedError::IncompatiblePolicyType => matches!(err, Some(IncompatiblePolicyType(_))),
        ExpectedError::PolicyNotSimple => matches!(err, Some(PolicyNotSimple(_))),
        ExpectedError::PolicyNotFound => matches!(err, Some(PolicyNotFound(_))),
    };
    ensure!(matched, "expected {:?}, got {outcome:?}", r.expected)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Bytes;
    use tempo_contracts::precompiles::ITIP403Registry::policyDataReturn;

    use super::*;
    use crate::Report;

    fn judged(id: &str, probe: &PolicyProbe, hardfork: TempoHardfork) -> (u64, u64) {
        let mut report = Report::default();
        report.run(CHECKS, probe, Some(&hardfork));
        let counts = report.counts.get(id).copied().unwrap_or_default();
        (counts.armed, counts.fired)
    }

    #[test]
    fn policy_views_and_rejections_catch_mismatches_reverts_and_void_success() {
        let counter_mismatch = PolicyProbe {
            stored_counter: Some(3),
            view_counter: Some(Outcome::Return(
                policyIdCounterCall::abi_encode_returns(&4).into(),
            )),
            ..Default::default()
        };
        assert_eq!(
            judged(POLICY_VIEWS, &counter_mismatch, TempoHardfork::T2),
            (1, 1)
        );

        let exists_true = Some(Outcome::Return(
            policyExistsCall::abi_encode_returns(&true).into(),
        ));
        let reverted_data = PolicyProbe {
            policies: vec![ProbedPolicy {
                id: 2,
                stored_type: Some(PolicyType::WHITELIST as u8),
                stored_admin: Some(PROBE_ACCOUNT),
                stored_compound: None,
                exists: exists_true.clone(),
                view_data: Some(Outcome::Revert(Bytes::new())),
                view_compound: None,
            }],
            ..Default::default()
        };
        assert_eq!(
            judged(POLICY_VIEWS, &reverted_data, TempoHardfork::T2),
            (1, 1)
        );

        let reverted_compound = PolicyProbe {
            policies: vec![ProbedPolicy {
                id: 3,
                stored_type: Some(PolicyType::COMPOUND as u8),
                stored_admin: Some(Address::ZERO),
                stored_compound: Some([0, 1, 2]),
                exists: exists_true.clone(),
                view_data: Some(Outcome::Return(
                    policyDataCall::abi_encode_returns(&policyDataReturn {
                        policyType: PolicyType::COMPOUND,
                        admin: Address::ZERO,
                    })
                    .into(),
                )),
                view_compound: Some(Outcome::Revert(Bytes::new())),
            }],
            ..Default::default()
        };
        assert_eq!(
            judged(COMPOUND_VIEWS, &reverted_compound, TempoHardfork::T2),
            (1, 1)
        );
        assert_eq!(
            judged(COMPOUND_VIEWS, &reverted_compound, TempoHardfork::T1),
            (0, 0)
        );

        // Pre-T2 `policyData` reverts for compound records; `POLICY_VIEWS` must ignore them.
        let pre_t2_compound = PolicyProbe {
            policies: vec![ProbedPolicy {
                id: 3,
                stored_type: Some(PolicyType::COMPOUND as u8),
                stored_admin: Some(Address::ZERO),
                stored_compound: Some([0, 1, 2]),
                exists: exists_true,
                view_data: Some(Outcome::Revert(Bytes::new())),
                view_compound: Some(Outcome::Revert(Bytes::new())),
            }],
            ..Default::default()
        };
        assert_eq!(
            judged(POLICY_VIEWS, &pre_t2_compound, TempoHardfork::T1),
            (1, 0)
        );
        assert_eq!(
            judged(COMPOUND_VIEWS, &pre_t2_compound, TempoHardfork::T1),
            (0, 0)
        );
        assert_eq!(
            judged(NO_COMPOUND_PRE_T2, &pre_t2_compound, TempoHardfork::T1),
            (1, 1)
        );
        assert_eq!(
            judged(NO_COMPOUND_PRE_T2, &reverted_data, TempoHardfork::T1),
            (1, 0)
        );
        assert_eq!(
            judged(NO_COMPOUND_PRE_T2, &reverted_compound, TempoHardfork::T2),
            (0, 0)
        );

        let void_success = PolicyProbe {
            mutation_rejections: vec![RejectionProbe {
                kind: RejectionKind::SetAdmin,
                id: 2,
                expected: ExpectedError::Unauthorized,
                outcome: Some(Outcome::Return(Bytes::new())),
            }],
            ..Default::default()
        };
        assert_eq!(
            judged(REJECT_MUTATION, &void_success, TempoHardfork::T2),
            (1, 1)
        );
    }
}
