//! View and rejection probes against the TIP-403 registry on a throwaway copy of the state after
//! a step: built-in policies 0 and 1, policy existence and metadata views, non-existent policy
//! lookup semantics, directional authorization equivalence, compound policy delegation, and
//! rejection of unauthorized or incompatible mutations.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::Address;
use alloy_sol_types::{SolCall, SolError};
use invariants_core::{Answers, Handle, Outcome, Probe, Simulate, check, ensure, ensure_eq};
use tempo_contracts::{
    precompiles::ITIP403Registry::{
        self,
        ITIP403RegistryErrors::{
            IncompatiblePolicyType, PolicyNotFound, PolicyNotSimple, Unauthorized,
        },
        PolicyType,
    },
    zones::OnlyPrecompiles,
};
use tempo_precompiles::tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID};

use super::{TIP403_REGISTRY_ADDRESS, is_simple_type};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const BUILTINS: &str = "TEMPO-TIP403-BUILTINS";
pub const POLICY_VIEWS: &str = "TEMPO-TIP403-POLICY-VIEWS";
pub const NON_EXISTENT_AUTH: &str = "TEMPO-TIP403-NON-EXISTENT-AUTH";
pub const NON_EXISTENT_REVERT: &str = "TEMPO-TIP403-NON-EXISTENT-REVERT";
pub const AUTH_SET: &str = "TEMPO-TIP403-AUTH-SET";
pub const SIMPLE_EQUIV: &str = "TEMPO-TIP403-SIMPLE-EQUIV";
pub const AUTH_EQUIV: &str = "TEMPO-TIP403-AUTH-EQUIV";
pub const COMPOUND_DELEGATION: &str = "TEMPO-TIP403-COMPOUND-DELEGATION";
pub const REJECT_MUTATION: &str = "TEMPO-TIP403-REJECT-MUTATION";
pub const REJECT_COMPOUND: &str = "TEMPO-TIP403-REJECT-COMPOUND";

/// Non-zero, non-virtual, non-precompile account used for built-in and negative probes.
pub(super) const PROBE_ACCOUNT: Address = Address::repeat_byte(0x5a);

/// Alternate non-admin caller when a policy's admin happens to be `PROBE_ACCOUNT`.
const PROBE_ALT: Address = Address::repeat_byte(0x5b);

/// Probe inputs: the policies to inspect along with their stored metadata and membership values.
#[derive(Debug, Clone)]
pub struct At {
    /// Effective `policy_id_counter` read from storage (`raw.max(2)`), `None` when absent.
    pub counter: Option<u64>,
    /// Sampled user policies (`id >= 2`).
    pub policies: Vec<TargetPolicy>,
}

/// A sampled user policy and what storage holds for it.
#[derive(Debug, Clone)]
pub struct TargetPolicy {
    /// The policy ID.
    pub id: u64,
    /// Stored policy type byte.
    pub policy_type: Option<u8>,
    /// Stored admin address.
    pub admin: Option<Address>,
    /// Stored compound sub-policy IDs `[sender, recipient, mint_recipient]`.
    pub compound: Option<[u64; 3]>,
    /// Non-exempt accounts to query authorization for.
    pub accounts: Vec<Address>,
    /// Stored `policy_set[id][account]` values for simple policies.
    pub stored_set: BTreeMap<Address, bool>,
}

/// Observations from read-only views and throwaway mutation simulations against the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyProbe {
    /// Effective `policy_id_counter` read independently from storage (`raw.max(2)`).
    pub stored_counter: Option<u64>,
    /// Raw outcome of `policyIdCounter()`, `None` when unanswered or zone-blocked.
    pub view_counter: Option<Outcome>,
    /// Policy ID probed as non-existent (the stored counter, or `policyIdCounter()` if absent).
    pub non_existent_id: Option<u64>,
    /// `policyExists(0)` and `policyExists(1)`.
    pub builtin_exists: [Option<bool>; 2],
    /// Directional authorization of `PROBE_ACCOUNT` on built-ins 0 and 1.
    pub builtin_auth: [AuthTuple; 2],
    /// Raw outcome of `policyExists(non_existent_id)`, `None` when unanswered or zone-blocked.
    pub non_existent_exists: Option<Outcome>,
    /// Raw outcome of `isAuthorized(non_existent_id, PROBE_ACCOUNT)`.
    pub non_existent_auth: Option<Outcome>,
    /// View observations for each sampled user policy.
    pub policies: Vec<ProbedPolicy>,
    /// Authorization tuples queried across built-ins and sampled policies.
    pub auths: Vec<AuthCheck>,
    /// Compound delegation comparisons for sampled compound policies.
    pub delegations: Vec<DelegationCheck>,
    /// Throwaway mutation probes expected to revert with a specific error.
    pub mutation_rejections: Vec<RejectionProbe>,
    /// Throwaway `createCompoundPolicy` probes expected to revert (T2+).
    pub compound_rejections: Vec<RejectionProbe>,
}

impl Probe for PolicyProbe {
    type At<'a> = &'a At;

    fn probe<V: Simulate>(views: &mut V, at: &At) -> Result<Self, ObserveError<V::Error>> {
        let mut batch = Batch::default();
        let h_counter = batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::policyIdCounterCall {},
        );
        let h_builtin_exists = [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID].map(|id| {
            batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::policyExistsCall { policyId: id },
            )
        });
        let h_builtin_auth = [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID]
            .map(|id| push_auth(&mut batch, id, PROBE_ACCOUNT));
        let answers = batch.run(views)?;

        let view_counter = view_outcome(&answers, &h_counter);
        let non_existent_id = at.counter.or_else(|| {
            view_counter
                .as_ref()
                .and_then(|o| o.returns::<ITIP403Registry::policyIdCounterCall>())
        });
        let builtin_exists = h_builtin_exists.map(|h| {
            answers
                .outcome(&h)
                .and_then(|o| o.returns::<ITIP403Registry::policyExistsCall>())
        });
        let builtin_auth = h_builtin_auth.map(|h| read_auth(&answers, &h));

        let mut batch = Batch::default();
        let h_non_existent = non_existent_id.map(|id| {
            (
                batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::policyExistsCall { policyId: id },
                ),
                batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedCall {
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
            let h_exists = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::policyExistsCall {
                    policyId: target.id,
                },
            );
            let h_data = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::policyDataCall {
                    policyId: target.id,
                },
            );
            let h_compound = (target.policy_type == Some(PolicyType::COMPOUND as u8)).then(|| {
                batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::compoundPolicyDataCall {
                        policyId: target.id,
                    },
                )
            });
            policy_handles.push((target, h_exists, h_data, h_compound));

            let valid_type = target
                .policy_type
                .is_some_and(|t| is_simple_type(t) || t == PolicyType::COMPOUND as u8);
            if !valid_type {
                continue;
            }
            for &account in &target.accounts {
                let auth_idx = auth_handles.len() + 2;
                let h = push_auth(&mut batch, target.id, account);
                auth_handles.push((
                    target.id,
                    account,
                    target.policy_type,
                    target.stored_set.get(&account).copied(),
                    h,
                ));
                if let Some(subs) = target.compound {
                    let sub_h = subs.map(|sub| {
                        batch.push(
                            None,
                            TIP403_REGISTRY_ADDRESS,
                            &ITIP403Registry::isAuthorizedCall {
                                policyId: sub,
                                user: account,
                            },
                        )
                    });
                    delegation_handles.push((target.id, account, subs, auth_idx, sub_h));
                }
            }
        }

        let answers = batch.run(views)?;
        let non_existent_exists = h_non_existent
            .as_ref()
            .and_then(|(h, _)| view_outcome(&answers, h));
        let non_existent_auth = h_non_existent
            .as_ref()
            .and_then(|(_, h)| view_outcome(&answers, h));

        let policies = policy_handles
            .into_iter()
            .map(|(target, h_exists, h_data, h_compound)| {
                let exists = view_outcome(&answers, &h_exists);
                let view_data = view_outcome(&answers, &h_data);
                let view_compound = h_compound.as_ref().and_then(|h| view_outcome(&answers, h));
                ProbedPolicy {
                    id: target.id,
                    stored_type: target.policy_type,
                    stored_admin: target.admin,
                    stored_compound: target.compound,
                    exists,
                    view_data,
                    view_compound,
                }
            })
            .collect();

        let mut auths = vec![
            AuthCheck {
                policy_id: REJECT_ALL_POLICY_ID,
                account: PROBE_ACCOUNT,
                policy_type: Some(PolicyType::WHITELIST as u8),
                is_simple: true,
                stored_in_set: None,
                auth: builtin_auth[0],
            },
            AuthCheck {
                policy_id: ALLOW_ALL_POLICY_ID,
                account: PROBE_ACCOUNT,
                policy_type: Some(PolicyType::BLACKLIST as u8),
                is_simple: true,
                stored_in_set: None,
                auth: builtin_auth[1],
            },
        ];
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
            .map(|(policy_id, account, subs, auth_idx, sub_h)| {
                let actual = auths[auth_idx].auth;
                let expected = sub_h.map(|sh| {
                    answers
                        .outcome(&sh)
                        .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedCall>())
                });
                DelegationCheck {
                    policy_id,
                    account,
                    subs,
                    actual,
                    expected,
                }
            })
            .collect();

        let mut mutation_rejections = Vec::new();
        for id in [REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID] {
            push_rejection(
                views,
                &mut mutation_rejections,
                format!("modifyPolicyWhitelist({id})"),
                PROBE_ACCOUNT,
                &ITIP403Registry::modifyPolicyWhitelistCall {
                    policyId: id,
                    account: PROBE_ACCOUNT,
                    allowed: true,
                },
                ExpectedError::Unauthorized,
            )?;
            push_rejection(
                views,
                &mut mutation_rejections,
                format!("modifyPolicyBlacklist({id})"),
                PROBE_ACCOUNT,
                &ITIP403Registry::modifyPolicyBlacklistCall {
                    policyId: id,
                    account: PROBE_ACCOUNT,
                    restricted: true,
                },
                ExpectedError::Unauthorized,
            )?;
            push_rejection(
                views,
                &mut mutation_rejections,
                format!("setPolicyAdmin({id})"),
                PROBE_ACCOUNT,
                &ITIP403Registry::setPolicyAdminCall {
                    policyId: id,
                    admin: PROBE_ACCOUNT,
                },
                ExpectedError::Unauthorized,
            )?;
        }

        let mut compound_rejections = Vec::new();
        if let Some(non_existent) = non_existent_id {
            for (label, s, r, m) in [
                (
                    "sender",
                    non_existent,
                    ALLOW_ALL_POLICY_ID,
                    ALLOW_ALL_POLICY_ID,
                ),
                (
                    "recipient",
                    ALLOW_ALL_POLICY_ID,
                    non_existent,
                    ALLOW_ALL_POLICY_ID,
                ),
                (
                    "mint",
                    ALLOW_ALL_POLICY_ID,
                    ALLOW_ALL_POLICY_ID,
                    non_existent,
                ),
            ] {
                push_rejection(
                    views,
                    &mut compound_rejections,
                    format!("createCompoundPolicy(non-existent {label} {non_existent})"),
                    PROBE_ACCOUNT,
                    &ITIP403Registry::createCompoundPolicyCall {
                        senderPolicyId: s,
                        recipientPolicyId: r,
                        mintRecipientPolicyId: m,
                    },
                    ExpectedError::PolicyNotFound,
                )?;
            }
        }

        for target in &at.policies {
            match (target.policy_type, target.admin) {
                (Some(ty), Some(admin)) if is_simple_type(ty) => {
                    let non_admin = if admin == PROBE_ACCOUNT {
                        PROBE_ALT
                    } else {
                        PROBE_ACCOUNT
                    };
                    push_rejection(
                        views,
                        &mut mutation_rejections,
                        format!("non-admin setPolicyAdmin({})", target.id),
                        non_admin,
                        &ITIP403Registry::setPolicyAdminCall {
                            policyId: target.id,
                            admin: non_admin,
                        },
                        ExpectedError::Unauthorized,
                    )?;
                    if ty == PolicyType::WHITELIST as u8 {
                        push_rejection(
                            views,
                            &mut mutation_rejections,
                            format!("wrong-type modifyPolicyBlacklist({})", target.id),
                            admin,
                            &ITIP403Registry::modifyPolicyBlacklistCall {
                                policyId: target.id,
                                account: PROBE_ACCOUNT,
                                restricted: true,
                            },
                            ExpectedError::IncompatiblePolicyType,
                        )?;
                    } else {
                        push_rejection(
                            views,
                            &mut mutation_rejections,
                            format!("wrong-type modifyPolicyWhitelist({})", target.id),
                            admin,
                            &ITIP403Registry::modifyPolicyWhitelistCall {
                                policyId: target.id,
                                account: PROBE_ACCOUNT,
                                allowed: true,
                            },
                            ExpectedError::IncompatiblePolicyType,
                        )?;
                    }
                }
                (Some(ty), _) if ty == PolicyType::COMPOUND as u8 => {
                    push_rejection(
                        views,
                        &mut mutation_rejections,
                        format!("compound modifyPolicyWhitelist({})", target.id),
                        PROBE_ACCOUNT,
                        &ITIP403Registry::modifyPolicyWhitelistCall {
                            policyId: target.id,
                            account: PROBE_ACCOUNT,
                            allowed: true,
                        },
                        ExpectedError::Unauthorized,
                    )?;
                    push_rejection(
                        views,
                        &mut mutation_rejections,
                        format!("compound modifyPolicyBlacklist({})", target.id),
                        PROBE_ACCOUNT,
                        &ITIP403Registry::modifyPolicyBlacklistCall {
                            policyId: target.id,
                            account: PROBE_ACCOUNT,
                            restricted: true,
                        },
                        ExpectedError::Unauthorized,
                    )?;
                    push_rejection(
                        views,
                        &mut mutation_rejections,
                        format!("compound setPolicyAdmin({})", target.id),
                        PROBE_ACCOUNT,
                        &ITIP403Registry::setPolicyAdminCall {
                            policyId: target.id,
                            admin: PROBE_ACCOUNT,
                        },
                        ExpectedError::Unauthorized,
                    )?;
                    for (label, s, r, m) in [
                        (
                            "sender",
                            target.id,
                            ALLOW_ALL_POLICY_ID,
                            ALLOW_ALL_POLICY_ID,
                        ),
                        (
                            "recipient",
                            ALLOW_ALL_POLICY_ID,
                            target.id,
                            ALLOW_ALL_POLICY_ID,
                        ),
                        ("mint", ALLOW_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID, target.id),
                    ] {
                        push_rejection(
                            views,
                            &mut compound_rejections,
                            format!("createCompoundPolicy(compound {label} {})", target.id),
                            PROBE_ACCOUNT,
                            &ITIP403Registry::createCompoundPolicyCall {
                                senderPolicyId: s,
                                recipientPolicyId: r,
                                mintRecipientPolicyId: m,
                            },
                            ExpectedError::PolicyNotSimple,
                        )?;
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            stored_counter: at.counter,
            view_counter,
            non_existent_id,
            builtin_exists,
            builtin_auth,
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

/// Authorization view answers for one `(policy, account)` pair.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthTuple {
    /// Result of `isAuthorized`.
    pub transfer: Option<bool>,
    /// Result of `isAuthorizedSender` (T2+).
    pub sender: Option<bool>,
    /// Result of `isAuthorizedRecipient` (T2+).
    pub recipient: Option<bool>,
    /// Result of `isAuthorizedMintRecipient` (T2+).
    pub mint: Option<bool>,
}

/// View results for one sampled user policy against its stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedPolicy {
    /// The policy ID.
    pub id: u64,
    /// Stored policy type byte.
    pub stored_type: Option<u8>,
    /// Stored admin address.
    pub stored_admin: Option<Address>,
    /// Stored compound sub-policy IDs.
    pub stored_compound: Option<[u64; 3]>,
    /// Raw outcome of `policyExists(id)`, `None` when unanswered or zone-blocked.
    pub exists: Option<Outcome>,
    /// Raw outcome of `policyData(id)`, `None` when unanswered or zone-blocked.
    pub view_data: Option<Outcome>,
    /// Raw outcome of `compoundPolicyData(id)`, `None` when unanswered or zone-blocked.
    pub view_compound: Option<Outcome>,
}

/// One `(policy, account)` authorization check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthCheck {
    /// The policy ID.
    pub policy_id: u64,
    /// The queried account.
    pub account: Address,
    /// Stored policy type byte.
    pub policy_type: Option<u8>,
    /// Whether this policy is a simple policy (or built-in 0/1).
    pub is_simple: bool,
    /// Stored `policy_set[policy_id][account]`, if known for a simple user policy.
    pub stored_in_set: Option<bool>,
    /// View answers for all four authorization functions.
    pub auth: AuthTuple,
}

/// Compound policy delegation check comparing directional auth against each sub-policy's
/// `isAuthorized`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationCheck {
    /// The compound policy ID.
    pub policy_id: u64,
    /// The queried account.
    pub account: Address,
    /// Sub-policy IDs `[sender, recipient, mint_recipient]`.
    pub subs: [u64; 3],
    /// Directional authorization reported for the compound policy.
    pub actual: AuthTuple,
    /// `isAuthorized` reported for each sub-policy `[sender, recipient, mint_recipient]`.
    pub expected: [Option<bool>; 3],
}

/// Expected typed revert for a rejection probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedError {
    Unauthorized,
    IncompatiblePolicyType,
    PolicyNotSimple,
    PolicyNotFound,
}

/// Outcome of a single throwaway mutation simulation expected to revert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionProbe {
    /// Human-readable description of the probed call.
    pub label: String,
    /// The typed error the call must revert with.
    pub expected: ExpectedError,
    /// Simulation outcome, `None` when unanswered or rejected by a zone proxy.
    pub outcome: Option<Outcome>,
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
            let (a0, a1) = (p.builtin_auth[0].transfer?, p.builtin_auth[1].transfer?);
            ensure!(
                !a0 && a1,
                "isAuthorized(0)={a0}, isAuthorized(1)={a1}"
            )
        },
    },
    check! {
        id: POLICY_VIEWS,
        doc: "Every created policy exists with `policyData` (and `compoundPolicyData` for compound policies) matching storage, `policyIdCounter` agrees with storage, and policy IDs at or above the counter do not exist.",
        covers: [
            "TEMPO-REG3",
            "TEMPO-REG4",
            "TEMPO-REG14",
            "TEMPO-1015-2",
            "TEMPO-1015-3",
        ],
        judge: |p: &PolicyProbe| {
            let mut armed = false;
            if let (Some(stored), Some(outcome)) = (p.stored_counter, p.view_counter.as_ref()) {
                armed = true;
                if outcome.returns::<ITIP403Registry::policyIdCounterCall>() != Some(stored) {
                    return Some(Verdict::Broken(format!(
                        "policyIdCounter() ended with {outcome:?}, stored counter is {stored}"
                    )));
                }
            }
            if let Some(outcome) = p.non_existent_exists.as_ref() {
                armed = true;
                if outcome.returns::<ITIP403Registry::policyExistsCall>() != Some(false) {
                    return Some(Verdict::Broken(format!(
                        "policyExists({:?}) ended with {outcome:?}, expected false",
                        p.non_existent_id
                    )));
                }
            }
            for pol in &p.policies {
                if let Some(outcome) = pol.exists.as_ref() {
                    armed = true;
                    if outcome.returns::<ITIP403Registry::policyExistsCall>() != Some(true) {
                        return Some(Verdict::Broken(format!(
                            "created policy {} policyExists ended with {outcome:?}, expected true",
                            pol.id
                        )));
                    }
                }
                if let (Some(stored_type), Some(stored_admin), Some(outcome)) =
                    (pol.stored_type, pol.stored_admin, pol.view_data.as_ref())
                    && (is_simple_type(stored_type) || stored_type == PolicyType::COMPOUND as u8)
                {
                    armed = true;
                    let Some(data) = outcome.returns::<ITIP403Registry::policyDataCall>() else {
                        return Some(Verdict::Broken(format!(
                            "policy {} policyData failed: {outcome:?}",
                            pol.id
                        )));
                    };
                    let view_type = data.policyType as u8;
                    let view_admin = data.admin;
                    if (view_type, view_admin) != (stored_type, stored_admin) {
                        return Some(Verdict::Broken(format!(
                            "policy {} policyData=({view_type}, {view_admin}) != stored ({stored_type}, {stored_admin})",
                            pol.id
                        )));
                    }
                    if stored_type == PolicyType::COMPOUND as u8 && !view_admin.is_zero() {
                        return Some(Verdict::Broken(format!(
                            "compound policy {} has non-zero view admin {view_admin}",
                            pol.id
                        )));
                    }
                }
                if let (Some(stored_c), Some(outcome)) =
                    (pol.stored_compound, pol.view_compound.as_ref())
                {
                    armed = true;
                    let Some(data) = outcome.returns::<ITIP403Registry::compoundPolicyDataCall>()
                    else {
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
        id: NON_EXISTENT_AUTH,
        doc: "Before T2, `isAuthorized` returns false for non-existent policy IDs.",
        covers: ["TEMPO-REG20"],
        until: TempoHardfork::T2,
        judge: |p: &PolicyProbe| {
            let outcome = p.non_existent_auth.as_ref()?;
            ensure!(
                outcome.returns::<ITIP403Registry::isAuthorizedCall>() == Some(false),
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
                matches!(
                    outcome.revert::<ITIP403Registry::ITIP403RegistryErrors>(),
                    Some(PolicyNotFound(_))
                ),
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
            let actual = a.auth.transfer?;
            let expected = match a.policy_type? {
                t if t == PolicyType::WHITELIST as u8 => in_set,
                t if t == PolicyType::BLACKLIST as u8 => !in_set,
                _ => return None,
            };
            ensure_eq!(
                actual,
                expected,
                "in_set={in_set} for policy type {:?}",
                a.policy_type
            )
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
            ensure!(
                t == s && s == r && r == m,
                "transfer={t}, sender={s}, recipient={r}, mint={m}"
            )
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
            let actual = [d.actual.sender?, d.actual.recipient?, d.actual.mint?];
            let expected = [d.expected[0]?, d.expected[1]?, d.expected[2]?];
            ensure_eq!(
                actual,
                expected,
                "compound subs {:?} disagreed on directional auth",
                d.subs
            )
        },
    },
    check! {
        id: REJECT_MUTATION,
        doc: "Non-admins cannot change a policy's admin, wrong-type whitelist/blacklist updates revert with `IncompatiblePolicyType`, and built-in (0 and 1) and compound policies reject admin and membership mutations.",
        covers: [
            "TEMPO-REG7",
            "TEMPO-REG10",
            "TEMPO-REG17",
            "TEMPO-REG18",
            "TEMPO-1015-2",
        ],
        over: |p: &PolicyProbe| p.mutation_rejections.iter(),
        judge: |_, r| judge_rejection(r),
    },
    check! {
        id: REJECT_COMPOUND,
        doc: "From T2, `createCompoundPolicy` reverts with `PolicyNotSimple` when referencing a compound policy and `PolicyNotFound` when referencing a non-existent policy.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-1", "TEMPO-1015-3"],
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
        write!(f, "{}", self.label)
    }
}

impl Checked<TempoHardfork> for PolicyProbe {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// Handles for the four authorization view calls on one `(policy_id, user)`.
struct AuthHandles {
    transfer: Handle<ITIP403Registry::isAuthorizedCall>,
    sender: Handle<ITIP403Registry::isAuthorizedSenderCall>,
    recipient: Handle<ITIP403Registry::isAuthorizedRecipientCall>,
    mint: Handle<ITIP403Registry::isAuthorizedMintRecipientCall>,
}

fn push_auth(batch: &mut Batch, policy_id: u64, user: Address) -> AuthHandles {
    AuthHandles {
        transfer: batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedCall {
                policyId: policy_id,
                user,
            },
        ),
        sender: batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedSenderCall {
                policyId: policy_id,
                user,
            },
        ),
        recipient: batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedRecipientCall {
                policyId: policy_id,
                user,
            },
        ),
        mint: batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedMintRecipientCall {
                policyId: policy_id,
                user,
            },
        ),
    }
}

fn read_auth(answers: &Answers, h: &AuthHandles) -> AuthTuple {
    AuthTuple {
        transfer: answers
            .outcome(&h.transfer)
            .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedCall>()),
        sender: answers
            .outcome(&h.sender)
            .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedSenderCall>()),
        recipient: answers
            .outcome(&h.recipient)
            .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedRecipientCall>()),
        mint: answers
            .outcome(&h.mint)
            .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedMintRecipientCall>()),
    }
}

fn view_outcome<C: SolCall>(answers: &Answers, handle: &Handle<C>) -> Option<Outcome> {
    answers
        .outcome(handle)
        .filter(|o| !is_only_precompiles(o))
        .cloned()
}

/// Runs one isolated mutation simulation on its own throwaway overlay, dropping zone
/// `OnlyPrecompiles` reverts as unanswered.
fn push_rejection<V: Simulate, C: SolCall>(
    views: &mut V,
    out: &mut Vec<RejectionProbe>,
    label: String,
    caller: Address,
    call: &C,
    expected: ExpectedError,
) -> Result<(), ObserveError<V::Error>> {
    let mut batch = Batch::default();
    let handle = batch.push(Some(caller), TIP403_REGISTRY_ADDRESS, call);
    let outcome = batch
        .simulate(views)?
        .outcome(&handle)
        .filter(|o| !is_only_precompiles(o))
        .cloned();
    out.push(RejectionProbe {
        label,
        expected,
        outcome,
    });
    Ok(())
}

fn is_only_precompiles(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Revert(data) if data.starts_with(&OnlyPrecompiles::SELECTOR)
    )
}

fn judge_rejection(r: &RejectionProbe) -> Option<Verdict> {
    let outcome = r.outcome.as_ref()?;
    let err = outcome.revert::<ITIP403Registry::ITIP403RegistryErrors>();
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

    use super::*;
    use crate::Report;

    fn empty_probe() -> PolicyProbe {
        PolicyProbe {
            stored_counter: None,
            view_counter: None,
            non_existent_id: None,
            builtin_exists: [None, None],
            builtin_auth: [AuthTuple::default(); 2],
            non_existent_exists: None,
            non_existent_auth: None,
            policies: Vec::new(),
            auths: Vec::new(),
            delegations: Vec::new(),
            mutation_rejections: Vec::new(),
            compound_rejections: Vec::new(),
        }
    }

    fn judged(id: &str, probe: &PolicyProbe) -> (u64, u64) {
        let mut report = Report::default();
        report.run(CHECKS, probe, Some(&TempoHardfork::T2));
        let counts = report.counts[id];
        (counts.armed, counts.fired)
    }

    #[test]
    fn policy_views_catches_counter_mismatch_and_view_reverts() {
        let counter_mismatch = PolicyProbe {
            stored_counter: Some(3),
            view_counter: Some(Outcome::Return(
                ITIP403Registry::policyIdCounterCall::abi_encode_returns(&4).into(),
            )),
            ..empty_probe()
        };
        assert_eq!(judged(POLICY_VIEWS, &counter_mismatch), (1, 1));

        let reverted_policy_data = PolicyProbe {
            policies: vec![ProbedPolicy {
                id: 2,
                stored_type: Some(PolicyType::WHITELIST as u8),
                stored_admin: Some(PROBE_ACCOUNT),
                stored_compound: None,
                exists: Some(Outcome::Return(
                    ITIP403Registry::policyExistsCall::abi_encode_returns(&true).into(),
                )),
                view_data: Some(Outcome::Revert(Bytes::new())),
                view_compound: None,
            }],
            ..empty_probe()
        };
        assert_eq!(judged(POLICY_VIEWS, &reverted_policy_data), (1, 1));

        let reverted_compound_data = PolicyProbe {
            policies: vec![ProbedPolicy {
                id: 3,
                stored_type: Some(PolicyType::COMPOUND as u8),
                stored_admin: Some(Address::ZERO),
                stored_compound: Some([0, 1, 2]),
                exists: Some(Outcome::Return(
                    ITIP403Registry::policyExistsCall::abi_encode_returns(&true).into(),
                )),
                view_data: Some(Outcome::Return(
                    ITIP403Registry::policyDataCall::abi_encode_returns(
                        &ITIP403Registry::policyDataReturn {
                            policyType: PolicyType::COMPOUND,
                            admin: Address::ZERO,
                        },
                    )
                    .into(),
                )),
                view_compound: Some(Outcome::Revert(Bytes::new())),
            }],
            ..empty_probe()
        };
        assert_eq!(judged(POLICY_VIEWS, &reverted_compound_data), (1, 1));
    }

    #[test]
    fn reject_mutation_fires_on_empty_success_return() {
        let probe = PolicyProbe {
            mutation_rejections: vec![RejectionProbe {
                label: "non-admin setPolicyAdmin(2)".into(),
                expected: ExpectedError::Unauthorized,
                outcome: Some(Outcome::Return(Bytes::new())),
            }],
            ..empty_probe()
        };
        assert_eq!(judged(REJECT_MUTATION, &probe), (1, 1));
    }
}
