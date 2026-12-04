//! Committed policy-mutating calls into the TIP-403 registry, paired with their events and
//! pre-call policy state: caller authority, policy type, return value, and emitted events must
//! agree.

use std::fmt;

use alloy_primitives::Address;
use alloy_sol_types::SolCall;
use invariants_core::{Frame, ensure};
use tempo_precompiles::tip403_registry::TIP403Registry;

use super::{
    ITIP403Registry, ITIP403RegistryEvents, PolicyType, TIP403_REGISTRY_ADDRESS, is_builtin,
    is_simple_type, policy_events,
};
use crate::{
    Verdict,
    model::{self, Reader},
    storage::Diff,
};

/// A committed policy-mutating call into the TIP-403 registry, with its emitted events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryCall {
    /// Who called.
    pub caller: Address,
    /// What was called, with pre-call state and return value.
    pub called: Called,
    /// Policy events emitted within the call frame, in order.
    pub events: Vec<ITIP403RegistryEvents>,
}

impl fmt::Display for RegistryCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let function = match self.called {
            Called::CreatePolicy(..) => "createPolicy",
            Called::CreatePolicyWithAccounts(..) => "createPolicyWithAccounts",
            Called::SetPolicyAdmin(..) => "setPolicyAdmin",
            Called::ModifyWhitelist(..) => "modifyPolicyWhitelist",
            Called::ModifyBlacklist(..) => "modifyPolicyBlacklist",
            Called::CreateCompoundPolicy(..) => "createCompoundPolicy",
        };
        write!(f, "{} called {function}", self.caller)
    }
}

/// A decoded TIP-403 policy-mutating call, with what it returned and the relevant pre-call state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    /// With the returned policy ID.
    CreatePolicy(ITIP403Registry::createPolicyCall, Option<u64>),
    /// With the returned policy ID.
    CreatePolicyWithAccounts(ITIP403Registry::createPolicyWithAccountsCall, Option<u64>),
    /// With the policy's admin and type as of the call.
    SetPolicyAdmin(
        ITIP403Registry::setPolicyAdminCall,
        Option<Address>,
        Option<u8>,
    ),
    /// With the policy's admin and type as of the call.
    ModifyWhitelist(
        ITIP403Registry::modifyPolicyWhitelistCall,
        Option<Address>,
        Option<u8>,
    ),
    /// With the policy's admin and type as of the call.
    ModifyBlacklist(
        ITIP403Registry::modifyPolicyBlacklistCall,
        Option<Address>,
        Option<u8>,
    ),
    /// With the returned policy ID, each sub-policy's type as of the call (`None` for built-ins
    /// or absent state), and the post-step stored sub-policy IDs if readable.
    CreateCompoundPolicy(
        ITIP403Registry::createCompoundPolicyCall,
        Option<u64>,
        [Option<u8>; 3],
        Option<[u64; 3]>,
    ),
}

/// Whether `frame` targets one of the six TIP-403/TIP-1015 policy-mutating selectors.
pub(super) fn is_policy_call(frame: &Frame) -> bool {
    let Some(selector) = frame
        .input
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    else {
        return false;
    };
    matches!(
        selector,
        ITIP403Registry::createPolicyCall::SELECTOR
            | ITIP403Registry::createPolicyWithAccountsCall::SELECTOR
            | ITIP403Registry::setPolicyAdminCall::SELECTOR
            | ITIP403Registry::modifyPolicyWhitelistCall::SELECTOR
            | ITIP403Registry::modifyPolicyBlacklistCall::SELECTOR
            | ITIP403Registry::createCompoundPolicyCall::SELECTOR
    )
}

/// Reads the committed policy-mutating calls into the registry in `diff`, `None` if untraced.
pub(super) fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Option<Vec<RegistryCall>> {
    diff.calls.as_ref()?;
    Some(
        diff.calls_to(TIP403_REGISTRY_ADDRESS)
            .filter(|frame| frame.committed)
            .filter_map(|frame| registry_call(reader, diff, frame))
            .collect(),
    )
}

/// Judges whether `call` respected caller authority, policy type, return ID, and emitted events.
pub(super) fn judge(call: &RegistryCall) -> Option<Verdict> {
    let caller = call.caller;
    match (&call.called, call.events.as_slice()) {
        (
            Called::CreatePolicy(c, ret),
            [
                ITIP403RegistryEvents::PolicyCreated(created),
                ITIP403RegistryEvents::PolicyAdminUpdated(admin),
            ],
        ) => {
            let expected_type = normalized_simple_type(c.policyType);
            ensure!(
                created.policyId >= 2
                    && *ret == Some(created.policyId)
                    && (created.updater, created.policyType) == (caller, expected_type)
                    && (admin.policyId, admin.updater, admin.admin)
                        == (created.policyId, caller, c.admin),
                "returned {ret:?}, emitted {created:?} and {admin:?}"
            )
        }
        (Called::CreatePolicyWithAccounts(c, ret), events) => {
            let n = c.accounts.len();
            if events.len() != n + 2 {
                return Some(Verdict::Broken(format!(
                    "expected {} events for {n} accounts, emitted {}",
                    n + 2,
                    events.len()
                )));
            }
            let (
                ITIP403RegistryEvents::PolicyCreated(created),
                ITIP403RegistryEvents::PolicyAdminUpdated(admin),
            ) = (&events[n], &events[n + 1])
            else {
                return Some(Verdict::Broken(format!(
                    "expected trailing PolicyCreated and PolicyAdminUpdated, emitted {:?}",
                    &events[n..]
                )));
            };
            let expected_type = normalized_simple_type(c.policyType);
            let id = created.policyId;
            if id < 2
                || *ret != Some(id)
                || (created.updater, created.policyType) != (caller, expected_type)
                || (admin.policyId, admin.updater, admin.admin) != (id, caller, c.admin)
            {
                return Some(Verdict::Broken(format!(
                    "returned {ret:?}, emitted {created:?} and {admin:?}"
                )));
            }
            for (&account, event) in c.accounts.iter().zip(&events[..n]) {
                let ok = match (c.policyType, event) {
                    (PolicyType::WHITELIST, ITIP403RegistryEvents::WhitelistUpdated(e)) => {
                        (e.policyId, e.updater, e.account, e.allowed) == (id, caller, account, true)
                    }
                    (PolicyType::BLACKLIST, ITIP403RegistryEvents::BlacklistUpdated(e)) => {
                        (e.policyId, e.updater, e.account, e.restricted)
                            == (id, caller, account, true)
                    }
                    _ => false,
                };
                if !ok {
                    return Some(Verdict::Broken(format!(
                        "account {account} emitted unexpected event {event:?}"
                    )));
                }
            }
            Some(Verdict::Holds)
        }
        (
            Called::SetPolicyAdmin(c, admin, policy_type),
            [ITIP403RegistryEvents::PolicyAdminUpdated(e)],
        ) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && policy_type.is_none_or(|t| t != PolicyType::COMPOUND as u8)
                && (e.policyId, e.updater, e.admin) == (c.policyId, caller, c.admin),
            "policy {} (admin {admin:?}, type {policy_type:?}) emitted {e:?}",
            c.policyId
        ),
        (
            Called::ModifyWhitelist(c, admin, policy_type),
            [ITIP403RegistryEvents::WhitelistUpdated(e)],
        ) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && policy_type.is_none_or(|t| t == PolicyType::WHITELIST as u8)
                && (e.policyId, e.updater, e.account, e.allowed)
                    == (c.policyId, caller, c.account, c.allowed),
            "policy {} (admin {admin:?}, type {policy_type:?}) emitted {e:?}",
            c.policyId
        ),
        (
            Called::ModifyBlacklist(c, admin, policy_type),
            [ITIP403RegistryEvents::BlacklistUpdated(e)],
        ) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && policy_type.is_none_or(|t| t == PolicyType::BLACKLIST as u8)
                && (e.policyId, e.updater, e.account, e.restricted)
                    == (c.policyId, caller, c.account, c.restricted),
            "policy {} (admin {admin:?}, type {policy_type:?}) emitted {e:?}",
            c.policyId
        ),
        (
            Called::CreateCompoundPolicy(c, ret, sub_types, stored_subs),
            [ITIP403RegistryEvents::CompoundPolicyCreated(e)],
        ) => {
            let subs = [
                c.senderPolicyId,
                c.recipientPolicyId,
                c.mintRecipientPolicyId,
            ];
            let subs_ok = subs.into_iter().zip(sub_types).all(|(sub, ty)| {
                sub < e.policyId && (is_builtin(sub) || ty.is_none_or(is_simple_type))
            });
            ensure!(
                e.policyId >= 2
                    && *ret == Some(e.policyId)
                    && (
                        e.creator,
                        e.senderPolicyId,
                        e.recipientPolicyId,
                        e.mintRecipientPolicyId,
                    ) == (
                        caller,
                        c.senderPolicyId,
                        c.recipientPolicyId,
                        c.mintRecipientPolicyId,
                    )
                    && stored_subs.is_none_or(|stored| stored == subs)
                    && subs_ok,
                "returned {ret:?}, stored subs {stored_subs:?}, sub types {sub_types:?}, emitted {e:?}"
            )
        }
        (_, events) => Some(Verdict::Broken(format!(
            "emitted unexpected events: {events:?}"
        ))),
    }
}

fn registry_call<R: Reader>(reader: &mut R, diff: &Diff, frame: &Frame) -> Option<RegistryCall> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let prior_events = policy_events(
        diff.logs
            .get(..frame.logs.start)
            .unwrap_or_default()
            .iter()
            .filter(|log| log.address == TIP403_REGISTRY_ADDRESS),
    );
    let called = match selector {
        ITIP403Registry::createPolicyCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::createPolicyCall>()?;
            let ret = frame.outcome.returns::<ITIP403Registry::createPolicyCall>();
            Called::CreatePolicy(call, ret)
        }
        ITIP403Registry::createPolicyWithAccountsCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::createPolicyWithAccountsCall>()?;
            let ret = frame
                .outcome
                .returns::<ITIP403Registry::createPolicyWithAccountsCall>();
            Called::CreatePolicyWithAccounts(call, ret)
        }
        ITIP403Registry::setPolicyAdminCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::setPolicyAdminCall>()?;
            let admin = admin_at(reader, diff, &prior_events, call.policyId);
            let ty = policy_type_at(reader, diff, &prior_events, call.policyId);
            Called::SetPolicyAdmin(call, admin, ty)
        }
        ITIP403Registry::modifyPolicyWhitelistCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::modifyPolicyWhitelistCall>()?;
            let admin = admin_at(reader, diff, &prior_events, call.policyId);
            let ty = policy_type_at(reader, diff, &prior_events, call.policyId);
            Called::ModifyWhitelist(call, admin, ty)
        }
        ITIP403Registry::modifyPolicyBlacklistCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::modifyPolicyBlacklistCall>()?;
            let admin = admin_at(reader, diff, &prior_events, call.policyId);
            let ty = policy_type_at(reader, diff, &prior_events, call.policyId);
            Called::ModifyBlacklist(call, admin, ty)
        }
        ITIP403Registry::createCompoundPolicyCall::SELECTOR => {
            let call = frame.decode::<ITIP403Registry::createCompoundPolicyCall>()?;
            let ret = frame
                .outcome
                .returns::<ITIP403Registry::createCompoundPolicyCall>();
            let subs = [
                call.senderPolicyId,
                call.recipientPolicyId,
                call.mintRecipientPolicyId,
            ];
            let sub_types = subs.map(|sub| {
                (!is_builtin(sub))
                    .then(|| policy_type_at(reader, diff, &prior_events, sub))
                    .flatten()
            });
            let stored_subs = ret.and_then(|id| super::read_compound_subs(reader, diff, id));
            Called::CreateCompoundPolicy(call, ret, sub_types, stored_subs)
        }
        _ => return None,
    };

    let events = policy_events(
        diff.logs
            .get(frame.logs.clone())
            .unwrap_or_default()
            .iter()
            .filter(|log| log.address == TIP403_REGISTRY_ADDRESS),
    );
    Some(RegistryCall {
        caller: frame.caller,
        called,
        events,
    })
}

/// Admin of `policy_id` at the start of a call frame, replaying prior `PolicyAdminUpdated` events
/// over the pre-step stored admin.
fn admin_at<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    prior_events: &[ITIP403RegistryEvents],
    policy_id: u64,
) -> Option<Address> {
    prior_events
        .iter()
        .rev()
        .find_map(|event| match event {
            ITIP403RegistryEvents::PolicyAdminUpdated(e) if e.policyId == policy_id => {
                Some(e.admin)
            }
            ITIP403RegistryEvents::CompoundPolicyCreated(e) if e.policyId == policy_id => {
                Some(Address::ZERO)
            }
            _ => None,
        })
        .or_else(|| {
            let slot = &TIP403Registry::new().policy_records[policy_id].base.admin;
            model::around(reader, diff, slot).map(|c| c.before)
        })
}

/// Policy type of `policy_id` at the start of a call frame, replaying prior creation events over
/// the pre-step stored type.
fn policy_type_at<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    prior_events: &[ITIP403RegistryEvents],
    policy_id: u64,
) -> Option<u8> {
    prior_events
        .iter()
        .rev()
        .find_map(|event| match event {
            ITIP403RegistryEvents::PolicyCreated(e) if e.policyId == policy_id => {
                Some(e.policyType as u8)
            }
            ITIP403RegistryEvents::CompoundPolicyCreated(e) if e.policyId == policy_id => {
                Some(PolicyType::COMPOUND as u8)
            }
            _ => None,
        })
        .or_else(|| {
            let slot = &TIP403Registry::new().policy_records[policy_id]
                .base
                .policy_type;
            model::around(reader, diff, slot).map(|c| c.before)
        })
}

/// Normalizes a requested `createPolicy` type to what the precompile emits (pre-T2 converts
/// `COMPOUND` to `__Invalid`).
const fn normalized_simple_type(ty: PolicyType) -> PolicyType {
    match ty {
        PolicyType::WHITELIST => PolicyType::WHITELIST,
        PolicyType::BLACKLIST => PolicyType::BLACKLIST,
        PolicyType::COMPOUND | PolicyType::__Invalid => PolicyType::__Invalid,
    }
}
