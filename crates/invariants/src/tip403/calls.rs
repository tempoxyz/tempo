//! Committed policy-mutating calls into the TIP-403 registry, paired with their events and
//! pre-call policy state.

use std::fmt;

use alloy_primitives::Address;
use alloy_sol_types::SolCall;
use invariants_core::{Frame, ensure};
use tempo_precompiles::tip403_registry::TIP403Registry;

use super::{
    ITIP403Registry::{
        self, ITIP403RegistryEvents as Ev, PolicyType, createCompoundPolicyCall, createPolicyCall,
        createPolicyWithAccountsCall, modifyPolicyBlacklistCall, modifyPolicyWhitelistCall,
        setPolicyAdminCall,
    },
    TIP403_REGISTRY_ADDRESS, around, is_builtin, is_simple_type, policy_events, prior_events,
};
use crate::{Verdict, model::Reader, storage::Diff};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RegistryCall {
    caller: Address,
    called: Called,
    events: Vec<Ev>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Called {
    CreatePolicy(createPolicyCall, Option<u64>, Option<u8>),
    CreatePolicyWithAccounts(createPolicyWithAccountsCall, Option<u64>, Option<u8>),
    SetPolicyAdmin(setPolicyAdminCall, Option<Address>, Option<u8>),
    ModifyWhitelist(modifyPolicyWhitelistCall, Option<Address>, Option<u8>),
    ModifyBlacklist(modifyPolicyBlacklistCall, Option<Address>, Option<u8>),
    CreateCompoundPolicy(
        createCompoundPolicyCall,
        Option<u64>,
        [Option<u8>; 3],
        Option<[u64; 3]>,
    ),
}

pub(super) fn is_policy_call(frame: &Frame) -> bool {
    matches!(
        frame.input.first_chunk::<4>().copied(),
        Some(
            createPolicyCall::SELECTOR
                | createPolicyWithAccountsCall::SELECTOR
                | setPolicyAdminCall::SELECTOR
                | modifyPolicyWhitelistCall::SELECTOR
                | modifyPolicyBlacklistCall::SELECTOR
                | createCompoundPolicyCall::SELECTOR
        )
    )
}

pub(super) fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Vec<RegistryCall> {
    if diff.calls.is_none() {
        return Vec::new();
    }
    diff.calls_to(TIP403_REGISTRY_ADDRESS)
        .filter(|frame| frame.committed)
        .filter_map(|frame| registry_call(reader, diff, frame))
        .collect()
}

pub(super) fn judge(call: &RegistryCall) -> Option<Verdict> {
    let caller = call.caller;
    match (&call.called, call.events.as_slice()) {
        (
            Called::CreatePolicy(c, ret, stored_type),
            [Ev::PolicyCreated(created), Ev::PolicyAdminUpdated(admin)],
        ) => judge_created_pair(
            caller,
            *ret,
            *stored_type,
            c.policyType,
            c.admin,
            created,
            admin,
        ),
        (Called::CreatePolicyWithAccounts(c, ret, stored_type), events) => {
            let n = c.accounts.len();
            if events.len() != n + 2 {
                return Some(Verdict::Broken(format!(
                    "expected {} events for {n} accounts, emitted {}",
                    n + 2,
                    events.len()
                )));
            }
            let (Ev::PolicyCreated(created), Ev::PolicyAdminUpdated(admin)) =
                (&events[n], &events[n + 1])
            else {
                return Some(Verdict::Broken(format!(
                    "expected trailing PolicyCreated and PolicyAdminUpdated, emitted {:?}",
                    &events[n..]
                )));
            };
            if let Some(Verdict::Broken(msg)) = judge_created_pair(
                caller,
                *ret,
                *stored_type,
                c.policyType,
                c.admin,
                created,
                admin,
            ) {
                return Some(Verdict::Broken(msg));
            }
            let id = created.policyId;
            for (&account, event) in c.accounts.iter().zip(&events[..n]) {
                let ok = match (c.policyType, event) {
                    (PolicyType::WHITELIST, Ev::WhitelistUpdated(e)) => {
                        (e.policyId, e.updater, e.account, e.allowed) == (id, caller, account, true)
                    }
                    (PolicyType::BLACKLIST, Ev::BlacklistUpdated(e)) => {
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
        (Called::SetPolicyAdmin(c, admin, ty), [Ev::PolicyAdminUpdated(e)]) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && ty.is_none_or(|t| t != PolicyType::COMPOUND as u8)
                && (e.policyId, e.updater, e.admin) == (c.policyId, caller, c.admin),
            "policy {} (admin {admin:?}, type {ty:?}) emitted {e:?}",
            c.policyId
        ),
        (Called::ModifyWhitelist(c, admin, ty), [Ev::WhitelistUpdated(e)]) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && ty.is_none_or(|t| t == PolicyType::WHITELIST as u8)
                && (e.policyId, e.updater, e.account, e.allowed)
                    == (c.policyId, caller, c.account, c.allowed),
            "policy {} (admin {admin:?}, type {ty:?}) emitted {e:?}",
            c.policyId
        ),
        (Called::ModifyBlacklist(c, admin, ty), [Ev::BlacklistUpdated(e)]) => ensure!(
            c.policyId >= 2
                && admin.is_none_or(|a| a == caller)
                && ty.is_none_or(|t| t == PolicyType::BLACKLIST as u8)
                && (e.policyId, e.updater, e.account, e.restricted)
                    == (c.policyId, caller, c.account, c.restricted),
            "policy {} (admin {admin:?}, type {ty:?}) emitted {e:?}",
            c.policyId
        ),
        (
            Called::CreateCompoundPolicy(c, ret, sub_types, stored_subs),
            [Ev::CompoundPolicyCreated(e)],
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
                        e.mintRecipientPolicyId
                    ) == (
                        caller,
                        c.senderPolicyId,
                        c.recipientPolicyId,
                        c.mintRecipientPolicyId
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

fn judge_created_pair(
    caller: Address,
    ret: Option<u64>,
    stored_type: Option<u8>,
    requested_type: PolicyType,
    expected_admin: Address,
    created: &ITIP403Registry::PolicyCreated,
    admin: &ITIP403Registry::PolicyAdminUpdated,
) -> Option<Verdict> {
    let expected_type = match requested_type {
        PolicyType::WHITELIST => PolicyType::WHITELIST,
        PolicyType::BLACKLIST => PolicyType::BLACKLIST,
        PolicyType::COMPOUND | PolicyType::__Invalid => PolicyType::__Invalid,
    };
    ensure!(
        created.policyId >= 2
            && ret == Some(created.policyId)
            && (created.updater, created.policyType) == (caller, expected_type)
            && stored_type.is_none_or(|t| t == expected_type as u8)
            && (admin.policyId, admin.updater, admin.admin)
                == (created.policyId, caller, expected_admin),
        "returned {ret:?}, stored_type {stored_type:?}, emitted {created:?} and {admin:?}"
    )
}

fn registry_call<R: Reader>(reader: &mut R, diff: &Diff, frame: &Frame) -> Option<RegistryCall> {
    let &selector = frame.input.first_chunk::<4>()?;
    let called = match selector {
        createPolicyCall::SELECTOR => {
            let ret = frame.outcome.returns::<createPolicyCall>();
            let stored_type = ret.and_then(|id| {
                around(
                    reader,
                    diff,
                    &TIP403Registry::new().policy_records[id].base.policy_type,
                )
                .map(|c| c.after)
            });
            Called::CreatePolicy(frame.decode::<createPolicyCall>()?, ret, stored_type)
        }
        createPolicyWithAccountsCall::SELECTOR => {
            let ret = frame.outcome.returns::<createPolicyWithAccountsCall>();
            let stored_type = ret.and_then(|id| {
                around(
                    reader,
                    diff,
                    &TIP403Registry::new().policy_records[id].base.policy_type,
                )
                .map(|c| c.after)
            });
            Called::CreatePolicyWithAccounts(
                frame.decode::<createPolicyWithAccountsCall>()?,
                ret,
                stored_type,
            )
        }
        setPolicyAdminCall::SELECTOR => {
            let call = frame.decode::<setPolicyAdminCall>()?;
            let (admin, ty) = policy_state_at(reader, diff, frame, call.policyId);
            Called::SetPolicyAdmin(call, admin, ty)
        }
        modifyPolicyWhitelistCall::SELECTOR => {
            let call = frame.decode::<modifyPolicyWhitelistCall>()?;
            let (admin, ty) = policy_state_at(reader, diff, frame, call.policyId);
            Called::ModifyWhitelist(call, admin, ty)
        }
        modifyPolicyBlacklistCall::SELECTOR => {
            let call = frame.decode::<modifyPolicyBlacklistCall>()?;
            let (admin, ty) = policy_state_at(reader, diff, frame, call.policyId);
            Called::ModifyBlacklist(call, admin, ty)
        }
        createCompoundPolicyCall::SELECTOR => {
            let call = frame.decode::<createCompoundPolicyCall>()?;
            let ret = frame.outcome.returns::<createCompoundPolicyCall>();
            let sub_types = [
                call.senderPolicyId,
                call.recipientPolicyId,
                call.mintRecipientPolicyId,
            ]
            .map(|sub| {
                (!is_builtin(sub))
                    .then(|| policy_state_at(reader, diff, frame, sub).1)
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
    )
    .collect();
    Some(RegistryCall {
        caller: frame.caller,
        called,
        events,
    })
}

/// Admin and policy type of `policy_id` at the start of `frame`, in a single reverse scan of
/// prior registry events before falling back to pre-step storage.
fn policy_state_at<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    policy_id: u64,
) -> (Option<Address>, Option<u8>) {
    let (mut admin, mut ty) = (None, None);
    for event in prior_events(diff, frame) {
        match event {
            Ev::PolicyAdminUpdated(e) if e.policyId == policy_id && admin.is_none() => {
                admin = Some(e.admin);
            }
            Ev::PolicyCreated(e) if e.policyId == policy_id && ty.is_none() => {
                ty = Some(e.policyType as u8);
            }
            Ev::CompoundPolicyCreated(e) if e.policyId == policy_id => {
                admin.get_or_insert(Address::ZERO);
                ty.get_or_insert(PolicyType::COMPOUND as u8);
            }
            _ => {}
        }
        if admin.is_some() && ty.is_some() {
            break;
        }
    }
    let base = &TIP403Registry::new().policy_records[policy_id].base;
    let admin = admin.or_else(|| around(reader, diff, &base.admin).map(|c| c.before));
    let ty = ty.or_else(|| around(reader, diff, &base.policy_type).map(|c| c.before));
    (admin, ty)
}
