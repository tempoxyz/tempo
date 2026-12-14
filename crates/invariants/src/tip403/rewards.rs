//! TIP-1015 directional authorization checks for TIP-20 reward claiming.

use std::fmt;

use alloy_primitives::Address;
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{Frame, check};
use tempo_contracts::precompiles::{
    ITIP20, ITIP20Factory, RECEIVE_POLICY_GUARD_ADDRESS, TIP20_FACTORY_ADDRESS,
};
use tempo_precompiles::{
    tip20::TIP20Token,
    tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
};
use tempo_primitives::is_tip20_prefix;

use super::{ITIP403RegistryEvents, PolicyType, around, prior_events};
use crate::{
    Check, Checked, TempoHardfork, Verdict,
    model::{Reader, selector},
    storage::Diff,
};

pub const REWARD_CLAIM: &str = "TEMPO-TIP403-REWARD-CLAIM";

/// Checks directional TIP-403 authorization on committed `claimRewards` calls into TIP-20 tokens
/// in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, diff: &Diff) {
    let Some(frames) = diff.calls.as_deref() else {
        return;
    };
    let mut calls = Vec::new();
    for frame in frames {
        if !frame.committed || !is_tip20_prefix(frame.target) {
            continue;
        }
        if selector(frame) != Some(ITIP20::claimRewardsCall::SELECTOR) {
            continue;
        }
        let (sender, recipient) = (frame.target, frame.caller);
        if sender == RECEIVE_POLICY_GUARD_ADDRESS || recipient == RECEIVE_POLICY_GUARD_ADDRESS {
            continue;
        }
        let logged = logged_policy_at(diff, frame.target, frame);
        let legacy_pid = logged.or_else(|| {
            around(
                reader,
                diff,
                &TIP20Token::from_address_unchecked(frame.target).transfer_policy_id,
            )
            .map(|c| c.before)
        });
        let legacy = resolve_auth(reader, diff, frame, legacy_pid, sender, recipient);
        let auth = if logged.is_some() {
            legacy
        } else {
            let binding = &TIP403Registry::new().token_transfer_policies[frame.target];
            match around(reader, diff, &binding.is_set).map(|c| c.before) {
                Some(false) => legacy,
                Some(true) => {
                    let pid = around(reader, diff, &binding.policy_id).map(|c| c.before);
                    if pid == legacy_pid {
                        legacy
                    } else {
                        resolve_auth(reader, diff, frame, pid, sender, recipient)
                    }
                }
                None => RewardAuth::UNKNOWN,
            }
        };
        calls.push(RewardCall {
            token: frame.target,
            sender,
            recipient,
            auth,
        });
    }
    if !calls.is_empty() {
        reader.run(CHECKS, &RewardCalls { calls });
    }
}

/// Committed TIP-20 `claimRewards` calls observed in a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewardCalls {
    calls: Vec<RewardCall>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RewardAuth {
    policy_id: Option<u64>,
    sender_auth: Option<bool>,
    recipient_auth: Option<bool>,
}

impl RewardAuth {
    const UNKNOWN: Self = Self {
        policy_id: None,
        sender_auth: None,
        recipient_auth: None,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RewardCall {
    token: Address,
    sender: Address,
    recipient: Address,
    auth: RewardAuth,
}

fn judge_reward(c: &RewardCall) -> Option<Verdict> {
    let auth = c.auth;
    if auth.sender_auth == Some(false) || auth.recipient_auth == Some(false) {
        return Some(Verdict::Broken(format!(
            "policy {:?}: sender {} auth={:?}, recipient {} auth={:?}",
            auth.policy_id, c.sender, auth.sender_auth, c.recipient, auth.recipient_auth
        )));
    }
    (auth.sender_auth? && auth.recipient_auth?).then_some(Verdict::Holds)
}

/// Directional TIP-403 authorization checks on TIP-20 `claimRewards` calls.
pub const CHECKS: &[Check<RewardCalls>] = &[check! {
    id: REWARD_CLAIM,
    doc: "A committed `claimRewards` requires the token contract to be authorized as sender and the claimer as recipient under the token's transfer policy.",
    tip: "TIP-1015",
    covers: ["TEMPO-1015-8"],
    over: |r: &RewardCalls| &r.calls,
    judge: |_, c| judge_reward(c),
}];

impl fmt::Display for RewardCalls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} claimRewards calls", self.calls.len())
    }
}

impl fmt::Display for RewardCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "claimRewards on {} ({} -> {})",
            self.token, self.sender, self.recipient
        )
    }
}

impl Checked<TempoHardfork> for RewardCalls {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Clone, Copy)]
enum Direction {
    Sender,
    Recipient,
}

fn resolve_auth<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    policy_id: Option<u64>,
    sender: Address,
    recipient: Address,
) -> RewardAuth {
    let (sender_auth, recipient_auth) = match policy_id {
        Some(pid) => (
            authorized_at(reader, diff, frame, pid, sender, Direction::Sender),
            authorized_at(reader, diff, frame, pid, recipient, Direction::Recipient),
        ),
        None => (None, None),
    };
    RewardAuth {
        policy_id,
        sender_auth,
        recipient_auth,
    }
}

fn logged_policy_at(diff: &Diff, token: Address, frame: &Frame) -> Option<u64> {
    diff.logs
        .get(..frame.logs.start)
        .unwrap_or_default()
        .iter()
        .rev()
        .find_map(|log| {
            if log.address == token {
                ITIP20::TransferPolicyUpdate::decode_log_data(&log.data)
                    .ok()
                    .map(|e| e.newPolicyId)
            } else if log.address == TIP20_FACTORY_ADDRESS {
                ITIP20Factory::TokenCreated::decode_log_data(&log.data)
                    .ok()
                    .filter(|e| e.token == token)
                    .map(|_| ALLOW_ALL_POLICY_ID)
            } else {
                None
            }
        })
}

fn authorized_at<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    policy_id: u64,
    user: Address,
    direction: Direction,
) -> Option<bool> {
    if policy_id == REJECT_ALL_POLICY_ID {
        return Some(false);
    }
    if policy_id == ALLOW_ALL_POLICY_ID {
        return Some(true);
    }

    let registry = TIP403Registry::new();
    let policy_type = reader.read(&registry.policy_records[policy_id].base.policy_type)?;
    let (simple_id, simple_type) = if policy_type == PolicyType::COMPOUND as u8 {
        let compound = &registry.policy_records[policy_id].compound;
        let sub_id = match direction {
            Direction::Sender => reader.read(&compound.sender_policy_id)?,
            Direction::Recipient => reader.read(&compound.recipient_policy_id)?,
        };
        if sub_id == REJECT_ALL_POLICY_ID {
            return Some(false);
        }
        if sub_id == ALLOW_ALL_POLICY_ID {
            return Some(true);
        }
        (
            sub_id,
            reader.read(&registry.policy_records[sub_id].base.policy_type)?,
        )
    } else {
        (policy_id, policy_type)
    };

    let in_set = prior_events(diff, frame)
        .find_map(|event| match event {
            ITIP403RegistryEvents::WhitelistUpdated(e)
                if (e.policyId, e.account) == (simple_id, user) =>
            {
                Some(e.allowed)
            }
            ITIP403RegistryEvents::BlacklistUpdated(e)
                if (e.policyId, e.account) == (simple_id, user) =>
            {
                Some(e.restricted)
            }
            _ => None,
        })
        .or_else(|| {
            around(reader, diff, &registry.policy_set[simple_id][user]).map(|c| c.before)
        })?;

    match simple_type {
        t if t == PolicyType::WHITELIST as u8 => Some(in_set),
        t if t == PolicyType::BLACKLIST as u8 => Some(!in_set),
        _ => None,
    }
}
