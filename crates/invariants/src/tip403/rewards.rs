//! TIP-1015 directional authorization checks for TIP-20 reward distribution and claiming:
//! `distributeReward` requires caller as sender and token contract as recipient (before T7), and
//! `claimRewards` requires token contract as sender and claimer as recipient.

use std::fmt;

use alloy_primitives::Address;
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{Frame, check, ensure};
use tempo_contracts::precompiles::{
    ITIP20, ITIP20Factory, RECEIVE_POLICY_GUARD_ADDRESS, TIP20_FACTORY_ADDRESS,
};
use tempo_precompiles::{
    tip20::TIP20Token,
    tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
};
use tempo_primitives::is_tip20_prefix;

use super::{ITIP403RegistryEvents, PolicyType, TIP403_REGISTRY_ADDRESS, policy_events};
use crate::{
    Check, Checked, TempoHardfork,
    model::{self, Reader},
    storage::Diff,
    view,
};

pub const REWARD_DISTRIBUTE: &str = "TEMPO-TIP403-REWARD-DISTRIBUTE";
pub const REWARD_CLAIM: &str = "TEMPO-TIP403-REWARD-CLAIM";

/// Checks directional TIP-403 authorization on every committed `distributeReward` and
/// `claimRewards` call into a TIP-20 token in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, diff: &Diff) {
    let Some(frames) = diff.calls.as_deref() else {
        return;
    };
    let mut calls = Vec::new();
    for frame in frames {
        if !frame.committed || !is_tip20_prefix(frame.target) {
            continue;
        }
        let Some(selector) = frame
            .input
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            continue;
        };
        let (kind, sender, recipient) = match selector {
            ITIP20::distributeRewardCall::SELECTOR => {
                (RewardKind::Distribute, frame.caller, frame.target)
            }
            ITIP20::claimRewardsCall::SELECTOR => (RewardKind::Claim, frame.target, frame.caller),
            _ => continue,
        };
        if sender == RECEIVE_POLICY_GUARD_ADDRESS || recipient == RECEIVE_POLICY_GUARD_ADDRESS {
            continue;
        }
        let policy_id = token_policy_at(reader, diff, frame.target, frame);
        let (sender_auth, recipient_auth) = match policy_id {
            Some(pid) => (
                authorized_at(reader, diff, frame, pid, sender, Direction::Sender),
                authorized_at(reader, diff, frame, pid, recipient, Direction::Recipient),
            ),
            None => (None, None),
        };
        calls.push(RewardCall {
            token: frame.target,
            kind,
            sender,
            recipient,
            policy_id,
            sender_auth,
            recipient_auth,
        });
    }
    if !calls.is_empty() {
        reader.run(CHECKS, &RewardCalls { calls });
    }
}

/// Committed TIP-20 reward calls observed in a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewardCalls {
    /// Each committed `distributeReward` or `claimRewards` call.
    pub calls: Vec<RewardCall>,
}

/// Kind of TIP-20 reward call checked for directional TIP-403 authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewardKind {
    Distribute,
    Claim,
}

/// A committed TIP-20 reward call with its directional authorization evaluation as of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewardCall {
    /// The TIP-20 token called.
    pub token: Address,
    /// Whether this was `distributeReward` or `claimRewards`.
    pub kind: RewardKind,
    /// The directional sender (caller for distribute, token for claim).
    pub sender: Address,
    /// The directional recipient (token for distribute, claimer for claim).
    pub recipient: Address,
    /// Active transfer policy ID of `token` when the call ran.
    pub policy_id: Option<u64>,
    /// Whether `sender` was authorized as sender under `policy_id`.
    pub sender_auth: Option<bool>,
    /// Whether `recipient` was authorized as recipient under `policy_id`.
    pub recipient_auth: Option<bool>,
}

/// Directional TIP-403 authorization checks on TIP-20 reward calls.
pub const CHECKS: &[Check<RewardCalls>] = &[
    check! {
        id: REWARD_DISTRIBUTE,
        doc: "Before T7, a committed `distributeReward` requires the caller to be authorized as sender and the token contract as recipient under the token's transfer policy.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-7"],
        until: TempoHardfork::T7,
        over: |r: &RewardCalls| r.calls.iter().filter(|c| c.kind == RewardKind::Distribute),
        judge: |_, c| {
            let (s, r) = (c.sender_auth?, c.recipient_auth?);
            ensure!(
                s && r,
                "policy {:?}: sender {} auth={s}, recipient {} auth={r}",
                c.policy_id,
                c.sender,
                c.recipient
            )
        },
    },
    check! {
        id: REWARD_CLAIM,
        doc: "A committed `claimRewards` requires the token contract to be authorized as sender and the claimer as recipient under the token's transfer policy.",
        tip: "TIP-1015",
        covers: ["TEMPO-1015-8"],
        over: |r: &RewardCalls| r.calls.iter().filter(|c| c.kind == RewardKind::Claim),
        judge: |_, c| {
            let (s, r) = (c.sender_auth?, c.recipient_auth?);
            ensure!(
                s && r,
                "policy {:?}: sender {} auth={s}, recipient {} auth={r}",
                c.policy_id,
                c.sender,
                c.recipient
            )
        },
    },
];

impl fmt::Display for RewardCalls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} reward calls", self.calls.len())
    }
}

impl fmt::Display for RewardCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = match self.kind {
            RewardKind::Distribute => "distributeReward",
            RewardKind::Claim => "claimRewards",
        };
        write!(
            f,
            "{op} on {} ({} -> {})",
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

/// Active transfer policy ID of `token` at the start of `frame`.
fn token_policy_at<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    token: Address,
    frame: &Frame,
) -> Option<u64> {
    let prior = diff
        .logs
        .get(..frame.logs.start)
        .unwrap_or_default()
        .iter()
        .filter_map(|log| {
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
        .last();
    if prior.is_some() {
        return prior;
    }

    let changed_later = diff
        .logs
        .get(frame.logs.start..)
        .unwrap_or_default()
        .iter()
        .filter(|log| log.address == token)
        .any(|log| ITIP20::TransferPolicyUpdate::decode_log_data(&log.data).is_ok());
    if !changed_later {
        return view(reader.after(), token, ITIP20::transferPolicyIdCall {}).ok();
    }

    // Policy changed later in the step, so read the pre-step binding or legacy token slot.
    let binding = &TIP403Registry::new().token_transfer_policies[token];
    if model::around(reader, diff, &binding.is_set)?.before {
        return Some(model::around(reader, diff, &binding.policy_id)?.before);
    }
    let legacy = &TIP20Token::from_address_unchecked(token).transfer_policy_id;
    model::around(reader, diff, legacy).map(|c| c.before)
}

/// Evaluates directional authorization of `user` under `policy_id` at the start of `frame`.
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
        let sub_id = match direction {
            Direction::Sender => {
                reader.read(&registry.policy_records[policy_id].compound.sender_policy_id)?
            }
            Direction::Recipient => reader.read(
                &registry.policy_records[policy_id]
                    .compound
                    .recipient_policy_id,
            )?,
        };
        if sub_id == REJECT_ALL_POLICY_ID {
            return Some(false);
        }
        if sub_id == ALLOW_ALL_POLICY_ID {
            return Some(true);
        }
        let sub_type = reader.read(&registry.policy_records[sub_id].base.policy_type)?;
        (sub_id, sub_type)
    } else {
        (policy_id, policy_type)
    };

    let prior = policy_events(
        diff.logs
            .get(..frame.logs.start)
            .unwrap_or_default()
            .iter()
            .filter(|log| log.address == TIP403_REGISTRY_ADDRESS),
    );
    let in_set = prior
        .iter()
        .rev()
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
            model::around(reader, diff, &registry.policy_set[simple_id][user]).map(|c| c.before)
        })?;

    match simple_type {
        t if t == PolicyType::WHITELIST as u8 => Some(in_set),
        t if t == PolicyType::BLACKLIST as u8 => Some(!in_set),
        _ => None,
    }
}
