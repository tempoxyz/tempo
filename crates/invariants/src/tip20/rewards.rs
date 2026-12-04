//! TIP-20 opt-in reward accounting, distribution and claim invariants across hardforks.

use std::{collections::BTreeSet, fmt};

use alloy_primitives::{Address, Log, U256, U512};
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{CallKind, Frame, check, ensure_eq};
use tempo_contracts::precompiles::{
    ITIP20::{self, RewardDistributed, RewardRecipientSet},
    TIP_FEE_MANAGER_ADDRESS,
};
use tempo_precompiles::{
    storage::ContractStorage,
    tip20::{TIP20Token, rewards::ACC_PRECISION},
};

use super::transfer;
use crate::{
    Check, Checked, TempoHardfork, Verdict,
    model::{self, Reader, Scope},
    storage::{Change, Changed, Diff},
};

pub const OPTED_IN_STEP: &str = "TEMPO-TIP20-OPTED-IN-STEP";
pub const REWARD_CALL: &str = "TEMPO-TIP20-REWARD-CALL";
pub const REWARD_DISABLED: &str = "TEMPO-TIP20-REWARD-DISABLED";
pub const CLAIM_REWARDS: &str = "TEMPO-TIP20-CLAIM-REWARDS";

/// Checks opted-in supply tracking, reward distribution, T7+ disablement and reward claims for
/// `token` in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, token: Address, diff: &Diff, scope: &Scope<'_>) {
    let handler = TIP20Token::from_address_unchecked(token);
    let opted_in_step = build_opted_in_step(reader, &handler, diff);

    let frames: Vec<&Frame> = if diff.calls.is_some() && diff.ran.tx().is_some() {
        diff.calls_to(token)
            .filter(|frame| frame.committed)
            .collect()
    } else {
        Vec::new()
    };
    let non_static: Vec<&Frame> = frames
        .iter()
        .copied()
        .filter(|frame| frame.kind != CallKind::StaticCall)
        .collect();
    // Exclude steps where fees or another precompile mutated this token outside the single frame.
    let alone = diff.calls.is_some()
        && non_static.len() == 1
        && !diff
            .logs
            .iter()
            .enumerate()
            .any(|(i, log)| log.address == token && !non_static[0].logs.contains(&i))
        && handler.balances[TIP_FEE_MANAGER_ADDRESS]
            .changed(diff)
            .is_none();

    let reward_call = build_reward_call(reader, &handler, diff, &frames, alone);
    let disabled = build_reward_disabled(&handler, diff, &frames);
    let claims = build_claims(reader, &handler, diff, scope.spec, &frames, alone);

    if opted_in_step.is_none() && reward_call.is_none() && disabled.is_none() && claims.is_empty() {
        return;
    }
    let ctx = TokenRewards {
        token,
        opted_in_step,
        reward_call,
        disabled,
        claims,
    };
    reader.run(CHECKS, &ctx);
}

/// Reward accounting and call observations for one token in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRewards {
    /// The token judged.
    pub token: Address,
    opted_in_step: Option<OptedInStep>,
    reward_call: Option<RewardStep>,
    disabled: Option<RewardDisabled>,
    claims: Vec<ClaimCall>,
}

impl fmt::Display for TokenRewards {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

/// TIP-20 reward invariants across Genesis, T7 and T8 hardforks.
pub const CHECKS: &[Check<TokenRewards>] = &[
    check! {
        id: OPTED_IN_STEP,
        doc: "Before T8, a token's opted-in supply moves by exactly the net change in balances held by opted-in accounts.",
        covers: ["TEMPO-TIP11", "TEMPO-TIP25"],
        until: TempoHardfork::T8,
        judge: |r: &TokenRewards| {
            let step = r.opted_in_step.as_ref()?;
            let lhs = U512::from(step.opted.after) + step.contrib_before;
            let rhs = U512::from(step.opted.before) + step.contrib_after;
            ensure_eq!(
                lhs,
                rhs,
                "optedInSupply {} -> {}, opted-in balances moved {} -> {}",
                step.opted.before,
                step.opted.after,
                step.contrib_before,
                step.contrib_after
            )
        },
    },
    check! {
        id: REWARD_CALL,
        doc: "Before T7, `setRewardRecipient` updates the caller's reward recipient and emits `RewardRecipientSet`, and `distributeReward` transfers a nonzero amount to the token, emits `RewardDistributed` and raises `globalRewardPerToken` by `amount * 1e18 / optedInSupply`.",
        covers: ["TEMPO-TIP10", "TEMPO-TIP12", "TEMPO-TIP13", "TEMPO-TIP25"],
        until: TempoHardfork::T7,
        judge: |r: &TokenRewards| {
            let step = r.reward_call.as_ref()?;
            if let Some(err) = &step.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: REWARD_DISABLED,
        doc: "From T7, `setRewardRecipient` and `distributeReward` are no-ops, and neither `globalRewardPerToken` nor any account's `rewardRecipient` changes.",
        since: TempoHardfork::T7,
        judge: |r: &TokenRewards| {
            let disabled = r.disabled.as_ref()?;
            if let Some(err) = &disabled.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: CLAIM_REWARDS,
        doc: "Each committed `claimRewards` transfers its returned amount from the token's balance to the caller, bounded by the token's balance and the caller's owed rewards.",
        covers: ["TEMPO-TIP14", "TEMPO-TIP15"],
        over: |r: &TokenRewards| &r.claims,
        judge: |_, claim| {
            if let Some(err) = &claim.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
];

impl Checked<TempoHardfork> for TokenRewards {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OptedInStep {
    opted: Change<u128>,
    contrib_before: U512,
    contrib_after: U512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RewardStep {
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RewardDisabled {
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimCall {
    caller: Address,
    error: Option<String>,
}

impl fmt::Display for ClaimCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called claimRewards", self.caller)
    }
}

fn selector(frame: &Frame) -> Option<[u8; 4]> {
    frame.input.get(..4)?.try_into().ok()
}

fn frame_logs<'a>(diff: &'a Diff, frame: &Frame) -> &'a [Log] {
    diff.logs.get(frame.logs.clone()).unwrap_or_default()
}

fn build_opted_in_step<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
) -> Option<OptedInStep> {
    let token = handler.address();
    let mut holders = BTreeSet::new();
    for (holder, slot) in handler.balances.changed(diff) {
        if slot.changed(diff).is_some() {
            holders.insert(holder);
        }
    }
    for (holder, info) in handler.user_reward_info.changed(diff) {
        if info.reward_recipient.changed(diff).is_some() {
            holders.insert(holder);
        }
    }
    let opted_changed = handler.opted_in_supply.changed(diff);
    if opted_changed.is_none() && holders.is_empty() {
        return None;
    }
    let opted = opted_changed.or_else(|| model::around(reader, diff, &handler.opted_in_supply))?;

    let mut contrib_before = U512::ZERO;
    let mut contrib_after = U512::ZERO;
    let system = [Address::ZERO, token, TIP_FEE_MANAGER_ADDRESS];
    for holder in holders {
        let rec = model::around(
            reader,
            diff,
            &handler.user_reward_info[holder].reward_recipient,
        );
        let rec = if system.contains(&holder) {
            let r = rec.unwrap_or_default();
            if !r.before.is_zero() || !r.after.is_zero() {
                // Pre-state opted in a system contract that cannot legitimately opt in.
                return None;
            }
            r
        } else {
            rec?
        };
        if rec.before.is_zero() && rec.after.is_zero() {
            continue;
        }
        let bal = model::around(reader, diff, &handler.balances[holder])?;
        if !rec.before.is_zero() {
            contrib_before += U512::from(bal.before);
        }
        if !rec.after.is_zero() {
            contrib_after += U512::from(bal.after);
        }
    }
    Some(OptedInStep {
        opted,
        contrib_before,
        contrib_after,
    })
}

fn build_reward_call<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
    alone: bool,
) -> Option<RewardStep> {
    if diff.calls.is_none() || diff.ran.tx().is_none() {
        return None;
    }
    let token = handler.address();
    let rpt_change = handler.global_reward_per_token.changed(diff);
    let rec_changes: Vec<(Address, Change<Address>)> = handler
        .user_reward_info
        .changed(diff)
        .into_iter()
        .filter_map(|(holder, info)| Some((holder, info.reward_recipient.changed(diff)?)))
        .collect();
    let mut set_calls = Vec::new();
    let mut dist_calls = Vec::new();
    for &frame in frames {
        match selector(frame) {
            Some(ITIP20::setRewardRecipientCall::SELECTOR) => {
                if let Some(c) = frame.decode::<ITIP20::setRewardRecipientCall>() {
                    set_calls.push((frame, c));
                }
            }
            Some(ITIP20::distributeRewardCall::SELECTOR) => {
                if let Some(c) = frame.decode::<ITIP20::distributeRewardCall>() {
                    dist_calls.push((frame, c));
                }
            }
            _ => {}
        }
    }
    if rpt_change.is_none()
        && rec_changes.is_empty()
        && set_calls.is_empty()
        && dist_calls.is_empty()
    {
        return None;
    }

    let mut error = None;
    let mut last_recipient = std::collections::BTreeMap::new();
    for (frame, call) in &set_calls {
        let logs = frame_logs(diff, frame);
        let announced = logs
            .iter()
            .filter(|log| log.address == token)
            .filter_map(|log| RewardRecipientSet::decode_log_data(&log.data).ok())
            .any(|e| e.holder == frame.caller && e.recipient == call.recipient);
        if !announced {
            error = Some("setRewardRecipient missing RewardRecipientSet event".to_string());
            break;
        }
        last_recipient.insert(frame.caller, call.recipient);
    }
    if error.is_none() {
        for (holder, expected) in &last_recipient {
            if let Some(actual) = reader.read(&handler.user_reward_info[*holder].reward_recipient)
                && actual != *expected
            {
                error = Some(format!(
                    "rewardRecipient for {holder} is {actual}, expected {expected}"
                ));
                break;
            }
        }
    }
    if error.is_none() {
        for (holder, change) in &rec_changes {
            if !last_recipient.contains_key(holder) {
                error = Some(format!(
                    "rewardRecipient for {holder} changed {} -> {} without setRewardRecipient",
                    change.before, change.after
                ));
                break;
            }
        }
    }
    if error.is_none()
        && let Some(rpt) = rpt_change
    {
        if rpt.after < rpt.before {
            error = Some(format!(
                "globalRewardPerToken decreased {} -> {}",
                rpt.before, rpt.after
            ));
        } else if dist_calls.is_empty() {
            error = Some(format!(
                "globalRewardPerToken changed {} -> {} without distributeReward",
                rpt.before, rpt.after
            ));
        }
    }
    if error.is_none() {
        for (frame, call) in &dist_calls {
            if call.amount.is_zero() {
                error = Some("distributeReward committed with zero amount".to_string());
                break;
            }
            let logs = frame_logs(diff, frame);
            let funded = logs
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| transfer(&log.data))
                .any(|t| t.from == frame.caller && t.to == token && t.amount == call.amount);
            if !funded {
                error =
                    Some("distributeReward missing Transfer(caller, token, amount)".to_string());
                break;
            }
            let announced = logs
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| RewardDistributed::decode_log_data(&log.data).ok())
                .any(|e| e.funder == frame.caller && e.amount == call.amount);
            if !announced {
                error = Some("distributeReward missing RewardDistributed event".to_string());
                break;
            }
        }
    }
    if error.is_none() && alone && dist_calls.len() == 1 {
        let (_, call) = &dist_calls[0];
        if let (Some(rpt), Some(opted_after)) = (
            model::around(reader, diff, &handler.global_reward_per_token),
            reader.read(&handler.opted_in_supply),
        ) {
            if opted_after == 0 {
                error = Some("distributeReward committed with optedInSupply == 0".to_string());
            } else if let Some(delta) = call
                .amount
                .checked_mul(ACC_PRECISION)
                .map(|v| v / U256::from(opted_after))
                && let Some(expected) = rpt.before.checked_add(delta)
                && rpt.after != expected
            {
                error = Some(format!(
                    "globalRewardPerToken ended at {}, expected {expected}",
                    rpt.after
                ));
            }
        }
    }

    Some(RewardStep { error })
}

fn build_reward_disabled(
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
) -> Option<RewardDisabled> {
    let rpt_changed = handler.global_reward_per_token.changed(diff);
    let rec_changed: Vec<Address> = handler
        .user_reward_info
        .changed(diff)
        .into_iter()
        .filter_map(|(holder, info)| info.reward_recipient.changed(diff).map(|_| holder))
        .collect();
    let noop_calls: Vec<&Frame> = frames
        .iter()
        .copied()
        .filter(|frame| {
            matches!(
                selector(frame),
                Some(
                    ITIP20::setRewardRecipientCall::SELECTOR
                        | ITIP20::distributeRewardCall::SELECTOR
                )
            )
        })
        .collect();
    if rpt_changed.is_none() && rec_changed.is_empty() && noop_calls.is_empty() {
        return None;
    }
    let mut error = None;
    if let Some(change) = rpt_changed {
        error = Some(format!(
            "globalRewardPerToken changed at T7+: {} -> {}",
            change.before, change.after
        ));
    } else if let Some(holder) = rec_changed.first() {
        error = Some(format!("rewardRecipient for {holder} changed at T7+"));
    } else if let Some(frame) = noop_calls
        .iter()
        .find(|frame| !frame_logs(diff, frame).is_empty())
    {
        error = Some(format!(
            "disabled reward call by {} emitted logs at T7+",
            frame.caller
        ));
    }
    Some(RewardDisabled { error })
}

fn build_claims<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    spec: TempoHardfork,
    frames: &[&Frame],
    alone: bool,
) -> Vec<ClaimCall> {
    let token = handler.address();
    let claims: Vec<&Frame> = frames
        .iter()
        .copied()
        .filter(|frame| selector(frame) == Some(ITIP20::claimRewardsCall::SELECTOR))
        .collect();
    claims
        .iter()
        .map(|&frame| {
            let caller = frame.caller;
            let logs = frame_logs(diff, frame);
            let Some(claimed) = frame.outcome.returns::<ITIP20::claimRewardsCall>() else {
                return ClaimCall {
                    caller,
                    error: Some("claimRewards return did not decode".to_string()),
                };
            };
            let paid_events: Vec<U256> = logs
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| transfer(&log.data))
                .filter(|t| t.from == token && t.to == caller)
                .map(|t| t.amount)
                .collect();
            let mut error = if claimed.is_zero() {
                paid_events
                    .iter()
                    .any(|amount| !amount.is_zero())
                    .then(|| "claimRewards returned 0 but transferred tokens".to_string())
            } else if paid_events != [claimed] {
                Some(format!(
                    "claimRewards returned {claimed} but Transfer events were {paid_events:?}"
                ))
            } else {
                None
            };
            if error.is_none() && alone && claims.len() == 1 {
                let contract_bal = model::around(reader, diff, &handler.balances[token]);
                let reward_bal = model::around(
                    reader,
                    diff,
                    &handler.user_reward_info[caller].reward_balance,
                );
                if let (Some(contract_bal), Some(reward_bal)) = (contract_bal, reward_bal) {
                    let accrued = if spec.is_t8() {
                        Some(U256::ZERO)
                    } else {
                        let recipient = model::around(
                            reader,
                            diff,
                            &handler.user_reward_info[caller].reward_recipient,
                        );
                        match recipient {
                            Some(r) if r.before == caller => {
                                let global_rpt = model::around(
                                    reader,
                                    diff,
                                    &handler.global_reward_per_token,
                                );
                                let user_rpt = model::around(
                                    reader,
                                    diff,
                                    &handler.user_reward_info[caller].reward_per_token,
                                );
                                let caller_bal =
                                    model::around(reader, diff, &handler.balances[caller]);
                                match (global_rpt, user_rpt, caller_bal) {
                                    (Some(g), Some(u), Some(b)) if g.before >= u.before => b
                                        .before
                                        .checked_mul(g.before - u.before)
                                        .map(|v| v / ACC_PRECISION),
                                    _ => None,
                                }
                            }
                            Some(_) => Some(U256::ZERO),
                            None => None,
                        }
                    };
                    if let Some(accrued) = accrued
                        && let Some(owed) = reward_bal.before.checked_add(accrued)
                    {
                        let expected_claim = owed.min(contract_bal.before);
                        let expected_rem = owed - expected_claim;
                        if claimed != expected_claim {
                            error = Some(format!(
                                "claimRewards returned {claimed}, expected {expected_claim} (owed {owed}, contract balance {})",
                                contract_bal.before
                            ));
                        } else if reward_bal.after != expected_rem {
                            error = Some(format!(
                                "rewardBalance ended at {}, expected {expected_rem}",
                                reward_bal.after
                            ));
                        }
                    }
                }
            }
            ClaimCall { caller, error }
        })
        .collect()
}
