//! TIP-20 reward distribution, opted-in supply tracking, T7+ disablement and claim invariants.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, U256, U512};
use alloy_sol_types::SolCall;
use invariants_core::{CallKind, Frame, check, ensure_eq};
use tempo_contracts::precompiles::{
    ITIP20::{self, RewardDistributed, RewardRecipientSet},
    TIP_FEE_MANAGER_ADDRESS,
};
use tempo_precompiles::{
    storage::ContractStorage,
    tip20::{TIP20Token, rewards::ACC_PRECISION},
};

use super::{around, frame_logs, has_event, selector, transfer, verdict};
use crate::{
    Check, Checked, TempoHardfork,
    model::{Reader, Scope},
    storage::{Change, Changed, Diff},
};

pub const OPTED_IN_STEP: &str = "TEMPO-TIP20-OPTED-IN-STEP";
pub const REWARD_CALL: &str = "TEMPO-TIP20-REWARD-CALL";
pub const REWARD_DISABLED: &str = "TEMPO-TIP20-REWARD-DISABLED";
pub const CLAIM_REWARDS: &str = "TEMPO-TIP20-CLAIM-REWARDS";

/// Checks opted-in supply tracking, reward distribution, T7+ disablement and reward claims for
/// `token` in `diff`.
pub(crate) fn check<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) {
    let handler = TIP20Token::from_address_unchecked(token);
    let opted_in_step = (!scope.spec.is_t8())
        .then(|| build_opted_in_step(reader, &handler, diff))
        .flatten();

    // Exclude steps where fees or another precompile mutated this token outside the single frame.
    let mut non_static = frames
        .iter()
        .copied()
        .filter(|f| f.kind != CallKind::StaticCall);
    let alone = diff.calls.is_some()
        && diff.ran.tx().is_some()
        && non_static.next().is_some_and(|only| {
            non_static.next().is_none()
                && !diff
                    .logs
                    .iter()
                    .enumerate()
                    .any(|(i, log)| log.address == token && !only.logs.contains(&i))
        })
        && handler.balances[TIP_FEE_MANAGER_ADDRESS]
            .changed(diff)
            .is_none();

    let reward_call = (!scope.spec.is_t7())
        .then(|| build_reward_call(reader, &handler, diff, frames, alone))
        .flatten();
    let disabled = scope
        .spec
        .is_t7()
        .then(|| build_reward_disabled(&handler, diff, frames))
        .flatten();
    let claims = build_claims(reader, &handler, diff, scope.spec, frames, alone);

    if opted_in_step.is_none() && reward_call.is_none() && disabled.is_none() && claims.is_empty() {
        return;
    }
    reader.run(
        CHECKS,
        &TokenRewards {
            token,
            opted_in_step,
            reward_call,
            disabled,
            claims,
        },
    );
}

/// Reward accounting and call observations for one token in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRewards {
    pub token: Address,
    opted_in_step: Option<OptedInStep>,
    reward_call: Option<Result<(), String>>,
    disabled: Option<Result<(), String>>,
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
        judge: |r: &TokenRewards| verdict(r.reward_call.as_ref()?),
    },
    check! {
        id: REWARD_DISABLED,
        doc: "From T7, `setRewardRecipient` and `distributeReward` are no-ops, and neither `globalRewardPerToken` nor any account's `rewardRecipient` changes.",
        since: TempoHardfork::T7,
        judge: |r: &TokenRewards| verdict(r.disabled.as_ref()?),
    },
    check! {
        id: CLAIM_REWARDS,
        doc: "Each committed `claimRewards` transfers its returned amount from the token's balance to the caller, bounded by the token's balance and the caller's owed rewards.",
        covers: ["TEMPO-TIP14", "TEMPO-TIP15"],
        over: |r: &TokenRewards| &r.claims,
        judge: |_, claim| verdict(&claim.result),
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
struct ClaimCall {
    caller: Address,
    result: Result<(), String>,
}

impl fmt::Display for ClaimCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called claimRewards", self.caller)
    }
}

fn build_opted_in_step<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
) -> Option<OptedInStep> {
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
    let opted = opted_changed.or_else(|| around(reader, diff, &handler.opted_in_supply))?;

    let mut contrib_before = U512::ZERO;
    let mut contrib_after = U512::ZERO;
    let system = [Address::ZERO, handler.address(), TIP_FEE_MANAGER_ADDRESS];
    for holder in holders {
        let rec = around(
            reader,
            diff,
            &handler.user_reward_info[holder].reward_recipient,
        );
        let rec = if system.contains(&holder) {
            let r = rec.unwrap_or_default();
            if !r.before.is_zero() || !r.after.is_zero() {
                return None;
            }
            r
        } else {
            rec?
        };
        if rec.before.is_zero() && rec.after.is_zero() {
            continue;
        }
        let bal = around(reader, diff, &handler.balances[holder])?;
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
) -> Option<Result<(), String>> {
    if diff.calls.is_none() || diff.ran.tx().is_none() {
        return None;
    }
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
    Some((|| {
        let token = handler.address();
        let mut last_recipient = BTreeMap::new();
        for (frame, call) in &set_calls {
            let logs = frame_logs(diff, frame);
            if !has_event::<RewardRecipientSet>(logs, token, |e| {
                e.holder == frame.caller && e.recipient == call.recipient
            }) {
                return Err("setRewardRecipient missing RewardRecipientSet event".to_string());
            }
            last_recipient.insert(frame.caller, call.recipient);
        }
        for (holder, expected) in &last_recipient {
            if let Some(actual) = reader.read(&handler.user_reward_info[*holder].reward_recipient)
                && actual != *expected
            {
                return Err(format!(
                    "rewardRecipient for {holder} is {actual}, expected {expected}"
                ));
            }
        }
        for (holder, change) in &rec_changes {
            if !last_recipient.contains_key(holder) {
                return Err(format!(
                    "rewardRecipient for {holder} changed {} -> {} without setRewardRecipient",
                    change.before, change.after
                ));
            }
        }
        if let Some(rpt) = rpt_change {
            if rpt.after < rpt.before {
                return Err(format!(
                    "globalRewardPerToken decreased {} -> {}",
                    rpt.before, rpt.after
                ));
            }
            if dist_calls.is_empty() {
                return Err(format!(
                    "globalRewardPerToken changed {} -> {} without distributeReward",
                    rpt.before, rpt.after
                ));
            }
        }
        for (frame, call) in &dist_calls {
            if call.amount.is_zero() {
                return Err("distributeReward committed with zero amount".to_string());
            }
            let logs = frame_logs(diff, frame);
            let funded = logs
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| transfer(&log.data))
                .any(|t| t.from == frame.caller && t.to == token && t.amount == call.amount);
            if !funded {
                return Err("distributeReward missing Transfer(caller, token, amount)".to_string());
            }
            if !has_event::<RewardDistributed>(logs, token, |e| {
                e.funder == frame.caller && e.amount == call.amount
            }) {
                return Err("distributeReward missing RewardDistributed event".to_string());
            }
        }
        if alone
            && let [(_, call)] = dist_calls.as_slice()
            && let (Some(rpt), Some(opted_after)) = (
                around(reader, diff, &handler.global_reward_per_token),
                reader.read(&handler.opted_in_supply),
            )
        {
            if opted_after == 0 {
                return Err("distributeReward committed with optedInSupply == 0".to_string());
            }
            if let Some(expected) = call
                .amount
                .checked_mul(ACC_PRECISION)
                .and_then(|v| rpt.before.checked_add(v / U256::from(opted_after)))
                && rpt.after != expected
            {
                return Err(format!(
                    "globalRewardPerToken ended at {}, expected {expected}",
                    rpt.after
                ));
            }
        }
        Ok(())
    })())
}

fn build_reward_disabled(
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
) -> Option<Result<(), String>> {
    if let Some(change) = handler.global_reward_per_token.changed(diff) {
        return Some(Err(format!(
            "globalRewardPerToken changed at T7+: {} -> {}",
            change.before, change.after
        )));
    }
    if let Some(holder) = handler
        .user_reward_info
        .changed(diff)
        .into_iter()
        .find_map(|(holder, info)| info.reward_recipient.changed(diff).map(|_| holder))
    {
        return Some(Err(format!("rewardRecipient for {holder} changed at T7+")));
    }
    let mut saw_noop = false;
    for &frame in frames {
        if matches!(
            selector(frame),
            Some(ITIP20::setRewardRecipientCall::SELECTOR | ITIP20::distributeRewardCall::SELECTOR)
        ) {
            saw_noop = true;
            if !frame_logs(diff, frame).is_empty() {
                return Some(Err(format!(
                    "disabled reward call by {} emitted logs at T7+",
                    frame.caller
                )));
            }
        }
    }
    saw_noop.then_some(Ok(()))
}

fn build_claims<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    spec: TempoHardfork,
    frames: &[&Frame],
    alone: bool,
) -> Vec<ClaimCall> {
    let claim_count = frames
        .iter()
        .filter(|f| selector(f) == Some(ITIP20::claimRewardsCall::SELECTOR))
        .count();
    frames
        .iter()
        .copied()
        .filter(|f| selector(f) == Some(ITIP20::claimRewardsCall::SELECTOR))
        .map(|frame| ClaimCall {
            caller: frame.caller,
            result: check_claim(
                reader,
                handler,
                diff,
                spec,
                frame,
                alone && claim_count == 1,
            ),
        })
        .collect()
}

fn check_claim<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    spec: TempoHardfork,
    frame: &Frame,
    exact: bool,
) -> Result<(), String> {
    let token = handler.address();
    let caller = frame.caller;
    let claimed = frame
        .outcome
        .returns::<ITIP20::claimRewardsCall>()
        .ok_or_else(|| "claimRewards return did not decode".to_string())?;
    let mut paid = frame_logs(diff, frame)
        .iter()
        .filter(|log| log.address == token)
        .filter_map(|log| transfer(&log.data))
        .filter(|t| t.from == token && t.to == caller)
        .map(|t| t.amount);
    if claimed.is_zero() {
        if paid.any(|amount| !amount.is_zero()) {
            return Err("claimRewards returned 0 but transferred tokens".to_string());
        }
    } else if paid.next() != Some(claimed) || paid.next().is_some() {
        return Err(format!(
            "claimRewards returned {claimed} without matching Transfer event"
        ));
    }
    if !exact {
        return Ok(());
    }
    let (Some(contract_bal), Some(reward_bal)) = (
        around(reader, diff, &handler.balances[token]),
        around(
            reader,
            diff,
            &handler.user_reward_info[caller].reward_balance,
        ),
    ) else {
        return Ok(());
    };
    let accrued = if spec.is_t8() {
        Some(U256::ZERO)
    } else {
        match around(
            reader,
            diff,
            &handler.user_reward_info[caller].reward_recipient,
        ) {
            Some(r) if r.before == caller => {
                match (
                    around(reader, diff, &handler.global_reward_per_token),
                    around(
                        reader,
                        diff,
                        &handler.user_reward_info[caller].reward_per_token,
                    ),
                    around(reader, diff, &handler.balances[caller]),
                ) {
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
    if let Some(owed) = accrued.and_then(|a| reward_bal.before.checked_add(a)) {
        let expected_claim = owed.min(contract_bal.before);
        let expected_rem = owed - expected_claim;
        if claimed != expected_claim {
            return Err(format!(
                "claimRewards returned {claimed}, expected {expected_claim} (owed {owed}, contract balance {})",
                contract_bal.before
            ));
        }
        if reward_bal.after != expected_rem {
            return Err(format!(
                "rewardBalance ended at {}, expected {expected_rem}",
                reward_bal.after
            ));
        }
    }
    Ok(())
}
