//! TIP-20 reward disablement and claim invariants.

use std::fmt;

use alloy_primitives::Address;
use alloy_sol_types::SolCall;
use invariants_core::{CallKind, Frame, check};
use tempo_contracts::precompiles::{ITIP20, TIP_FEE_MANAGER_ADDRESS};
use tempo_precompiles::{storage::ContractStorage, tip20::TIP20Token};

use super::{around, frame_logs, selector, transfer, verdict};
use crate::{
    Check, Checked, TempoHardfork,
    model::Reader,
    storage::{Changed, Diff},
};

pub const REWARD_DISABLED: &str = "TEMPO-TIP20-REWARD-DISABLED";
pub const CLAIM_REWARDS: &str = "TEMPO-TIP20-CLAIM-REWARDS";

/// Checks reward disablement and reward claims for `token` in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, token: Address, diff: &Diff, frames: &[&Frame]) {
    let handler = TIP20Token::from_address_unchecked(token);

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

    let disabled = build_reward_disabled(&handler, diff, frames);
    let claims = build_claims(reader, &handler, diff, frames, alone);

    if disabled.is_none() && claims.is_empty() {
        return;
    }
    reader.run(
        CHECKS,
        &TokenRewards {
            token,
            disabled,
            claims,
        },
    );
}

/// Reward accounting and call observations for one token in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRewards {
    pub token: Address,
    disabled: Option<Result<(), String>>,
    claims: Vec<ClaimCall>,
}

impl fmt::Display for TokenRewards {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

/// TIP-20 reward invariants.
pub const CHECKS: &[Check<TokenRewards>] = &[
    check! {
        id: REWARD_DISABLED,
        doc: "`setRewardRecipient` and `distributeReward` are no-ops, and neither `globalRewardPerToken` nor any account's `rewardRecipient` changes.",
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
struct ClaimCall {
    caller: Address,
    result: Result<(), String>,
}

impl fmt::Display for ClaimCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called claimRewards", self.caller)
    }
}

fn build_reward_disabled(
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
) -> Option<Result<(), String>> {
    if let Some(change) = handler.global_reward_per_token.changed(diff) {
        return Some(Err(format!(
            "globalRewardPerToken changed: {} -> {}",
            change.before, change.after
        )));
    }
    if let Some(holder) = handler
        .user_reward_info
        .changed(diff)
        .into_iter()
        .find_map(|(holder, info)| info.reward_recipient.changed(diff).map(|_| holder))
    {
        return Some(Err(format!("rewardRecipient for {holder} changed")));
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
                    "disabled reward call by {} emitted logs",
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
            result: check_claim(reader, handler, diff, frame, alone && claim_count == 1),
        })
        .collect()
}

fn check_claim<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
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
    // Rewards no longer accrue, so a claim owes exactly the stored reward balance.
    let owed = reward_bal.before;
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
    Ok(())
}
