//! The committed calls into the fee manager that change its books, paired with the events each
//! emitted: who called, what it asked for and what it returned must be what its events say.

use std::fmt;

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolEventInterface};
use invariants_core::{Frame, ensure};

use super::{
    IFeeManager, IFeeManagerEvents, ITIPFeeAMM, ITIPFeeAMMEvents, TIP_FEE_MANAGER_ADDRESS,
};
use crate::{
    Verdict,
    model::{self, Reader},
    storage::Diff,
    tip20,
};
use tempo_precompiles::tip_fee_manager::TipFeeManager;

/// A committed call into the fee manager that changes its books, with the fee manager events it
/// emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeCall {
    /// Who called.
    pub caller: Address,
    /// What it called, with what it returned.
    pub called: Called,
    /// The fee manager's AMM events it emitted, in order.
    pub amm: Vec<ITIPFeeAMMEvents>,
    /// The fee manager's fee events it emitted, in order.
    pub set: Vec<IFeeManagerEvents>,
}

/// A call that changes the fee manager's books, with what it returned, `None` when that does not
/// decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    /// With the liquidity it minted and what the caller paid the fee manager in the validator
    /// token.
    Mint(ITIPFeeAMM::mintCall, Option<U256>, U256),
    /// With what the fee manager paid `to` in the user and validator token.
    Burn(ITIPFeeAMM::burnCall, Option<(U256, U256)>, (U256, U256)),
    /// With what the fee manager paid `to` in the user token and the caller paid it in the
    /// validator token.
    Rebalance(ITIPFeeAMM::rebalanceSwapCall, Option<U256>, (U256, U256)),
    /// With the caller's user token when it called, `None` when the state lacks it.
    UserToken(Address, Option<Address>),
    /// With the token it set.
    ValidatorToken(Address),
    /// With the fees collected for the validator in the token when it called, `None` when the
    /// state lacks them.
    Distribute(IFeeManager::distributeFeesCall, Option<U256>),
}

impl fmt::Display for FeeCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let function = match self.called {
            Called::Mint(..) => "mint",
            Called::Burn(..) => "burn",
            Called::Rebalance(..) => "rebalanceSwap",
            Called::UserToken(..) => "setUserToken",
            Called::ValidatorToken(_) => "setValidatorToken",
            Called::Distribute(..) => "distributeFees",
        };
        write!(f, "{} called {function}", self.caller)
    }
}

/// The committed calls into the fee manager in `diff` that change its books, in order, `None`
/// when calls were not traced.
pub(super) fn read<R: Reader>(reader: &R, diff: &Diff) -> Option<Vec<FeeCall>> {
    diff.calls.as_ref()?;
    let calls = diff
        .calls_to(TIP_FEE_MANAGER_ADDRESS)
        .filter(|frame| frame.committed)
        .filter_map(|frame| call(reader, diff, frame))
        .collect();
    Some(calls)
}

fn call<R: Reader>(reader: &R, diff: &Diff, frame: &Frame) -> Option<FeeCall> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let logs = diff.logs.get(frame.logs.clone()).unwrap_or_default();
    let called = match selector {
        ITIPFeeAMM::mintCall::SELECTOR => {
            let call: ITIPFeeAMM::mintCall = frame.decode()?;
            let paid = tip20::received(
                logs,
                frame.caller,
                TIP_FEE_MANAGER_ADDRESS,
                call.validatorToken,
            );
            let liquidity = frame.outcome.returns::<ITIPFeeAMM::mintCall>();
            Called::Mint(call, liquidity, paid)
        }
        ITIPFeeAMM::burnCall::SELECTOR => {
            let call: ITIPFeeAMM::burnCall = frame.decode()?;
            // A payout the recipient's receive policy blocks goes to the guard instead.
            let received = (
                tip20::received(logs, TIP_FEE_MANAGER_ADDRESS, call.to, call.userToken),
                tip20::received(logs, TIP_FEE_MANAGER_ADDRESS, call.to, call.validatorToken),
            );
            Called::Burn(
                call,
                frame
                    .outcome
                    .returns::<ITIPFeeAMM::burnCall>()
                    .map(|paid| (paid.amountUserToken, paid.amountValidatorToken)),
                received,
            )
        }
        ITIPFeeAMM::rebalanceSwapCall::SELECTOR => {
            let call: ITIPFeeAMM::rebalanceSwapCall = frame.decode()?;
            let moved = (
                tip20::received(logs, TIP_FEE_MANAGER_ADDRESS, call.to, call.userToken),
                tip20::received(
                    logs,
                    frame.caller,
                    TIP_FEE_MANAGER_ADDRESS,
                    call.validatorToken,
                ),
            );
            let amount_in = frame.outcome.returns::<ITIPFeeAMM::rebalanceSwapCall>();
            Called::Rebalance(call, amount_in, moved)
        }
        IFeeManager::setUserTokenCall::SELECTOR => {
            let token = frame.decode::<IFeeManager::setUserTokenCall>()?.token;
            // The token set last before the call, else stored before the step.
            let before = diff.logs.get(..frame.logs.start).unwrap_or_default();
            let current = before
                .iter()
                .filter(|log| log.address == TIP_FEE_MANAGER_ADDRESS)
                .filter_map(|log| {
                    IFeeManagerEvents::decode_raw_log(log.topics(), &log.data.data).ok()
                })
                .filter_map(|event| match event {
                    IFeeManagerEvents::UserTokenSet(e) if e.user == frame.caller => Some(e.token),
                    _ => None,
                })
                .last()
                .or_else(|| {
                    let slot = &TipFeeManager::new().user_tokens[frame.caller];
                    model::around(reader, diff, slot).map(|c| c.before)
                });
            Called::UserToken(token, current)
        }
        IFeeManager::setValidatorTokenCall::SELECTOR => {
            Called::ValidatorToken(frame.decode::<IFeeManager::setValidatorTokenCall>()?.token)
        }
        IFeeManager::distributeFeesCall::SELECTOR => {
            let call: IFeeManager::distributeFeesCall = frame.decode()?;
            // Zero once distributed earlier in the step, else stored before the step.
            let before = diff.logs.get(..frame.logs.start).unwrap_or_default();
            let distributed = before
                .iter()
                .filter(|log| log.address == TIP_FEE_MANAGER_ADDRESS)
                .filter_map(|log| {
                    IFeeManagerEvents::decode_raw_log(log.topics(), &log.data.data).ok()
                })
                .any(|event| {
                    matches!(event, IFeeManagerEvents::FeesDistributed(e)
                        if (e.validator, e.token) == (call.validator, call.token))
                });
            let balance = if distributed {
                Some(U256::ZERO)
            } else {
                let slot = &TipFeeManager::new().collected_fees[call.validator][call.token];
                model::around(reader, diff, slot).map(|c| c.before)
            };
            Called::Distribute(call, balance)
        }
        _ => return None,
    };
    let (mut amm, mut set) = (Vec::new(), Vec::new());
    for log in logs
        .iter()
        .filter(|log| log.address == TIP_FEE_MANAGER_ADDRESS)
    {
        let (topics, data) = (log.topics(), &log.data.data);
        if let Ok(event) = ITIPFeeAMMEvents::decode_raw_log(topics, data) {
            amm.push(event);
        } else if let Ok(event) = IFeeManagerEvents::decode_raw_log(topics, data) {
            set.push(event);
        }
    }
    Some(FeeCall {
        caller: frame.caller,
        called,
        amm,
        set,
    })
}

/// Whether `call` emitted exactly the one event its arguments, caller and return value say.
pub(super) fn judge(call: &FeeCall) -> Option<Verdict> {
    let caller = call.caller;
    match (&call.called, call.amm.as_slice(), call.set.as_slice()) {
        (Called::Mint(c, liquidity, paid), [ITIPFeeAMMEvents::Mint(e)], []) => ensure!(
            (
                e.sender,
                e.to,
                e.userToken,
                e.validatorToken,
                e.amountValidatorToken
            ) == (
                caller,
                c.to,
                c.userToken,
                c.validatorToken,
                c.amountValidatorToken
            ) && liquidity.is_none_or(|l| l == e.liquidity)
                && *paid == c.amountValidatorToken,
            "returned {liquidity:?}, paid {paid}, emitted {e:?}"
        ),
        (Called::Burn(c, paid, received), [ITIPFeeAMMEvents::Burn(e)], []) => ensure!(
            (e.sender, e.to, e.userToken, e.validatorToken, e.liquidity)
                == (caller, c.to, c.userToken, c.validatorToken, c.liquidity)
                && paid.is_none_or(|p| p == (e.amountUserToken, e.amountValidatorToken))
                && *received == (e.amountUserToken, e.amountValidatorToken),
            "returned {paid:?}, paid {} {received:?}, emitted {e:?}",
            c.to
        ),
        (Called::Rebalance(c, amount_in, moved), [ITIPFeeAMMEvents::RebalanceSwap(e)], []) => {
            ensure!(
                (e.swapper, e.userToken, e.validatorToken, e.amountOut)
                    == (caller, c.userToken, c.validatorToken, c.amountOut)
                    && amount_in.is_none_or(|a| a == e.amountIn)
                    && *moved == (c.amountOut, e.amountIn),
                "returned {amount_in:?}, paid {} and took {moved:?}, emitted {e:?}",
                c.to
            )
        }
        (Called::UserToken(token, _), [], [IFeeManagerEvents::UserTokenSet(e)]) => {
            ensure!((e.user, e.token) == (caller, *token), "emitted {e:?}")
        }
        // A user token already set to it is left as it was.
        (Called::UserToken(token, current), [], []) => {
            ensure!(
                current.is_none_or(|c| c == *token),
                "set to {token} from {current:?} without an event"
            )
        }
        (Called::ValidatorToken(token), [], [IFeeManagerEvents::ValidatorTokenSet(e)]) => {
            ensure!((e.validator, e.token) == (caller, *token), "emitted {e:?}")
        }
        (Called::Distribute(c, balance), [], [IFeeManagerEvents::FeesDistributed(e)]) => ensure!(
            (e.validator, e.token) == (c.validator, c.token)
                && !e.amount.is_zero()
                && balance.is_none_or(|b| b == e.amount),
            "collected {balance:?}, emitted {e:?}"
        ),
        // A distribution with nothing collected is a no-op.
        (Called::Distribute(c, balance), [], []) => ensure!(
            balance.is_none_or(|b| b.is_zero()),
            "left {balance:?} of {} collected for {} undistributed",
            c.token,
            c.validator
        ),
        (_, amm, set) => Some(Verdict::Broken(format!(
            "emitted {} AMM and {} fee events: {amm:?} {set:?}",
            amm.len(),
            set.len()
        ))),
    }
}
