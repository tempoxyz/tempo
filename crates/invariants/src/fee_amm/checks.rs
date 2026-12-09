//! The fee manager and fee AMM invariants, judged on what a step wrote.

use std::collections::BTreeMap;

use alloy_primitives::{Address, U256, U512};
use invariants_core::{check, ensure, ensure_eq};
use tempo_precompiles::tip_fee_manager::amm::{M, N, SCALE};

use super::{Called, FeeCall, Flows, ITIPFeeAMMEvents, MIN_LIQUIDITY, PoolFlow, calls};
use crate::{Check, Verdict, storage::Diff};

/// The fee manager's views answer. Counted by runners that probe exits, not judged by a check here.
pub const VIEW: &str = "TEMPO-FEE-VIEW";
pub const FEE_CUSTODY: &str = "TEMPO-FEE-CUSTODY";
pub const POOL_PAIR: &str = "TEMPO-AMM-POOL-PAIR";
pub const POOL_SHAPE: &str = "TEMPO-AMM-POOL-SHAPE";
pub const LP_SUPPLY: &str = "TEMPO-AMM-LP-SUPPLY";
pub const POOL_FLOW: &str = "TEMPO-AMM-POOL-FLOW";
pub const LP_BALANCE: &str = "TEMPO-AMM-LP-BALANCE";
pub const DISTRIBUTE: &str = "TEMPO-FEE-DISTRIBUTE";
pub const TOKEN_SET: &str = "TEMPO-FEE-TOKEN-SET";
pub const TRANSIENT: &str = "TEMPO-FEE-TRANSIENT";
pub const SETTLE: &str = "TEMPO-FEE-SETTLE";
pub const ROUTE: &str = "TEMPO-FEE-ROUTE";
pub const CALL: &str = "TEMPO-FEE-CALL";
pub const CHARGE: &str = "TEMPO-FEE-CHARGE";

pub const DIFF_CHECKS: &[Check<Diff>] = &[check! {
    id: CHARGE,
    doc: "A transaction whose fee limit is non-zero logs, outside its calls, exactly one `Transfer` into the fee manager: from its fee payer, of its gas used at its effective gas price; one whose fee limit is zero logs none. As `TEMPO-TIP20-TRANSFER-EVENTS` moves each balance by exactly its `Transfer`s, its fee payer, not a sponsored transaction's sender, pays exactly that fee once the unused part of its fee limit is refunded, and no other account pays any of it.",
    covers: ["TX10"],
    over: |diff: &Diff| diff.ran.tx(),
    judge: |diff, tx| {
        let charged: Vec<(Address, U256)> =
            super::settlement(diff)?.map(|(_, t)| (t.from, t.amount)).collect();
        // Neither collected nor settled when the fee limit is zero.
        let fee: Vec<(Address, U256)> =
            (!tx.fee_limit().is_zero()).then(|| (tx.fee_payer, tx.fee())).into_iter().collect();
        ensure_eq!(charged, fee, "fee limit {}", tx.fee_limit())
    },
}];

pub const CHECKS: &[Check<Flows>] = &[
    // More can come in than it comes to owe, such as a plain transfer or mint to it.
    check! {
        id: FEE_CUSTODY,
        doc: "The fee manager's holdings of each token never fall by more than what it owes in it (its pools' reserves and the fees it collected), so they keep covering what it owes.",
        covers: ["TEMPO-FEE5", "TEMPO-AMM13"],
        over: |flows: &Flows| flows.tokens(),
        judge: |f, token| {
            // A pool no known pair names owes tokens nobody can tell, which `POOL_PAIR` fails.
            if f.unknown_pools > 0 {
                return None;
            }
            // `held.after + Σ owed.before >= held.before + Σ owed.after`, over what changed.
            let (mut kept, mut due) = f
                .held
                .get(token)
                .map_or((U512::ZERO, U512::ZERO), |c| (U512::from(c.after), U512::from(c.before)));
            for owed in f.owed(*token) {
                kept += U512::from(owed.before);
                due += U512::from(owed.after);
            }
            ensure!(kept >= due, "token {token} kept {kept}, owes {due} more")
        },
    },
    check! {
        id: POOL_PAIR,
        doc: "Every pool a step writes is of a pair of the chain's tokens.",
        judge: |f: &Flows| ensure!(f.unknown_pools == 0, "wrote {} pools of no known token pair", f.unknown_pools),
    },
    // Judged only on a pool shaped well before the step, so a malformed pre-state is not
    // reported as the step's.
    check! {
        id: POOL_SHAPE,
        doc: "A pool is uninitialized (no LP supply or reserves) or has at least the locked minimum LP supply.",
        covers: ["TEMPO-AMM15", "TEMPO-AMM30"],
        over: |flows: &Flows| &flows.pools,
        judge: |_, p| {
            let (user, validator, supply) = (p.reserve_user?, p.reserve_validator?, p.total_supply?);
            let shaped = |user: u128, validator: u128, supply: U256| {
                if supply.is_zero() { user == 0 && validator == 0 } else { supply >= MIN_LIQUIDITY }
            };
            if !shaped(user.before, validator.before, supply.before) {
                return None;
            }
            ensure!(
                shaped(user.after, validator.after, supply.after),
                "reserves ({}, {}) over LP supply {} (MIN_LIQUIDITY {MIN_LIQUIDITY})",
                user.after,
                validator.after,
                supply.after
            )
        },
    },
    // An initialized pool's supply is the locked minimum plus every holder's LP, so it holds of
    // every holder once each step moves the supply by what it moves the LP.
    check! {
        id: LP_SUPPLY,
        doc: "The LP supply moves by exactly what the LP balances move, plus the locked minimum when a pool is initialized.",
        covers: ["TEMPO-AMM14", "TEMPO-AMM28"],
        over: |flows: &Flows| &flows.pools,
        judge: |_, p| {
            let (before, after) = p
                .total_supply
                .map_or((U512::ZERO, U512::ZERO), |c| (U512::from(c.before), U512::from(c.after)));
            let locked = if before.is_zero() && !after.is_zero() { U512::from(MIN_LIQUIDITY) } else { U512::ZERO };
            let (mut gained, mut lost) = (U512::ZERO, U512::ZERO);
            for lp in p.lp.values() {
                gained += U512::from(lp.after);
                lost += U512::from(lp.before);
            }
            ensure_eq!(after + lost, before + gained + locked, "LP supply {before} -> {after}")
        },
    },
    check! {
        id: POOL_FLOW,
        doc: "A pool's reserves and LP supply move exactly as its `Mint`, `Burn` and `RebalanceSwap` events say, in order and at the AMM's rates, and then by at most one fee swap at `M`.",
        covers: [
            "TEMPO-AMM1", "TEMPO-AMM2", "TEMPO-AMM4", "TEMPO-AMM5", "TEMPO-AMM6", "TEMPO-AMM9",
            "TEMPO-AMM10", "TEMPO-AMM11", "TEMPO-AMM18", "TEMPO-AMM19", "TEMPO-AMM22",
            "TEMPO-AMM23", "TEMPO-AMM25", "TEMPO-AMM26", "TEMPO-FEE6",
        ],
        over: |flows: &Flows| flows.pools.iter().filter(|_| flows.logged),
        judge: |_, p| replay(p),
    },
    check! {
        id: LP_BALANCE,
        doc: "Each LP balance of a pool moves by exactly the liquidity its `Mint`s gave and its `Burn`s took, in order, and never burns more than it holds.",
        covers: ["TEMPO-AMM3", "TEMPO-AMM7"],
        over: |flows: &Flows| flows.pools.iter().filter(|_| flows.logged),
        judge: |_, p| {
            // Each holder's LP replayed from before the step through the events, in order.
            let mut lp: BTreeMap<Address, U512> =
                p.lp.iter().map(|(&holder, c)| (holder, U512::from(c.before))).collect();
            for (i, event) in p.events.iter().enumerate() {
                match event {
                    ITIPFeeAMMEvents::Mint(m) => *lp.entry(m.to).or_default() += U512::from(m.liquidity),
                    ITIPFeeAMMEvents::Burn(b) => {
                        let held = lp.entry(b.sender).or_default();
                        let Some(left) = held.checked_sub(U512::from(b.liquidity)) else {
                            return Some(Verdict::Broken(format!(
                                "event {i}: {} burned {} LP holding {held}",
                                b.sender, b.liquidity
                            )));
                        };
                        *held = left;
                    }
                    ITIPFeeAMMEvents::RebalanceSwap(_) => {}
                }
            }
            let wrong: Vec<String> = lp
                .iter()
                .filter(|(holder, replayed)| {
                    U512::from(p.lp.get(*holder).map_or(U256::ZERO, |c| c.after)) != **replayed
                })
                .map(|(holder, _)| holder.to_string())
                .collect();
            ensure!(wrong.is_empty(), "LP balances of {} disagree with the mints and burns", wrong.join(", "))
        },
    },
    check! {
        id: DISTRIBUTE,
        doc: "Distributing a validator's collected fees in a token pays them in full and zeroes them, and nothing else lowers them.",
        covers: ["TEMPO-FEE3", "TEMPO-FEE4", "TEMPO-AMM29"],
        over: |flows: &Flows| flows.fees.iter().filter(|_| flows.logged),
        judge: |f, fee| {
            // The transaction's fee swap credits the beneficiary after any distribution.
            let credited = fee.validator == f.beneficiary && f.validator_token == Some(fee.token);
            match (fee.distributed, fee.change) {
                (Some((amount, false)), _) => Some(Verdict::Broken(format!(
                    "distributed {amount} without transferring it to the validator"
                ))),
                (Some((amount, true)), Some(c)) => ensure!(
                    c.before == amount && (c.after.is_zero() || credited),
                    "distributed {amount}, collected fees {} -> {}",
                    c.before,
                    c.after
                ),
                (Some(_), None) => None,
                (None, Some(c)) => ensure!(
                    c.after >= c.before,
                    "collected fees {} -> {} without a distribution",
                    c.before,
                    c.after
                ),
                (None, None) => None,
            }
        },
    },
    check! {
        id: SETTLE,
        doc: "A transaction's fee swaps run only through its route, direct or through one intermediate, and add exactly what they pay out (or the fee itself in the validator's token) to the beneficiary's collected fees, which nothing else raises.",
        covers: [
            "TEMPO-AMM31", "TEMPO-AMM35", "TEMPO-AMM36", "TEMPO-AMM37", "TEMPO-FEE7", "TEMPO-FEE9",
            "TEMPO-FEE11",
        ],
        judge: |f: &Flows| {
            let s = f.settled.as_ref()?;
            let Some(route) = &s.route else {
                return Some(Verdict::Broken(format!(
                    "no route of fee swaps {:?} settles {:?}",
                    s.swapped, s.paid
                )));
            };
            let stray: Vec<_> = s.swapped.iter().filter(|(pair, _)| !route.contains(pair)).collect();
            if !stray.is_empty() {
                return Some(Verdict::Broken(format!("fee swaps {stray:?} off the route {route:?}")));
            }
            let validator_token = f.validator_token?;
            let credited = |validator: Address, token: Address| {
                (validator, token) == (f.beneficiary, validator_token)
            };
            let mut wrong = Vec::new();
            for fee in &f.fees {
                let expected = if credited(fee.validator, fee.token) { s.credit } else { U256::ZERO };
                // A distribution zeroes them before the transaction settles.
                let raised = match (fee.distributed, fee.change) {
                    (Some(_), Some(c)) => c.after,
                    (Some(_), None) => continue,
                    // Lowered without a distribution, which DISTRIBUTE fails.
                    (None, Some(c)) => match c.after.checked_sub(c.before) {
                        Some(raised) => raised,
                        None => continue,
                    },
                    (None, None) => U256::ZERO,
                };
                if raised != expected {
                    wrong.push(format!("{fee} raised by {raised}, expected {expected}"));
                }
            }
            if !s.credit.is_zero() && !f.fees.iter().any(|fee| credited(fee.validator, fee.token)) {
                wrong.push(format!("fees of {} not credited {}", f.beneficiary, s.credit));
            }
            ensure!(wrong.is_empty(), "settling {:?}: {}", s.paid, wrong.join("; "))
        },
    },
    check! {
        id: ROUTE,
        doc: "A fee swaps directly when the direct pool's validator reserve before the transaction covers what its most fee swaps to, and through the fee token's quote token only when it does not and both hops' reserves cover theirs.",
        covers: ["TEMPO-FEE8"],
        judge: |f: &Flows| {
            let planned = f.settled.as_ref()?.planned?;
            let covers = |reserve: u128, out: U256| reserve != 0 && U256::from(reserve) >= out;
            let direct = covers(planned.direct, planned.out);
            match planned.hops {
                None => ensure!(direct, "swapped directly for {} out of {}", planned.out, planned.direct),
                Some([first, second]) => {
                    let second_out = swap_out(planned.out)?;
                    ensure!(
                        !direct && covers(first, planned.out) && covers(second, second_out),
                        "swapped through two hops of {first} and {second} for {} and {second_out}, the direct pool holding {}",
                        planned.out,
                        planned.direct
                    )
                }
            }
        },
    },
    check! {
        id: TOKEN_SET,
        doc: "A user's or validator's fee token changes only through its `UserTokenSet` or `ValidatorTokenSet` event, to the token that event names.",
        covers: ["TEMPO-FEE1", "TEMPO-FEE2"],
        over: |flows: &Flows| flows.tokens_set.iter().filter(|_| flows.logged),
        judge: |f, t| {
            // Only the account's own setter call writes its fee token.
            let called = |calls: &[FeeCall]| {
                calls.iter().any(|c| {
                    c.caller == t.account
                        && match c.called {
                            Called::ValidatorToken { .. } => t.validator,
                            Called::UserToken { .. } => !t.validator,
                            _ => false,
                        }
                })
            };
            if t.written && f.calls.as_deref().is_some_and(|calls| !called(calls)) {
                return Some(Verdict::Broken(format!("set to {:?} without its own call", t.stored)));
            }
            match (t.set, t.stored) {
                (None, stored) => ensure!(!t.written, "set to {stored:?} without an event"),
                (Some(set), Some(stored)) => ensure_eq!(stored, set),
                (Some(_), None) => None,
            }
        },
    },
    check! {
        id: CALL,
        doc: "Each committed `mint`, `burn`, `rebalanceSwap`, `setUserToken`, `setValidatorToken` and `distributeFees` emits exactly its one event, naming its caller and arguments, with the amounts it returned; a burn pays its amounts to `to`, a rebalance takes `amountIn` from its caller and pays `amountOut` to `to`, and a distribution emits `FeesDistributed` for every fee collected, or nothing when none were.",
        covers: [
            "TEMPO-AMM5", "TEMPO-AMM7", "TEMPO-AMM8", "TEMPO-AMM10", "TEMPO-AMM11", "TEMPO-AMM12",
            "TEMPO-FEE1", "TEMPO-FEE2",
        ],
        over: |flows: &Flows| flows.calls.iter().flatten().filter(|_| flows.logged),
        judge: |_, call| calls::judge(call),
    },
    check! {
        id: TRANSIENT,
        doc: "No step writes the fee manager's transient fee swap reservations or two-hop intermediate to persistent storage.",
        covers: ["TEMPO-FEE13", "TEMPO-FEE14"],
        judge: |f: &Flows| ensure!(f.transient == 0, "wrote {} transient slots persistently", f.transient),
    },
];

/// A pool's user and validator reserves and LP supply after its events.
type Left = (U256, U256, Option<U256>);

/// Replays `pool`'s events in order from its state before the step, then the fee swap that makes
/// up the rest of the user reserve's change, against its state after it. `None` when the state
/// lacks a value the replay needs or an amount overflows, which no event that ran can.
fn replay(pool: &PoolFlow) -> Option<Verdict> {
    let (u, v, s) = match replay_events(pool)? {
        Ok(left) => left,
        Err(broken) => return Some(broken),
    };
    let user = pool.reserve_user?.after;
    let Some(fee_in) = U256::from(user).checked_sub(u) else {
        return Some(Verdict::Broken(format!(
            "user reserve {user} below the {u} its events left"
        )));
    };
    ensure_eq!(
        (
            Some(U256::from(pool.reserve_validator?.after)),
            pool.total_supply.map(|c| c.after)
        ),
        (v.checked_sub(swap_out(fee_in)?), s),
        "after its events and a fee swap of {fee_in}"
    )
}

/// What a fee swap of `amount` pays out at `M`, rounded down. `None` when it overflows.
pub(super) fn swap_out(amount: U256) -> Option<U256> {
    Some(amount.checked_mul(M)? / SCALE)
}

/// What `pool`'s fee swap took in: the rest of the user reserve's change after its events. `None`
/// when the state lacks a value, an amount overflows or its events do not replay.
pub(super) fn fee_in(pool: &PoolFlow) -> Option<U256> {
    let (u, ..) = replay_events(pool)?.ok()?;
    U256::from(pool.reserve_user?.after).checked_sub(u)
}

/// `pool`'s reserves and LP supply after replaying its events in order from its state before the
/// step, or the first event that breaks the AMM's rules. `None` when the state lacks a value the
/// replay needs or an amount overflows.
fn replay_events(pool: &PoolFlow) -> Option<Result<Left, Verdict>> {
    let (user, validator) = (pool.reserve_user?, pool.reserve_validator?);
    let (mut u, mut v) = (U256::from(user.before), U256::from(validator.before));
    let mut s = pool.total_supply.map(|c| c.before);
    for (i, event) in pool.events.iter().enumerate() {
        let broken = |what: String| Some(Err(Verdict::Broken(format!("event {i}: {what}"))));
        match event {
            ITIPFeeAMMEvents::Mint(m) => {
                let supply = s?;
                let (liquidity, locked) = if u.is_zero() && v.is_zero() {
                    let Some(liquidity) =
                        (m.amountValidatorToken / U256::from(2)).checked_sub(MIN_LIQUIDITY)
                    else {
                        return broken(format!(
                            "first mint of {} is below the locked minimum",
                            m.amountValidatorToken
                        ));
                    };
                    (liquidity, MIN_LIQUIDITY)
                } else {
                    let denom = v.checked_add(N.checked_mul(u)? / SCALE)?;
                    (
                        m.amountValidatorToken
                            .checked_mul(supply)?
                            .checked_div(denom)?,
                        U256::ZERO,
                    )
                };
                if m.liquidity.is_zero() || m.liquidity != liquidity {
                    return broken(format!(
                        "minted {} LP for {}, expected {liquidity}",
                        m.liquidity, m.amountValidatorToken
                    ));
                }
                s = Some(supply.checked_add(locked)?.checked_add(liquidity)?);
                v = v.checked_add(m.amountValidatorToken)?;
            }
            ITIPFeeAMMEvents::Burn(b) => {
                let supply = s?;
                let share = |reserve: U256| b.liquidity.checked_mul(reserve)?.checked_div(supply);
                let paid = (share(u)?, share(v)?);
                if (b.amountUserToken, b.amountValidatorToken) != paid {
                    return broken(format!(
                        "burning {} of {supply} LP paid ({}, {}), expected {paid:?}",
                        b.liquidity, b.amountUserToken, b.amountValidatorToken
                    ));
                }
                let (Some(su), Some(sv), Some(ss)) = (
                    u.checked_sub(b.amountUserToken),
                    v.checked_sub(b.amountValidatorToken),
                    supply.checked_sub(b.liquidity),
                ) else {
                    return broken("burned more than the pool held".to_string());
                };
                (u, v, s) = (su, sv, Some(ss));
            }
            ITIPFeeAMMEvents::RebalanceSwap(r) => {
                let amount_in = r.amountOut.checked_mul(N)? / SCALE + U256::ONE;
                if r.amountIn != amount_in {
                    return broken(format!(
                        "swapped {} in for {} out, expected {amount_in} in",
                        r.amountIn, r.amountOut
                    ));
                }
                let Some(su) = u.checked_sub(r.amountOut) else {
                    return broken("swapped out more than the user reserve held".to_string());
                };
                (u, v) = (su, v.checked_add(r.amountIn)?);
            }
        }
    }
    Some(Ok((u, v, s)))
}

#[cfg(test)]
mod tests {
    use alloy_consensus::TxLegacy;
    use alloy_primitives::{Bytes, Log, TxKind, address};
    use alloy_sol_types::SolEvent;
    use invariants_core::{CallKind, Effects, Frame, Outcome, Report};
    use tempo_contracts::precompiles::{PATH_USD_ADDRESS, TIP_FEE_MANAGER_ADDRESS};
    use tempo_precompiles::storage::slot_keys::SlotKeys;
    use test_case::test_case;

    use super::*;
    use crate::{BlockEnv, Ran, TempoHardfork, tip20::Transfer, tx::tests::legacy_tx};

    const SPONSOR: Address = address!("2222222222222222222222222222222222222222");

    /// What a transaction's logs pay the fee manager.
    enum Paid {
        Nothing,
        Fee,
        FeeLimit,
        FeeFromSender,
        FeeTwice,
        /// Only a call's transfer to the fee manager.
        InCall,
        FeeAndInCall,
    }

    fn log(from: Address, amount: U256) -> Log {
        Log {
            address: PATH_USD_ADDRESS,
            data: Transfer {
                from,
                to: TIP_FEE_MANAGER_ADDRESS,
                amount,
            }
            .encode_log_data(),
        }
    }

    const PRICE: u128 = 2_000_000_000_000;

    /// (armed, fired) of `CHARGE` on a transaction sponsored by `SPONSOR` at `gas_price` that
    /// logged `paid`, with its calls traced when `traced`.
    #[test_case(PRICE, Paid::Fee, true => (1, 0) ; "fee from fee payer")]
    #[test_case(PRICE, Paid::FeeAndInCall, true => (1, 0) ; "fee beside a call's transfer")]
    #[test_case(PRICE, Paid::Nothing, true => (1, 1) ; "fee not charged")]
    #[test_case(PRICE, Paid::InCall, true => (1, 1) ; "only a call's transfer")]
    #[test_case(PRICE, Paid::FeeLimit, true => (1, 1) ; "unused fee not refunded")]
    #[test_case(PRICE, Paid::FeeFromSender, true => (1, 1) ; "fee from sender")]
    #[test_case(PRICE, Paid::FeeTwice, true => (1, 1) ; "fee charged twice")]
    #[test_case(0, Paid::Nothing, true => (1, 0) ; "free")]
    #[test_case(0, Paid::Fee, true => (1, 1) ; "free but settled")]
    #[test_case(PRICE, Paid::Nothing, false => (0, 0) ; "calls not traced")]
    fn charge(gas_price: u128, paid: Paid, traced: bool) -> (u64, u64) {
        let mut tx = legacy_tx(
            BlockEnv {
                spec: TempoHardfork::T4,
                gas_limit: 1_000_000,
                ..Default::default()
            },
            TxLegacy {
                gas_price,
                gas_limit: 100_000,
                to: TxKind::Call(PATH_USD_ADDRESS),
                ..Default::default()
            },
            60_000,
        );
        tx.fee_payer = SPONSOR;
        let (fee, sender) = (tx.fee(), tx.signer());
        let in_call = log(sender, U256::ONE);
        let (logs, call_logs) = match paid {
            Paid::Nothing => (vec![], 0..0),
            Paid::Fee => (vec![log(SPONSOR, fee)], 0..0),
            Paid::FeeLimit => (vec![log(SPONSOR, tx.fee_limit())], 0..0),
            Paid::FeeFromSender => (vec![log(sender, fee)], 0..0),
            Paid::FeeTwice => (vec![log(SPONSOR, fee), log(SPONSOR, fee)], 0..0),
            Paid::InCall => (vec![in_call], 0..1),
            Paid::FeeAndInCall => (vec![in_call, log(SPONSOR, fee)], 0..1),
        };
        let frame = Frame {
            parent: None,
            kind: CallKind::Call,
            caller: sender,
            target: PATH_USD_ADDRESS,
            input: Bytes::new(),
            value: U256::ZERO,
            outcome: Outcome::Return(Bytes::new()),
            committed: true,
            logs: call_logs,
        };
        let effects = Effects {
            changes: Vec::new(),
            logs,
            calls: traced.then(|| vec![frame]),
            ran: Ran::Tx(tx.into()),
        };
        let mut report = Report::default();
        report.run(
            DIFF_CHECKS,
            &Diff::new(effects, &SlotKeys::default(), |_| true),
            None,
        );
        let counts = report.counts[CHARGE];
        (counts.armed, counts.fired)
    }
}
