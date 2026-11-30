//! The TIP-20 invariants.

use std::fmt;

use alloy_primitives::{U256, U512};
use invariants_core::{check, ensure, ensure_eq};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::is_tip20_prefix;

use super::{Ledger, moves};
use crate::{
    Check, Checked, Ran, Replay, Step, StepChecked, TempoHardfork, Verdict, or_text,
    storage::{Change, Diff},
};

/// A TIP-20's views answer. Counted by runners that read the model, not judged by a check here.
pub const VIEW: &str = "TEMPO-TIP20-VIEW";
pub const SUPPLY_CAP: &str = "TEMPO-TIP20-SUPPLY-CAP";
pub const BALANCE_SUM: &str = "TEMPO-TIP20-BALANCE-SUM";
pub const TRANSFER_EVENTS: &str = "TEMPO-TIP20-TRANSFER-EVENTS";
pub const SUPPLY_BALANCES: &str = "TEMPO-TIP20-SUPPLY-BALANCES";

/// A token's supply and the balances read of it.
pub const CHECKS: &[Check<Ledger>] = &[
    // A zero cap is not exempt: minting checks the cap with no exception, and `setSupplyCap`
    // rejects a cap below the supply.
    check! {
        id: SUPPLY_CAP,
        doc: "A token's total supply never exceeds its supply cap.",
        judge: |l: &Ledger| {
            let cap = l.supply_cap?;
            ensure!(l.supply <= cap, "totalSupply {} exceeds supplyCap {cap}", l.supply)
        },
    },
    // The balances read may be any subset of the holders, so their sum is a lower bound.
    check! {
        id: BALANCE_SUM,
        doc: "The observed holders' balances sum to at most the total supply.",
        judge: |l: &Ledger| {
            let sum = l.balance_sum();
            ensure!(
                sum.is_some_and(|sum| sum <= l.supply),
                "balances sum to {}, totalSupply {}: {:?}",
                or_text(sum, "more than 2^256"),
                l.supply,
                l.balances
            )
        },
    },
];

/// A step's effect on one token, its ledgers read over the same accounts before and after it.
pub const STEP_CHECKS: &[Check<Step<Ledger, Ran>>] = &[
    // Balances never go negative, the supply moves by the mints (from the zero address) and burns
    // (to it), a (-T3) mint to the zero address credits its balance and a burn from it debits it,
    // and a transfer between an observed and an unobserved account moves only the observed side.
    check! {
        id: TRANSFER_EVENTS,
        doc: "Each observed balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns.",
        over: |step: &Step<Ledger, Ran>| [&step.post],
        judge: |s, _| {
            let transfers = moves(s.logs_from(s.post.token));
            let (pre, post) = s.pre.common(&s.post);
            let detail = match pre.replay(&transfers) {
                // `Transfer` events say nothing of the cap.
                Ok(want) if want.balances == post.balances && want.supply == post.supply => {
                    return Some(Verdict::Holds);
                }
                Ok(want) => format!("expected -> read: {}", want.diff(&post)),
                Err(e) => format!("on the earlier balances: {e}"),
            };
            Some(Verdict::Broken(format!("{} transfers; {detail}", transfers.len())))
        },
    },
];

/// A step's writes to each token's storage.
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    // Exact over every balance the step changed, so with the genesis' supply equal to its balances'
    // sum, every reachable state's is too.
    check! {
        id: SUPPLY_BALANCES,
        doc: "A token's total supply moves by exactly the sum of its balances' moves.",
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |d, token| {
            let token = TIP20Token::from_address_unchecked(*token);
            let (supply, balances) = match (d.scalar(&token.total_supply), d.mapping(&token.balances)) {
                (Ok(supply), Ok(balances)) => (supply, balances),
                (Err(e), _) | (_, Err(e)) => return Some(Verdict::Broken(e.to_string())),
            };
            if supply.is_none() && balances.is_empty() {
                return None;
            }
            // `supply_after - supply_before == Σ after - Σ before`, moved to sides that only add,
            // in `U512` so no sum of `U256`s overflows.
            let (supply_before, supply_after) =
                supply.map_or((U256::ZERO, U256::ZERO), |c| (c.before, c.after));
            let sum = |side: fn(&Change<U256>) -> U256| {
                balances.iter().fold(U512::ZERO, |sum, (_, c)| sum + U512::from(side(c)))
            };
            let (before, after) = (sum(|c| c.before), sum(|c| c.after));
            ensure_eq!(
                U512::from(supply_after) + before,
                U512::from(supply_before) + after,
                "totalSupply {supply_before} -> {supply_after}, {} balances {before} -> {after}",
                balances.len()
            )
        },
    },
];

impl fmt::Display for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

impl Checked<TempoHardfork> for Ledger {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

impl StepChecked<Ran, TempoHardfork> for Ledger {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = STEP_CHECKS;
}
