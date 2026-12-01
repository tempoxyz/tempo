//! The TIP-20 invariants.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, U256, U512};
use invariants_core::{check, ensure, ensure_eq};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::is_tip20_prefix;

use super::{Ledger, moves};
use crate::{
    Check, Checked, Ran, Step, StepChecked, TempoHardfork,
    storage::{Changed, Diff},
};

/// A TIP-20's views answer. Counted by runners that read the model, not judged by a check here.
pub const VIEW: &str = "TEMPO-TIP20-VIEW";
pub const SUPPLY_CAP: &str = "TEMPO-TIP20-SUPPLY-CAP";
pub const TRANSFER_EVENTS: &str = "TEMPO-TIP20-TRANSFER-EVENTS";
pub const SUPPLY_BALANCES: &str = "TEMPO-TIP20-SUPPLY-BALANCES";

/// A token's supply and supply cap.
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
];

/// A step's writes to each token's storage.
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    // Exact over every changed balance, so a supply equal to its balances' sum at genesis stays so.
    check! {
        id: SUPPLY_BALANCES,
        doc: "A token's total supply moves by exactly the sum of its balances' moves.",
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |diff, token| {
            let token = TIP20Token::from_address_unchecked(*token);
            let (supply, balances) =
                (token.total_supply.changed(diff), token.balances.changed(diff));
            if supply.is_none() && balances.is_empty() {
                return None;
            }
            // `supply.after + Σ before == supply.before + Σ after`, in `U512` so no sum overflows.
            let supply = supply.unwrap_or_default();
            let (lhs, rhs) = balances.iter().filter_map(|(_, balance)| balance.changed(diff)).fold(
                (U512::from(supply.after), U512::from(supply.before)),
                |(lhs, rhs), c| (lhs + U512::from(c.before), rhs + U512::from(c.after)),
            );
            ensure_eq!(
                lhs,
                rhs,
                "totalSupply {} -> {}, {} balances",
                supply.before,
                supply.after,
                balances.len()
            )
        },
    },
    // The executor drops a system call's logs, so a system step's writes would be judged against
    // none. A (-T3) mint to the zero address credits its balance and a burn from it debits it.
    check! {
        id: TRANSFER_EVENTS,
        doc: "Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns.",
        when: |diff: &Diff| diff.ran.tx().is_some(),
        over: |diff: &Diff| {
            let mut tokens: Vec<Address> = diff
                .contracts()
                .chain(diff.logs.iter().map(|log| log.address))
                .filter(|contract| is_tip20_prefix(*contract))
                .collect();
            tokens.sort_unstable();
            tokens.dedup();
            tokens
        },
        judge: |diff, address| {
            let token = TIP20Token::from_address_unchecked(*address);
            // `before + inflow` and `after + outflow` of each balance and, as `None`, of the
            // supply, which moves the other way: a mint draws from it and raises it.
            let mut sides = BTreeMap::<Option<Address>, (U512, U512)>::new();
            let mut add = |account, lhs, rhs| {
                let side = sides.entry(account).or_default();
                side.0 += U512::from(lhs);
                side.1 += U512::from(rhs);
            };
            if let Some(supply) = token.total_supply.changed(diff) {
                add(None, supply.after, supply.before);
            }
            for (holder, balance) in token.balances.changed(diff) {
                if let Some(balance) = balance.changed(diff) {
                    add(Some(holder), balance.before, balance.after);
                }
            }
            for m in moves(diff.logs_from(*address)) {
                add(m.from, U256::ZERO, m.amount);
                add(m.to, m.amount, U256::ZERO);
            }
            if sides.is_empty() {
                return None;
            }
            let mismatches: Vec<String> = sides
                .iter()
                .filter(|(_, (lhs, rhs))| lhs != rhs)
                .map(|(account, (lhs, rhs))| {
                    let account = account.map_or("totalSupply".to_string(), |a| a.to_string());
                    format!("{account} and its events disagree: {lhs} != {rhs}")
                })
                .collect();
            ensure!(mismatches.is_empty(), "{}", mismatches.join(", "))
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

/// [`DIFF_CHECKS`] judge what a step wrote of a token, so its ledger has no step checks.
impl StepChecked<Ran, TempoHardfork> for Ledger {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = &[];
}
