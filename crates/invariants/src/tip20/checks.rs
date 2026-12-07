//! The TIP-20 invariants.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, U256, U512};
use invariants_core::{check, ensure, ensure_eq};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::is_tip20_prefix;

use super::{Ledger, moves};
use crate::{
    Check, Checked, TempoHardfork,
    storage::{Change, Changed, Diff},
};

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
            ensure!(
                l.supply <= l.supply_cap,
                "totalSupply {} exceeds supplyCap {}",
                l.supply,
                l.supply_cap
            )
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
    // A balance or the supply the step left unchanged is judged on its net alone, as the diff
    // holds no value for it to replay from.
    check! {
        id: TRANSFER_EVENTS,
        doc: "Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns, never leaving `U256` between them.",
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
            // Each balance and, as `None`, the supply, which a mint draws from and raises.
            let mut replays = BTreeMap::<Option<Address>, Replayed>::new();
            if let Some(supply) = token.total_supply.changed(diff) {
                replays.entry(None).or_default().change = Some(supply);
            }
            for (holder, balance) in token.balances.changed(diff) {
                if let Some(balance) = balance.changed(diff) {
                    replays.entry(Some(holder)).or_default().change = Some(balance);
                }
            }
            for (index, m) in moves(diff.logs_from(*address)).into_iter().enumerate() {
                replays.entry(m.from).or_default().apply(index, m.amount, m.from.is_none());
                replays.entry(m.to).or_default().apply(index, m.amount, m.to.is_some());
            }
            if replays.is_empty() {
                return None;
            }
            let mismatches: Vec<String> = replays
                .iter()
                .filter_map(|(account, replay)| {
                    // Named only on a mismatch: formatting each costs more than checking it.
                    let account = || account.map_or("totalSupply".to_string(), |a| a.to_string());
                    let (before, after) = replay.change.map_or((U512::ZERO, U512::ZERO), |c| {
                        (U512::from(c.before), U512::from(c.after))
                    });
                    let (lhs, rhs) = (before + replay.added, after + replay.taken);
                    if lhs != rhs {
                        Some(format!("{} and its events disagree: {lhs} != {rhs}", account()))
                    } else {
                        replay
                            .left_u256_at
                            .map(|index| format!("{} leaves U256 at transfer {index}", account()))
                    }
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

/// A balance or the supply, replayed through a token's `Transfer` events in order.
#[derive(Debug, Default)]
struct Replayed {
    /// What the step wrote of it, `None` when it left it unchanged.
    change: Option<Change<U256>>,
    /// What the events replayed so far added to it.
    added: U512,
    /// What the events replayed so far took from it.
    taken: U512,
    /// The first transfer that took it below zero or above `U256::MAX`, `None` while none did or
    /// its value is unknown.
    left_u256_at: Option<usize>,
}

impl Replayed {
    /// Replays the `index`th transfer, moving it by `amount`, up when `adds`.
    fn apply(&mut self, index: usize, amount: U256, adds: bool) {
        let amount = U512::from(amount);
        if adds {
            self.added += amount;
        } else {
            self.taken += amount;
        }
        let Some(change) = &self.change else {
            return;
        };
        let held = U512::from(change.before) + self.added;
        if self.left_u256_at.is_none()
            && (held < self.taken || held > self.taken + U512::from(U256::MAX))
        {
            self.left_u256_at = Some(index);
        }
    }
}
