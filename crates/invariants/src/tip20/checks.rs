//! The TIP-20 invariants.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, U256, U512};
use invariants_core::{check, ensure, ensure_eq};
use tempo_precompiles::tip20::{TIP20Token, USD_CURRENCY};
use tempo_primitives::is_tip20_prefix;

use super::{Ledger, LogoUri, QuoteChain, moves};
use crate::{
    Check, Checked, TempoHardfork, Verdict,
    storage::{Change, Changed, Diff},
};

pub const SUPPLY_CAP: &str = "TEMPO-TIP20-SUPPLY-CAP";
pub const OPTED_IN_SUPPLY: &str = "TEMPO-TIP20-OPTED-IN-SUPPLY";
pub const QUOTE_GRAPH: &str = "TEMPO-TIP20-QUOTE-GRAPH";
pub const LOGO_URI: &str = "TEMPO-TIP20-LOGO-URI";
pub const LOGO_URI_PRE_T5: &str = "TEMPO-TIP20-LOGO-URI-PRE-T5";
pub const OPTED_IN_FROZEN: &str = "TEMPO-TIP20-OPTED-IN-FROZEN";
pub const PERMIT_NONCE_MONOTONIC: &str = "TEMPO-TIP20-PERMIT-NONCE-MONOTONIC";
pub const TRANSFER_EVENTS: &str = "TEMPO-TIP20-TRANSFER-EVENTS";
pub const SUPPLY_BALANCES: &str = "TEMPO-TIP20-SUPPLY-BALANCES";

/// A token's supply, supply cap and opted-in supply.
pub const CHECKS: &[Check<Ledger>] = &[
    // A zero cap is not exempt: minting checks the cap with no exception, and `setSupplyCap`
    // rejects a cap below the supply.
    check! {
        id: SUPPLY_CAP,
        doc: "A token's total supply never exceeds its supply cap.",
        covers: ["TEMPO-TIP7", "TEMPO-TIP22"],
        judge: |l: &Ledger| {
            ensure!(
                l.supply <= l.supply_cap,
                "totalSupply {} exceeds supplyCap {}",
                l.supply,
                l.supply_cap
            )
        },
    },
    check! {
        id: OPTED_IN_SUPPLY,
        doc: "Before T8, a token's opted-in supply never exceeds its total supply.",
        covers: ["TEMPO-TIP19"],
        until: TempoHardfork::T8,
        judge: |l: &Ledger| {
            let opted = U256::from(l.opted_in_supply?);
            ensure!(
                opted <= l.supply,
                "optedInSupply {} exceeds totalSupply {}",
                opted,
                l.supply
            )
        },
    },
];

/// A token's quote-token graph and currency consistency.
pub const QUOTE_CHECKS: &[Check<QuoteChain>] = &[check! {
    id: QUOTE_GRAPH,
    doc: "A token's quote token chain is acyclic, and a USD token's quote token is also USD.",
    covers: ["TEMPO-FAC7", "TEMPO-FAC12"],
    judge: |q: &QuoteChain| {
        if q.cycle {
            return Some(Verdict::Broken("quote token chain cycles".to_string()));
        }
        if let Some(currency) = &q.usd_quote_currency {
            return ensure_eq!(
                currency.as_str(),
                USD_CURRENCY,
                "USD token has non-USD quote currency {currency}"
            );
        }
        Some(Verdict::Holds)
    },
}];

/// A token's TIP-1026 logo URI.
pub const LOGO_CHECKS: &[Check<LogoUri>] = &[check! {
    id: LOGO_URI,
    doc: "From T5, a token's logo URI is at most 256 bytes and either empty or uses an allowed scheme.",
    tip: "TIP-1026",
    covers: ["TEMPO-1026-1"],
    since: TempoHardfork::T5,
    judge: |l: &LogoUri| {
        ensure!(
            l.len <= TIP20Token::MAX_LOGO_URI_BYTES && l.valid,
            "invalid logoURI of {} bytes",
            l.len
        )
    },
}];

/// A step's writes to each token's storage.
pub const DIFF_CHECKS: &[Check<Diff>] = &[
    // Exact over every changed balance, so a supply equal to its balances' sum at genesis stays so.
    check! {
        id: SUPPLY_BALANCES,
        doc: "A token's total supply moves by exactly the sum of its balances' moves.",
        covers: ["TEMPO-TIP20"],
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
        covers: ["TEMPO-TIP1", "TEMPO-TIP2", "TEMPO-TIP6", "TEMPO-TIP8", "TEMPO-TIP9", "TEMPO-TIP18"],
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
                    let account = account.map_or("totalSupply".to_string(), |a| a.to_string());
                    let (before, after) = replay.change.map_or((U512::ZERO, U512::ZERO), |c| {
                        (U512::from(c.before), U512::from(c.after))
                    });
                    let (lhs, rhs) = (before + replay.added, after + replay.taken);
                    if lhs != rhs {
                        Some(format!("{account} and its events disagree: {lhs} != {rhs}"))
                    } else {
                        replay
                            .left_u256_at
                            .map(|index| format!("{account} leaves U256 at transfer {index}"))
                    }
                })
                .collect();
            ensure!(mismatches.is_empty(), "{}", mismatches.join(", "))
        },
    },
    check! {
        id: PERMIT_NONCE_MONOTONIC,
        doc: "A token's permit nonce for an account only ever increases.",
        covers: ["TEMPO-TIP31"],
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |diff, address| {
            let token = TIP20Token::from_address_unchecked(*address);
            let changed = token.permit_nonces.changed(diff);
            if changed.is_empty() {
                return None;
            }
            let bad: Vec<String> = changed
                .into_iter()
                .filter_map(|(owner, slot)| {
                    let c = slot.changed(diff)?;
                    (c.after < c.before)
                        .then(|| format!("{owner}: {} -> {}", c.before, c.after))
                })
                .collect();
            ensure!(bad.is_empty(), "permit nonce decreased: {}", bad.join(", "))
        },
    },
    check! {
        id: LOGO_URI_PRE_T5,
        doc: "Before T5, a step never writes a token's logo URI slot.",
        tip: "TIP-1026",
        until: TempoHardfork::T5,
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |diff, address| {
            let token = TIP20Token::from_address_unchecked(*address);
            ensure!(!token.logo_uri.changed(diff), "logoURI slot written before T5")
        },
    },
    check! {
        id: OPTED_IN_FROZEN,
        doc: "From T8, a token's opted-in supply never changes.",
        since: TempoHardfork::T8,
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |diff, address| {
            let token = TIP20Token::from_address_unchecked(*address);
            let changed = token.opted_in_supply.changed(diff);
            ensure!(changed.is_none(), "optedInSupply changed at T8+: {changed:?}")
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

impl fmt::Display for QuoteChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

impl Checked<TempoHardfork> for QuoteChain {
    const CHECKS: &'static [Check<Self>] = QUOTE_CHECKS;
}

impl fmt::Display for LogoUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

impl Checked<TempoHardfork> for LogoUri {
    const CHECKS: &'static [Check<Self>] = LOGO_CHECKS;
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
