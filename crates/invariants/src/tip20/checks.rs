//! The TIP-20 invariants.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, U256, U512};
use alloy_sol_types::SolCall;
use invariants_core::{Frame, check, ensure, ensure_eq};
use tempo_contracts::{
    precompiles::{ITIP20, TIP20_CHANNEL_RESERVE_ADDRESS},
    zones::{ZoneDepositAddress, ZonePortal},
};
use tempo_precompiles::{tip20::TIP20Token, zone_factory::portal_address};
use tempo_primitives::is_tip20_prefix;

use super::{Ledger, moves, selector, verdict};
use crate::{
    Check, Checked, TempoHardfork,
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
pub const ZONE_DEPOSIT_CREDIT: &str = "TEMPO-TIP20-ZONE-DEPOSIT-CREDIT";
pub const ZONE_DEPOSIT_INTERCEPT: &str = "TEMPO-TIP20-ZONE-DEPOSIT-INTERCEPT";

/// A token's stored supply, opted-in supply, quote chain and logo URI.
pub const CHECKS: &[Check<Ledger>] = &[
    // A zero cap is not exempt: minting checks the cap with no exception, and `setSupplyCap`
    // rejects a cap below the supply.
    check! {
        id: SUPPLY_CAP,
        doc: "A token's total supply never exceeds its supply cap.",
        covers: ["TEMPO-TIP7", "TEMPO-TIP22"],
        judge: |l: &Ledger| {
            let (supply, supply_cap) = l.supply?;
            ensure!(
                supply <= supply_cap,
                "totalSupply {} exceeds supplyCap {}",
                supply,
                supply_cap
            )
        },
    },
    check! {
        id: OPTED_IN_SUPPLY,
        doc: "Before T8, a token's opted-in supply never exceeds its total supply.",
        covers: ["TEMPO-TIP19"],
        until: TempoHardfork::T8,
        judge: |l: &Ledger| {
            let (supply, _) = l.supply?;
            let opted = U256::from(l.opted_in_supply?);
            ensure!(
                opted <= supply,
                "optedInSupply {} exceeds totalSupply {}",
                opted,
                supply
            )
        },
    },
    check! {
        id: QUOTE_GRAPH,
        doc: "A token's quote token chain is acyclic, and a USD token's quote token is also USD.",
        covers: ["TEMPO-FAC7", "TEMPO-FAC12"],
        judge: |l: &Ledger| verdict(l.quote.as_ref()?),
    },
    check! {
        id: LOGO_URI,
        doc: "From T5, a token's logo URI is at most 256 bytes and either empty or uses an allowed scheme.",
        tip: "TIP-1026",
        covers: ["TEMPO-1026-1"],
        since: TempoHardfork::T5,
        judge: |l: &Ledger| verdict(l.logo.as_ref()?),
    },
];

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
    // A channel opened before T15 may still pay out to a deposit address, and from T15 opening
    // one with a deposit-address payee reverts, so any channel reserve payout is exempt.
    check! {
        id: ZONE_DEPOSIT_CREDIT,
        doc: "From T15, no step raises a token balance of a zone deposit address, except a TIP-20 channel reserve payout.",
        tip: "TIP-1094",
        covers: ["TIP-1094-2"],
        since: TempoHardfork::T15,
        over: |diff: &Diff| diff.contracts().filter(|contract| is_tip20_prefix(*contract)),
        judge: |diff, address| {
            let token = TIP20Token::from_address_unchecked(*address);
            let raised: Vec<String> = token
                .balances
                .changed(diff)
                .into_iter()
                .filter(|(holder, _)| ZoneDepositAddress::is_reserved(holder))
                .filter_map(|(holder, balance)| {
                    let c = balance.changed(diff)?;
                    (c.after > c.before).then(|| format!("{holder}: {} -> {}", c.before, c.after))
                })
                .collect();
            if raised.is_empty() {
                return None;
            }
            let payout = diff.calls.as_deref()?.iter().any(|frame| {
                frame.committed
                    && frame.caller == TIP20_CHANNEL_RESERVE_ADDRESS
                    && frame.target == *address
            });
            ensure!(payout, "deposit address credited: {}", raised.join(", "))
        },
    },
    check! {
        id: ZONE_DEPOSIT_INTERCEPT,
        doc: "From T15, each committed TIP-20 transfer to a zone deposit address makes exactly one committed `depositVirtual` call on that zone's portal, carrying its originator, amount, deposit address and memo, and no mint to a deposit address commits.",
        tip: "TIP-1094",
        covers: ["TIP-1094-2"],
        since: TempoHardfork::T15,
        over: |diff: &Diff| {
            diff.calls
                .as_deref()
                .unwrap_or_default()
                .iter()
                .enumerate()
                .filter_map(|(index, frame)| DepositTransfer::decode(index, frame))
                .collect::<Vec<_>>()
        },
        judge: |diff, transfer| {
            if transfer.function.starts_with("mint") {
                return ensure!(false, "{} to a deposit address committed", transfer.function);
            }
            let calls = diff.calls.as_deref()?;
            let deposits: Vec<_> = calls
                .iter()
                .filter(|child| {
                    child.parent == Some(transfer.frame)
                        && child.committed
                        && selector(child) == Some(ZonePortal::depositVirtualCall::SELECTOR)
                })
                .collect();
            let [deposit] = deposits.as_slice() else {
                return ensure!(false, "{} depositVirtual calls", deposits.len());
            };
            let portal = portal_address(transfer.zone_id);
            let Some(call) = deposit.decode::<ZonePortal::depositVirtualCall>() else {
                return ensure!(false, "undecodable depositVirtual call");
            };
            let expected = (
                portal,
                transfer.originator,
                U256::from(call.grossAmount),
                transfer.to,
                transfer.memo.is_some(),
                transfer.memo.unwrap_or_default(),
            );
            let actual = (
                deposit.target,
                call.originator,
                transfer.amount,
                call.destination,
                call.hasMemo,
                call.memo,
            );
            ensure_eq!(actual, expected, "depositVirtual (portal, originator, amount, destination, hasMemo, memo)")
        },
    },
];

/// A committed TIP-20 transfer or mint to a zone deposit address.
#[derive(Debug)]
struct DepositTransfer {
    /// The frame's index in the step's calls.
    frame: usize,
    function: &'static str,
    /// Whose funds move: the caller, or `from` for `transferFrom`.
    originator: Address,
    to: Address,
    zone_id: u32,
    amount: U256,
    memo: Option<B256>,
}

impl DepositTransfer {
    fn decode(frame: usize, call: &Frame) -> Option<Self> {
        if !call.committed || !is_tip20_prefix(call.target) {
            return None;
        }
        let (function, originator, to, amount, memo) = match selector(call)? {
            ITIP20::transferCall::SELECTOR => {
                let c = call.decode::<ITIP20::transferCall>()?;
                ("transfer", call.caller, c.to, c.amount, None)
            }
            ITIP20::transferWithMemoCall::SELECTOR => {
                let c = call.decode::<ITIP20::transferWithMemoCall>()?;
                (
                    "transferWithMemo",
                    call.caller,
                    c.to,
                    c.amount,
                    Some(c.memo),
                )
            }
            ITIP20::transferFromCall::SELECTOR => {
                let c = call.decode::<ITIP20::transferFromCall>()?;
                ("transferFrom", c.from, c.to, c.amount, None)
            }
            ITIP20::transferFromWithMemoCall::SELECTOR => {
                let c = call.decode::<ITIP20::transferFromWithMemoCall>()?;
                ("transferFromWithMemo", c.from, c.to, c.amount, Some(c.memo))
            }
            ITIP20::mintCall::SELECTOR => {
                let c = call.decode::<ITIP20::mintCall>()?;
                ("mint", call.caller, c.to, c.amount, None)
            }
            ITIP20::mintWithMemoCall::SELECTOR => {
                let c = call.decode::<ITIP20::mintWithMemoCall>()?;
                ("mintWithMemo", call.caller, c.to, c.amount, Some(c.memo))
            }
            _ => return None,
        };
        let zone_id = ZoneDepositAddress::decode(&to)?.zone_id;
        Some(Self {
            frame,
            function,
            originator,
            to,
            zone_id,
            amount,
            memo,
        })
    }
}

impl fmt::Display for DepositTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of {} to {} by {}",
            self.function, self.amount, self.to, self.originator
        )
    }
}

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
