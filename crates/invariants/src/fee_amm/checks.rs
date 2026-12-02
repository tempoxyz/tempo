//! The fee manager and fee AMM invariants.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256, U512};
use invariants_core::{check, ensure, ensure_eq};

use super::{Books, Flows, MIN_LIQUIDITY};
use crate::{Check, Checked, Ran, Step, StepChecked, TempoHardfork, Verdict, or_text};

/// The fee manager's views answer. Counted by runners that read the model, not judged by a check here.
pub const VIEW: &str = "TEMPO-FEE-VIEW";
pub const FEE_CUSTODY: &str = "TEMPO-FEE-CUSTODY";
pub const LP_SUPPLY: &str = "TEMPO-AMM-LP-SUPPLY";
pub const POOL_SHAPE: &str = "TEMPO-AMM-POOL-SHAPE";
pub const MINT_SUPPLY: &str = "TEMPO-AMM-MINT-SUPPLY";
pub const MINT_BALANCE: &str = "TEMPO-AMM-MINT-BALANCE";
pub const MINT_RESERVE: &str = "TEMPO-AMM-MINT-RESERVE";
pub const CUSTODY_STEP: &str = "TEMPO-FEE-CUSTODY-STEP";

pub const CHECKS: &[Check<Books>] = &[
    check! {
        id: FEE_CUSTODY,
        doc: "The fee manager holds, of each token, at least its pools' reserves of it plus the fees it collected in it.",
        covers: ["TEMPO-FEE5"],
        over: |books: &Books| books.holdings.keys(),
        judge: |b, token| {
            let held = b.holdings[*token];
            let owed = b.owed(**token);
            let total = owed.and_then(|(reserves, fees)| reserves.checked_add(fees));
            ensure!(
                total.is_some_and(|total| total <= held),
                "holds {held}, owes {} (pool reserves {}, collected fees {})",
                or_text(total, "more than 2^256"),
                owed.map_or_else(|| "?".to_string(), |(r, _)| r.to_string()),
                owed.map_or_else(|| "?".to_string(), |(_, f)| f.to_string())
            )
        },
    },
    check! {
        id: POOL_SHAPE,
        doc: "A pool is uninitialized (no LP supply, reserves or LP) or has at least the locked minimum LP supply.",
        covers: ["TEMPO-AMM30"],
        over: |books: &Books| &books.pools,
        judge: |_, p| {
            if p.total_supply.is_zero() {
                let lp = p.lp_sum();
                ensure!(
                    p.reserve_user.is_zero() && p.reserve_validator.is_zero() && lp == Some(U256::ZERO),
                    "LP supply 0 with reserves ({}, {}) and LP {lp:?}",
                    p.reserve_user,
                    p.reserve_validator
                )
            } else {
                ensure!(
                    p.total_supply >= MIN_LIQUIDITY,
                    "LP supply {} below MIN_LIQUIDITY {MIN_LIQUIDITY}",
                    p.total_supply
                )
            }
        },
    },
    check! {
        id: LP_SUPPLY,
        doc: "An initialized pool's LP holders hold at most its LP supply less the locked minimum.",
        over: |books: &Books| &books.pools,
        judge: |_, p| {
            if p.total_supply < MIN_LIQUIDITY {
                return None;
            }
            let lp = p.lp_sum();
            ensure!(
                lp.and_then(|lp| lp.checked_add(MIN_LIQUIDITY))
                    .is_some_and(|lp| lp <= p.total_supply),
                "holders' LP {lp:?} plus the locked {MIN_LIQUIDITY} exceed the LP supply {}: {:?}",
                p.total_supply,
                p.lp
            )
        },
    },
];

/// What a step wrote of the fee manager's books.
pub const FLOW_CHECKS: &[Check<Flows>] = &[
    // A token that leaves it must leave a pool reserve or a validator's collected fees. More can
    // come in than it comes to owe, such as a plain transfer or mint to it.
    check! {
        id: CUSTODY_STEP,
        doc: "The fee manager's holdings of each token never fall by more than what it owes in it.",
        over: |flows: &Flows| flows.tokens(),
        judge: |f, token| {
            // A pool no known pair names owes tokens nobody can tell.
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
        id: MINT_SUPPLY,
        doc: "The LP supply grows by exactly the minted liquidity, plus `MIN_LIQUIDITY` on a pool's first mint.",
        covers: ["TEMPO-AMM2"],
        over: |flows: &Flows| flows.only_minted(),
        judge: |_, pool| {
            let minted: U512 = pool.mints.iter().map(|m| U512::from(m.liquidity)).sum();
            // A mint of no liquidity reverts, so every mint moves the supply.
            let Some(supply) = &pool.total_supply else {
                return Some(Verdict::Broken(format!("LP supply unchanged after minting {minted}")));
            };
            let locked = if supply.before.is_zero() { MIN_LIQUIDITY } else { U256::ZERO };
            ensure_eq!(
                U512::from(supply.after),
                U512::from(supply.before) + minted + U512::from(locked)
            )
        },
    },
    check! {
        id: MINT_BALANCE,
        doc: "Each LP balance of a pool grows by exactly the liquidity minted to it.",
        covers: ["TEMPO-AMM3"],
        over: |flows: &Flows| flows.only_minted(),
        judge: |_, pool| {
            let mut minted = BTreeMap::<Address, U512>::new();
            for mint in &pool.mints {
                *minted.entry(mint.to).or_default() += U512::from(mint.liquidity);
            }
            let holders: BTreeSet<&Address> = minted.keys().chain(pool.lp.keys()).collect();
            let wrong: Vec<String> = holders
                .into_iter()
                .filter(|holder| {
                    let minted = minted.get(*holder).copied().unwrap_or_default();
                    pool.lp.get(*holder).map_or(!minted.is_zero(), |lp| {
                        U512::from(lp.after) != U512::from(lp.before) + minted
                    })
                })
                .map(ToString::to_string)
                .collect();
            ensure!(wrong.is_empty(), "LP balances of {} disagree with the mints", wrong.join(", "))
        },
    },
    check! {
        id: MINT_RESERVE,
        doc: "The validator reserve grows by exactly the validator tokens deposited.",
        covers: ["TEMPO-AMM4"],
        over: |flows: &Flows| flows.only_minted(),
        judge: |_, pool| {
            let deposited: U512 = pool.mints.iter().map(|m| U512::from(m.amountValidatorToken)).sum();
            let Some(reserve) = &pool.reserve_validator else {
                return (!deposited.is_zero()).then(|| {
                    Verdict::Broken(format!("validator reserve unchanged after depositing {deposited}"))
                });
            };
            ensure_eq!(U512::from(reserve.after), U512::from(reserve.before) + deposited)
        },
    },
];

impl Checked<TempoHardfork> for Books {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// [`FLOW_CHECKS`] judge what a step wrote of the books, so they have no step checks.
impl StepChecked<Ran, TempoHardfork> for Books {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = &[];
}
