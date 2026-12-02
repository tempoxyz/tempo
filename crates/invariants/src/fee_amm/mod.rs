//! The fee manager's custody and fee AMM, judged on what each step wrote: the TIP-20 balances it
//! holds against what it owes (its pools' reserves and the fees it collected for validators), its
//! pools replayed through the step's AMM events, and the fee tokens users and validators set.
//!
//! The fee manager is a protected custody address (no privileged burn can take from it), so its
//! balance of each token covers every claim on it. Each check judges only what a step changed, so
//! over the steps from a valid state it holds of the whole books, with no pool, LP holder or
//! validator enumerated.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolEventInterface;

use tempo_precompiles::{
    tip_fee_manager::{DEFAULT_FEE_TOKEN, TipFeeManager, amm::compute_amount_out},
    tip20::TIP20Token,
};
use tempo_primitives::is_tip20_prefix;

use crate::{
    model::{self, Reader, Scope},
    storage::{Change, Changed, Diff},
    tip20,
};

pub use tempo_contracts::precompiles::{
    IFeeManager::{self, IFeeManagerEvents},
    ITIPFeeAMM::{self, ITIPFeeAMMEvents},
    RECEIVE_POLICY_GUARD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
};
pub use tempo_precompiles::tip_fee_manager::amm::MIN_LIQUIDITY;

mod checks;
pub mod exit;

pub use checks::{
    CHECKS, DISTRIBUTE, FEE_CUSTODY, LP_BALANCE, LP_SUPPLY, POOL_FLOW, POOL_PAIR, POOL_SHAPE,
    SETTLE, TOKEN_SET, TRANSIENT, VIEW,
};
pub use exit::Exit;

/// Checks what a step wrote of the fee manager's books when the scope selects them, and probes the
/// exits of the pools it wrote or named or whose tokens it paused or unpaused.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let fee_manager = TIP_FEE_MANAGER_ADDRESS;
    let Some(diff) = scope.diff.filter(|_| (scope.selected)(&fee_manager)) else {
        return;
    };
    let flows = Flows::read(reader, diff, scope.beneficiary, scope.tokens);
    reader.run(CHECKS, &flows);
    // Pauses decide whether LP can exit.
    let paused: Vec<Address> = diff
        .contracts()
        .filter(|&token| {
            is_tip20_prefix(token)
                && TIP20Token::from_address_unchecked(token)
                    .paused
                    .changed(diff)
                    .is_some()
        })
        .collect();
    let mut exits: Vec<(Address, Address)> = flows
        .pools
        .iter()
        .map(|pool| (pool.user_token, pool.validator_token))
        .chain(paused.iter().flat_map(|&paused| {
            scope
                .tokens
                .iter()
                .filter(move |&&token| token != paused)
                .flat_map(move |&token| [(paused, token), (token, paused)])
        }))
        .collect();
    exits.sort_unstable();
    exits.dedup();
    let manager = TipFeeManager::new();
    for (user_token, validator_token) in exits {
        // Only holders with a position, read from storage, are burned through views.
        let lp = &manager.liquidity_balances[manager.pool_id(user_token, validator_token)];
        let holders: Vec<Address> = scope
            .holders
            .iter()
            .copied()
            .filter(|&holder| reader.read(&lp[holder]).is_some_and(|lp| !lp.is_zero()))
            .collect();
        if holders.is_empty() {
            continue;
        }
        let at = exit::At {
            fee_manager,
            user_token,
            validator_token,
            holders: &holders,
        };
        reader.probe::<Exit>(at, fee_manager, VIEW);
    }
}

/// What a step wrote of the fee manager's books, and the parts of them its checks read around the
/// writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Its balance of each token the step moved.
    pub held: BTreeMap<Address, Change<U256>>,
    /// The pools the step wrote or its AMM events name, of a pair it moved, collected, named or
    /// swapped fees through.
    pub pools: Vec<PoolFlow>,
    /// How many pools the step wrote that no pair of its tokens or the chain's names.
    pub unknown_pools: usize,
    /// The collected fees the step changed or distributed.
    pub fees: Vec<FeeFlow>,
    /// The fee tokens the step wrote or set.
    pub tokens_set: Vec<TokenSet>,
    /// How many of the fee manager's transient slots the step wrote to persistent storage.
    pub transient: usize,
    /// The block's fee recipient, whose collected fees a transaction's fee swap credits.
    pub beneficiary: Address,
    /// The token the fee swap credits the beneficiary in, `None` when the state lacks it.
    pub validator_token: Option<Address>,
    /// The fee the step's transaction settled after it ran, `None` when it cannot tell.
    pub settled: Option<Settled>,
    /// Whether the step ran a transaction: a system step's logs are dropped, so events are judged
    /// only on a transaction's.
    pub logged: bool,
}

impl Flows {
    /// What `diff` wrote of the fee manager's books in a block `beneficiary` receives the fees of,
    /// reading the storage around the writes through `reader`. A written pool no token of the step
    /// names is looked up among `known`, the chain's tokens.
    pub fn read<R: Reader>(
        reader: &R,
        diff: &Diff,
        beneficiary: Address,
        known: &[Address],
    ) -> Self {
        let manager = TipFeeManager::new();
        let fee_manager = TIP_FEE_MANAGER_ADDRESS;
        let held = model::held(diff, fee_manager);
        let (mut amm, mut events) = (Vec::new(), Vec::new());
        for log in diff.logs_from(fee_manager) {
            let (topics, data) = (log.topics(), &log.data.data);
            if let Ok(event) = ITIPFeeAMMEvents::decode_raw_log(topics, data) {
                amm.push(event);
            } else if let Ok(event) = IFeeManagerEvents::decode_raw_log(topics, data) {
                events.push(event);
            }
        }

        let mut fees: BTreeMap<(Address, Address), FeeFlow> = BTreeMap::new();
        for (validator, tokens) in manager.collected_fees.changed(diff) {
            for (token, fee) in tokens.changed(diff) {
                fees.entry((validator, token))
                    .or_insert_with(|| FeeFlow::new(validator, token))
                    .change = fee.changed(diff);
            }
        }
        let mut tokens_set: BTreeMap<(bool, Address), TokenSet> = BTreeMap::new();
        for (validator, preferences) in [
            (true, &manager.validator_tokens),
            (false, &manager.user_tokens),
        ] {
            for (account, slot) in preferences.changed(diff) {
                if let Some(change) = slot.changed(diff) {
                    let set = tokens_set
                        .entry((validator, account))
                        .or_insert_with(|| TokenSet::new(validator, account));
                    (set.written, set.stored) = (true, Some(change.after));
                }
            }
        }
        for event in &events {
            match event {
                IFeeManagerEvents::FeesDistributed(e) => {
                    fees.entry((e.validator, e.token))
                        .or_insert_with(|| FeeFlow::new(e.validator, e.token))
                        .distributed = Some((e.amount, paid(diff, e.validator, e.token, e.amount)));
                }
                IFeeManagerEvents::UserTokenSet(e) => {
                    let set = tokens_set
                        .entry((false, e.user))
                        .or_insert_with(|| TokenSet::new(false, e.user));
                    set.set = Some(e.token);
                }
                IFeeManagerEvents::ValidatorTokenSet(e) => {
                    let set = tokens_set
                        .entry((true, e.validator))
                        .or_insert_with(|| TokenSet::new(true, e.validator));
                    set.set = Some(e.token);
                }
            }
        }
        // A token set to what it held is not written.
        for set in tokens_set.values_mut().filter(|set| !set.written) {
            let preferences = if set.validator {
                &manager.validator_tokens
            } else {
                &manager.user_tokens
            };
            set.stored = reader.read(&preferences[set.account]);
        }

        let written: BTreeSet<B256> = manager
            .pools
            .changed(diff)
            .into_iter()
            .map(|(pool, _)| pool)
            .chain(
                manager
                    .total_supply
                    .changed(diff)
                    .into_iter()
                    .map(|(pool, _)| pool),
            )
            .chain(
                manager
                    .liquidity_balances
                    .changed(diff)
                    .into_iter()
                    .map(|(pool, _)| pool),
            )
            .collect();
        // A fee swap moves the fee manager's balance of the user token, swaps through its quote
        // token on a two-hop route, and credits the validator's token, which may round to nothing.
        let validator_token = reader
            .read(&manager.validator_tokens[beneficiary])
            .map(|token| {
                if token.is_zero() {
                    DEFAULT_FEE_TOKEN
                } else {
                    token
                }
            });
        let mut tokens: BTreeSet<Address> = held
            .keys()
            .copied()
            .chain(fees.keys().map(|&(_, token)| token))
            .chain(
                amm.iter()
                    .flat_map(|event| <[Address; 2]>::from(pair(event))),
            )
            .chain(validator_token)
            .collect();
        // A fee swap's route runs through the fee token's quote token, which the step may rotate.
        // The fee manager's balance of the fee token can net to zero, but the fee payer's moves,
        // so the route is found through every token the step wrote or named, and their quote tokens.
        tokens.extend(diff.contracts().filter(|&t| is_tip20_prefix(t)));
        let quotes: Vec<Address> = tokens
            .iter()
            .filter(|&&token| is_tip20_prefix(token))
            .filter_map(|&token| {
                model::around(
                    reader,
                    diff,
                    &TIP20Token::from_address_unchecked(token).quote_token,
                )
            })
            .flat_map(|quote| [quote.before, quote.after])
            .collect();
        tokens.extend(quotes);
        let pairs = |tokens: &BTreeSet<Address>| -> BTreeMap<B256, (Address, Address)> {
            tokens
                .iter()
                .flat_map(|&user| tokens.iter().map(move |&validator| (user, validator)))
                .filter(|(user, validator)| user != validator)
                .map(|(user, validator)| (manager.pool_id(user, validator), (user, validator)))
                .collect()
        };
        let mut found = pairs(&tokens);
        // Only a pool none of the step's tokens names pays for pairing the chain's.
        if written.iter().any(|id| !found.contains_key(id)) {
            found = pairs(&tokens.iter().chain(known).copied().collect());
        }
        let named: BTreeSet<(Address, Address)> = written
            .iter()
            .filter_map(|id| found.get(id).copied())
            .chain(amm.iter().map(pair))
            .collect();
        let pools: Vec<PoolFlow> = named
            .into_iter()
            .map(|(user_token, validator_token)| {
                let id = manager.pool_id(user_token, validator_token);
                let pool = &manager.pools[id];
                let events: Vec<ITIPFeeAMMEvents> = amm
                    .iter()
                    .filter(|event| pair(event) == (user_token, validator_token))
                    .cloned()
                    .collect();
                PoolFlow {
                    user_token,
                    validator_token,
                    reserve_user: model::around(reader, diff, &pool.reserve_user_token),
                    reserve_validator: model::around(reader, diff, &pool.reserve_validator_token),
                    total_supply: model::around(reader, diff, &manager.total_supply[id]),
                    lp: manager.liquidity_balances[id]
                        .changed(diff)
                        .into_iter()
                        .filter_map(|(holder, lp)| Some((holder, lp.changed(diff)?)))
                        .chain(events.iter().filter_map(|event| {
                            // A holder an event names whose LP the step left as it was.
                            let holder = match event {
                                ITIPFeeAMMEvents::Mint(m) => m.to,
                                ITIPFeeAMMEvents::Burn(b) => b.sender,
                                ITIPFeeAMMEvents::RebalanceSwap(_) => return None,
                            };
                            let lp = model::around(
                                reader,
                                diff,
                                &manager.liquidity_balances[id][holder],
                            )?;
                            Some((holder, lp))
                        }))
                        .collect(),
                    events,
                }
            })
            .collect();
        let known = written
            .iter()
            .filter(|id| {
                pools
                    .iter()
                    .any(|p| manager.pool_id(p.user_token, p.validator_token) == **id)
            })
            .count();
        let logged = diff.ran.tx().is_some();
        let settled = validator_token
            .filter(|_| logged)
            .and_then(|validator_token| Settled::read(diff, &pools, validator_token));
        let transient = manager.pending_fee_swap_reservation.changed(diff).len()
            + usize::from(manager.two_hop_intermediate.changed(diff).is_some());
        Self {
            held,
            pools,
            unknown_pools: written.len() - known,
            fees: fees.into_values().collect(),
            tokens_set: tokens_set.into_values().collect(),
            transient,
            beneficiary,
            validator_token,
            settled,
            logged,
        }
    }

    /// The tokens whose holdings or claims the step changed.
    fn tokens(&self) -> BTreeSet<Address> {
        self.held
            .keys()
            .copied()
            .chain(
                self.pools
                    .iter()
                    .flat_map(|p| [p.user_token, p.validator_token]),
            )
            .chain(self.fees.iter().map(|fee| fee.token))
            .collect()
    }

    /// What the fee manager owed in `token` before and after the step, over the pool reserves and
    /// collected fees the step changed.
    fn owed(&self, token: Address) -> impl Iterator<Item = Change<U256>> + '_ {
        let widen = |c: &Change<u128>| Change {
            before: U256::from(c.before),
            after: U256::from(c.after),
        };
        self.pools
            .iter()
            .flat_map(move |p| {
                [
                    p.reserve_user.as_ref().filter(|_| p.user_token == token),
                    p.reserve_validator
                        .as_ref()
                        .filter(|_| p.validator_token == token),
                ]
            })
            .flatten()
            .map(widen)
            .chain(
                self.fees
                    .iter()
                    .filter(move |fee| fee.token == token)
                    .filter_map(|fee| fee.change),
            )
    }
}

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the fee manager")
    }
}

/// One pool before and after a step, and the step's AMM events on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolFlow {
    /// The token users pay fees in.
    pub user_token: Address,
    /// The token validators collect fees in.
    pub validator_token: Address,
    /// The user token reserve, `None` when the state lacks it.
    pub reserve_user: Option<Change<u128>>,
    /// The validator token reserve, `None` when the state lacks it.
    pub reserve_validator: Option<Change<u128>>,
    /// The LP supply, `None` when the state lacks it, which it can only for one the step left as it
    /// was.
    pub total_supply: Option<Change<U256>>,
    /// The LP balances it changed or its events name.
    pub lp: BTreeMap<Address, Change<U256>>,
    /// Its `Mint`, `Burn` and `RebalanceSwap` events, in order.
    pub events: Vec<ITIPFeeAMMEvents>,
}

impl fmt::Display for PoolFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pool ({}, {})", self.user_token, self.validator_token)
    }
}

/// The fee a transaction settled after it ran: what it paid, the fee swaps that turned it into the
/// validator's token and what they credit the beneficiary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The token the fee was paid in and how much, `None` when the transaction paid none.
    pub paid: Option<(Address, U256)>,
    /// The pools whose fee swaps took a fee in, with how much.
    pub swapped: Vec<((Address, Address), U256)>,
    /// The pools its fee swaps ran through, in order, `None` when no route through `swapped`
    /// settles `paid`.
    pub route: Option<Vec<(Address, Address)>>,
    /// What the route credits the beneficiary's collected fees in its validator token.
    pub credit: U256,
}

impl Settled {
    /// The fee `diff`'s transaction settled into `validator_token` through `pools`. `None` when
    /// calls were not traced or a pool's fee swap cannot be told.
    fn read(diff: &Diff, pools: &[PoolFlow], validator_token: Address) -> Option<Self> {
        let frames = diff.calls.as_ref()?;
        // Settlement's `Transfer` of what the transaction spent follows every call's logs.
        let paid = diff
            .logs
            .iter()
            .enumerate()
            .filter(|(i, log)| {
                is_tip20_prefix(log.address) && !frames.iter().any(|frame| frame.logs.contains(i))
            })
            .filter_map(|(_, log)| Some((log.address, tip20::transfer(&log.data)?)))
            .filter(|(_, t)| t.to == TIP_FEE_MANAGER_ADDRESS)
            .last()
            .map(|(token, t)| (token, t.amount));
        let swapped = pools
            .iter()
            .map(|p| Some(((p.user_token, p.validator_token), checks::fee_in(p)?)))
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .filter(|(_, fee)| !fee.is_zero())
            .collect::<Vec<_>>();
        let swap = |pair: (Address, Address)| {
            swapped
                .iter()
                .find(|(p, _)| *p == pair)
                .map(|&(_, fee)| fee)
        };
        let (route, credit) = match paid {
            None => (Some(vec![]), U256::ZERO),
            Some((_, spent)) if spent.is_zero() => (Some(vec![]), U256::ZERO),
            Some((token, spent)) if token == validator_token => (Some(vec![]), spent),
            Some((token, spent)) => {
                let out = compute_amount_out(spent).ok()?;
                if swap((token, validator_token)) == Some(spent) {
                    (Some(vec![(token, validator_token)]), out)
                } else {
                    // Two hops through an intermediate the step keeps only transiently. A first
                    // hop that rounds to nothing leaves the second hop's pool untouched.
                    let hop = swapped.iter().find_map(|&((user, hop), fee)| {
                        (user == token
                            && fee == spent
                            && swap((hop, validator_token)).unwrap_or_default() == out)
                            .then_some(hop)
                    });
                    match hop {
                        Some(hop) => (
                            Some(vec![(token, hop), (hop, validator_token)]),
                            compute_amount_out(out).ok()?,
                        ),
                        None => (None, U256::ZERO),
                    }
                }
            }
        };
        Some(Self {
            paid,
            swapped,
            route,
            credit,
        })
    }
}

/// A validator's collected fees in one token that a step changed or distributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeFlow {
    /// The validator they are collected for.
    pub validator: Address,
    /// The token they are collected in.
    pub token: Address,
    /// Their change, `None` if unchanged.
    pub change: Option<Change<U256>>,
    /// The amount its `FeesDistributed` event paid, and whether the token emitted a `Transfer` of it
    /// from the fee manager to the validator, `None` without one.
    pub distributed: Option<(U256, bool)>,
}

impl FeeFlow {
    fn new(validator: Address, token: Address) -> Self {
        Self {
            validator,
            token,
            change: None,
            distributed: None,
        }
    }
}

impl fmt::Display for FeeFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fees of {} in {}", self.validator, self.token)
    }
}

/// A user's or validator's fee token that a step wrote or set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSet {
    /// Whether it is a validator's, rather than a user's.
    pub validator: bool,
    /// The user or validator whose fee token it is.
    pub account: Address,
    /// Whether the step wrote it.
    pub written: bool,
    /// What it holds after the step, `None` when the state lacks it.
    pub stored: Option<Address>,
    /// The token the step's last `UserTokenSet` or `ValidatorTokenSet` for it set, `None` without
    /// one.
    pub set: Option<Address>,
}

impl TokenSet {
    fn new(validator: bool, account: Address) -> Self {
        Self {
            validator,
            account,
            written: false,
            stored: None,
            set: None,
        }
    }
}

impl fmt::Display for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let role = if self.validator { "validator" } else { "user" };
        write!(f, "fee token of {role} {}", self.account)
    }
}

/// Whether `token` emitted a `Transfer` of `amount` from the fee manager to `validator` in `diff`,
/// or to the receive policy guard, which holds a payout the validator's receive policy blocks.
fn paid(diff: &Diff, validator: Address, token: Address, amount: U256) -> bool {
    diff.logs_from(token)
        .filter_map(|log| tip20::transfer(&log.data))
        .any(|t| {
            t.from == TIP_FEE_MANAGER_ADDRESS
                && (t.to == validator || t.to == RECEIVE_POLICY_GUARD_ADDRESS)
                && t.amount == amount
        })
}

/// The `(userToken, validatorToken)` pool an AMM event names.
fn pair(event: &ITIPFeeAMMEvents) -> (Address, Address) {
    match event {
        ITIPFeeAMMEvents::Mint(e) => (e.userToken, e.validatorToken),
        ITIPFeeAMMEvents::Burn(e) => (e.userToken, e.validatorToken),
        ITIPFeeAMMEvents::RebalanceSwap(e) => (e.userToken, e.validatorToken),
    }
}
