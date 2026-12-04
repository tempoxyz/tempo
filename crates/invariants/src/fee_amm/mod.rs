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
    tip_fee_manager::{DEFAULT_FEE_TOKEN, TipFeeManager},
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
    IReceivePolicyGuard::{ClaimReceiptV1, TransferBlocked},
    ITIPFeeAMM::{self, ITIPFeeAMMEvents},
    RECEIVE_POLICY_GUARD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
};
pub use tempo_precompiles::tip_fee_manager::amm::MIN_LIQUIDITY;

mod calls;
mod checks;
pub mod exit;

pub use calls::{Called, FeeCall};
pub use checks::{
    CALL, CHECKS, DISTRIBUTE, FEE_CUSTODY, LP_BALANCE, LP_SUPPLY, POOL_FLOW, POOL_PAIR, POOL_SHAPE,
    ROUTE, SETTLE, TOKEN_SET, TRANSIENT, VIEW,
};
pub use exit::Exit;

/// Checks what a step wrote of the fee manager's books when the scope selects them, and probes the
/// exits and blocked mints of the pools it wrote or named or whose tokens it paused or unpaused.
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
        let at = exit::At {
            fee_manager,
            user_token,
            validator_token,
            holders: &holders,
            actors: scope.holders,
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
    /// The committed calls into it that change its books, in order, `None` when calls were not
    /// traced.
    pub calls: Option<Vec<FeeCall>>,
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
        let preferences = |validator: bool| {
            if validator {
                &manager.validator_tokens
            } else {
                &manager.user_tokens
            }
        };
        let mut fees: BTreeMap<(Address, Address), FeeFlow> = BTreeMap::new();
        for (validator, tokens) in manager.collected_fees.changed(diff) {
            for (token, fee) in tokens.changed(diff) {
                fees.entry((validator, token))
                    .or_insert_with(|| FeeFlow::new(validator, token))
                    .change = fee.changed(diff);
            }
        }
        let mut tokens_set: BTreeMap<(bool, Address), TokenSet> = BTreeMap::new();
        for validator in [true, false] {
            for (account, slot) in preferences(validator).changed(diff) {
                if let Some(change) = slot.changed(diff) {
                    let set = tokens_set
                        .entry((validator, account))
                        .or_insert_with(|| TokenSet::new(validator, account));
                    (set.written, set.stored) = (true, Some(change.after));
                }
            }
        }
        let mut amm: BTreeMap<(Address, Address), Vec<ITIPFeeAMMEvents>> = BTreeMap::new();
        // Each of the fee manager's events owns the logs since its previous one, so a payout is
        // matched only to the distribution that made it.
        let mut since = 0;
        for (i, log) in diff.logs.iter().enumerate() {
            if log.address != fee_manager {
                continue;
            }
            let window = &diff.logs[std::mem::replace(&mut since, i + 1)..i];
            let (topics, data) = (log.topics(), &log.data.data);
            if let Ok(event) = ITIPFeeAMMEvents::decode_raw_log(topics, data) {
                amm.entry(pair(&event)).or_default().push(event);
                continue;
            }
            let Ok(event) = IFeeManagerEvents::decode_raw_log(topics, data) else {
                continue;
            };
            let (validator, account, token) = match event {
                IFeeManagerEvents::FeesDistributed(e) => {
                    let fee = fees
                        .entry((e.validator, e.token))
                        .or_insert_with(|| FeeFlow::new(e.validator, e.token));
                    let (amount, paid) = fee.distributed.unwrap_or((U256::ZERO, true));
                    fee.distributed = Some((
                        amount.saturating_add(e.amount),
                        paid && tip20::received(
                            window,
                            TIP_FEE_MANAGER_ADDRESS,
                            e.validator,
                            e.token,
                        ) == e.amount,
                    ));
                    continue;
                }
                IFeeManagerEvents::UserTokenSet(e) => (false, e.user, e.token),
                IFeeManagerEvents::ValidatorTokenSet(e) => (true, e.validator, e.token),
            };
            tokens_set
                .entry((validator, account))
                .or_insert_with(|| TokenSet::new(validator, account))
                .set = Some(token);
        }
        // A distribution judges the fees it paid out of even when settlement restores them.
        for fee in fees
            .values_mut()
            .filter(|fee| fee.distributed.is_some() && fee.change.is_none())
        {
            fee.change = model::around(
                reader,
                diff,
                &manager.collected_fees[fee.validator][fee.token],
            );
        }
        // A token set to what it held is not written.
        for set in tokens_set.values_mut().filter(|set| !set.written) {
            set.stored = reader.read(&preferences(set.validator)[set.account]);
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
        // A fee swap's route runs through the fee token's quote token, which the step may rotate.
        // The fee manager's balance of the fee token can net to zero, but the fee payer's moves,
        // so the route is found through every token the step wrote or named, and their quote tokens.
        let mut tokens: BTreeSet<Address> = held
            .keys()
            .copied()
            .chain(fees.keys().map(|&(_, token)| token))
            .chain(amm.keys().flat_map(|&(user, validator)| [user, validator]))
            .filter(|&t| is_tip20_prefix(t))
            .chain(validator_token)
            .chain(diff.contracts().filter(|&t| is_tip20_prefix(t)))
            .collect();
        let quotes: BTreeMap<Address, Change<Address>> = tokens
            .iter()
            .filter(|&&token| is_tip20_prefix(token))
            .filter_map(|&token| {
                let quote = TIP20Token::from_address_unchecked(token).quote_token;
                Some((token, model::around(reader, diff, &quote)?))
            })
            .collect();
        tokens.extend(
            quotes
                .values()
                .flat_map(|quote| [quote.before, quote.after]),
        );
        let pairs = |tokens: &BTreeSet<Address>| -> BTreeMap<B256, (Address, Address)> {
            tokens
                .iter()
                .flat_map(|&user| tokens.iter().map(move |&validator| (user, validator)))
                .filter(|(user, validator)| user != validator)
                .map(|(user, validator)| (manager.pool_id(user, validator), (user, validator)))
                .collect()
        };
        // Pairing tokens only pays for a written pool, and pairing the chain's only for one none of
        // the step's tokens names.
        let mut found = if written.is_empty() {
            BTreeMap::new()
        } else {
            pairs(&tokens)
        };
        if written.iter().any(|id| !found.contains_key(id)) {
            found = pairs(&tokens.iter().chain(known).copied().collect());
        }
        let named: BTreeMap<B256, (Address, Address)> = written
            .iter()
            .filter_map(|id| Some((*id, *found.get(id)?)))
            .chain(
                amm.keys()
                    .filter(|&&(user, validator)| {
                        is_tip20_prefix(user) && is_tip20_prefix(validator)
                    })
                    .map(|&(user, validator)| {
                        (manager.pool_id(user, validator), (user, validator))
                    }),
            )
            .collect();
        let unknown_pools = written.iter().filter(|id| !named.contains_key(*id)).count();
        let pools: Vec<PoolFlow> = named
            .into_iter()
            .map(|(id, (user_token, validator_token))| {
                let pool = &manager.pools[id];
                let events = amm
                    .remove(&(user_token, validator_token))
                    .unwrap_or_default();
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
        let logged = diff.ran.tx().is_some();
        let settled = validator_token
            .filter(|_| logged)
            .and_then(|validator_token| {
                Settled::read(reader, diff, &pools, &quotes, beneficiary, validator_token)
            });
        let transient = manager.pending_fee_swap_reservation.changed(diff).len()
            + usize::from(manager.two_hop_intermediate.changed(diff).is_some());
        Self {
            held,
            pools,
            unknown_pools,
            fees: fees.into_values().collect(),
            tokens_set: tokens_set.into_values().collect(),
            calls: calls::read(reader, diff),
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
            .map(|c| Change {
                before: U256::from(c.before),
                after: U256::from(c.after),
            })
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
    /// What the fee manager read to plan a direct or two-hop route, `None` for neither or when
    /// it cannot be told.
    pub planned: Option<Planned>,
}

/// What the fee manager read before a transaction ran to plan its fee route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Planned {
    /// What a fee swap of the most the transaction may pay pays out.
    pub out: U256,
    /// The direct pool's validator token reserve.
    pub direct: u128,
    /// The validator token reserves of the pools from the fee token to its quote token and from
    /// that to the validator's token, `None` for a direct route.
    pub hops: Option<[u128; 2]>,
}

impl Planned {
    /// What the fee manager read before `diff`'s transaction to plan the route of its fee in
    /// `token` to `validator_token`, two hops running through `hop`. `None` when the step
    /// changed the beneficiary's validator token or the state lacks a reserve.
    fn read<R: Reader>(
        reader: &R,
        diff: &Diff,
        beneficiary: Address,
        (token, validator_token): (Address, Address),
        hop: Option<Address>,
    ) -> Option<Self> {
        let manager = TipFeeManager::new();
        if manager.validator_tokens[beneficiary]
            .changed(diff)
            .is_some()
        {
            return None;
        }
        let reserve = |user: Address, validator: Address| {
            let pool = &manager.pools[manager.pool_id(user, validator)];
            Some(model::around(reader, diff, &pool.reserve_validator_token)?.before)
        };
        Some(Self {
            out: checks::swap_out(diff.ran.tx()?.fee_limit)?,
            direct: reserve(token, validator_token)?,
            hops: match hop {
                Some(hop) => Some([reserve(token, hop)?, reserve(hop, validator_token)?]),
                None => None,
            },
        })
    }
}

impl Settled {
    /// The fee `diff`'s transaction settled into `validator_token` through `pools`, two hops
    /// running through the fee token's quote token before the step. `None` when calls were not
    /// traced or a pool's fee swap or the quote token cannot be told.
    fn read<R: Reader>(
        reader: &R,
        diff: &Diff,
        pools: &[PoolFlow],
        quotes: &BTreeMap<Address, Change<Address>>,
        beneficiary: Address,
        validator_token: Address,
    ) -> Option<Self> {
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
            .filter(|swap| swap.is_none_or(|(_, fee)| !fee.is_zero()))
            .collect::<Option<Vec<_>>>()?;
        let swap = |pair: (Address, Address)| {
            swapped
                .iter()
                .find(|(p, _)| *p == pair)
                .map(|&(_, fee)| fee)
        };
        let (route, credit) = match paid.filter(|(_, spent)| !spent.is_zero()) {
            None => (Some(vec![]), U256::ZERO),
            Some((token, spent)) if token == validator_token => (Some(vec![]), spent),
            Some((token, spent)) => {
                let out = checks::swap_out(spent)?;
                if swap((token, validator_token)) == Some(spent) {
                    (Some(vec![(token, validator_token)]), out)
                // A first hop that rounds to nothing leaves the second hop's pool untouched.
                } else if let hop = quotes.get(&token)?.before
                    && swap((token, hop)) == Some(spent)
                    && swap((hop, validator_token)).unwrap_or_default() == out
                {
                    (
                        Some(vec![(token, hop), (hop, validator_token)]),
                        checks::swap_out(out)?,
                    )
                } else {
                    (None, U256::ZERO)
                }
            }
        };
        let planned = match (paid, route.as_deref()) {
            (Some((token, _)), Some([_])) => {
                Planned::read(reader, diff, beneficiary, (token, validator_token), None)
            }
            (Some((token, _)), Some([(_, hop), _])) => Planned::read(
                reader,
                diff,
                beneficiary,
                (token, validator_token),
                Some(*hop),
            ),
            _ => None,
        };
        Some(Self {
            paid,
            swapped,
            route,
            credit,
            planned,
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
    /// Their change, `None` if neither changed nor distributed, or the state lacks them.
    pub change: Option<Change<U256>>,
    /// The total its `FeesDistributed` events paid, and whether each was paid out, `None` without
    /// one.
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

/// The `(userToken, validatorToken)` pool an AMM event names.
fn pair(event: &ITIPFeeAMMEvents) -> (Address, Address) {
    match event {
        ITIPFeeAMMEvents::Mint(e) => (e.userToken, e.validatorToken),
        ITIPFeeAMMEvents::Burn(e) => (e.userToken, e.validatorToken),
        ITIPFeeAMMEvents::RebalanceSwap(e) => (e.userToken, e.validatorToken),
    }
}
