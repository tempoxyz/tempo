//! The fee manager's custody: the TIP-20 balances it holds against what it
//! owes, its fee AMM pools' reserves and the fees it has collected for
//! validators, and its LP ledger.
//!
//! The fee manager is a protected custody address (no privileged burn can
//! take from it), so its balance of each token covers every claim on it.
//! Pools, validators and LP holders need not all be known: each check of its
//! books sums claims over the observed subset, which only makes it weaker.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolEventInterface;

use tempo_contracts::precompiles::ITIP20;
use tempo_precompiles::{tip_fee_manager::TipFeeManager, tip20::TIP20Token};
use tempo_primitives::is_tip20_prefix;

use crate::{
    Batch, Observe, ObserveError, Views,
    model::{Reader, Scope, logged_addresses},
    storage::{Change, Changed, Diff},
};

pub use tempo_contracts::precompiles::{
    IFeeManager,
    ITIPFeeAMM::{self, Burn, ITIPFeeAMMEvents, Mint, RebalanceSwap},
    TIP_FEE_MANAGER_ADDRESS,
};
pub use tempo_precompiles::tip_fee_manager::amm::MIN_LIQUIDITY;

mod checks;
pub mod exit;

pub use checks::{
    CHECKS, CUSTODY_STEP, FEE_CUSTODY, FLOW_CHECKS, LP_SUPPLY, MINT_BALANCE, MINT_RESERVE,
    MINT_SUPPLY, POOL_SHAPE, VIEW,
};
pub use exit::Exit;

/// Checks the fee manager's books when the scope selects them and, after a step, what it wrote of
/// them, probing the exits of the pools it wrote or named or whose tokens it paused or unpaused.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let fee_manager = TIP_FEE_MANAGER_ADDRESS;
    if !(scope.selected)(&fee_manager) {
        return;
    }
    let tokens = scope.tokens;
    let pairs: Vec<(Address, Address)> = tokens
        .iter()
        .flat_map(|&user| tokens.iter().map(move |&validator| (user, validator)))
        .filter(|(user, validator)| user != validator)
        .collect();
    // Fees are collected for the block's beneficiary, and a step that distributes another
    // validator's fees names it in its logs.
    let mut validators: Vec<Address> = logged_addresses(scope.logs())
        .chain([scope.beneficiary])
        .collect();
    validators.sort_unstable();
    validators.dedup();
    let at = At {
        fee_manager,
        tokens,
        pairs: &pairs,
        validators: &validators,
        holders: scope.holders,
    };
    reader.check::<Books>(at, fee_manager, VIEW);
    let Some(diff) = scope.diff else {
        return;
    };
    let flows = Flows::new(diff, &pairs);
    reader.run(FLOW_CHECKS, &flows);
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
        .chain(
            pairs
                .iter()
                .copied()
                .filter(|(user, validator)| paused.contains(user) || paused.contains(validator)),
        )
        .collect();
    exits.sort_unstable();
    exits.dedup();
    for (user_token, validator_token) in exits {
        let at = exit::At {
            fee_manager,
            user_token,
            validator_token,
            holders: scope.holders,
        };
        reader.probe::<Exit>(at, fee_manager, VIEW);
    }
}

/// What a step wrote of the fee manager's books, over the pools of `pairs` and of its AMM events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Its balance of each token the step moved.
    pub held: BTreeMap<Address, Change<U256>>,
    /// The pools the step wrote that a known pair names, and those its AMM events name.
    pub pools: Vec<PoolFlow>,
    /// How many pools the step wrote that no known pair names.
    pub unknown_pools: usize,
    /// The collected fees the step changed, keyed `(validator, token)`.
    pub fees: BTreeMap<(Address, Address), Change<U256>>,
}

impl Flows {
    /// What `diff` wrote of the fee manager's books, attributing written pools through `pairs`.
    pub fn new(diff: &Diff, pairs: &[(Address, Address)]) -> Self {
        let manager = TipFeeManager::new();
        let fee_manager = TIP_FEE_MANAGER_ADDRESS;
        let held = diff
            .contracts()
            .filter(|&token| is_tip20_prefix(token))
            .filter_map(|token| {
                let balances = TIP20Token::from_address_unchecked(token).balances;
                let (_, balance) = balances
                    .changed(diff)
                    .into_iter()
                    .find(|(holder, _)| *holder == fee_manager)?;
                Some((token, balance.changed(diff)?))
            })
            .collect();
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
        let events: Vec<ITIPFeeAMMEvents> = diff
            .logs_from(fee_manager)
            .filter_map(|log| ITIPFeeAMMEvents::decode_raw_log(log.topics(), &log.data.data).ok())
            .collect();
        let mut named: Vec<(Address, Address)> = pairs
            .iter()
            .copied()
            .filter(|&(user, validator)| written.contains(&manager.pool_id(user, validator)))
            .chain(events.iter().map(|event| match event {
                ITIPFeeAMMEvents::Mint(e) => (e.userToken, e.validatorToken),
                ITIPFeeAMMEvents::Burn(e) => (e.userToken, e.validatorToken),
                ITIPFeeAMMEvents::RebalanceSwap(e) => (e.userToken, e.validatorToken),
            }))
            .collect();
        named.sort_unstable();
        named.dedup();
        let pools: Vec<PoolFlow> = named
            .into_iter()
            .map(|(user_token, validator_token)| {
                let id = manager.pool_id(user_token, validator_token);
                let pool = &manager.pools[id];
                let ours = |user, validator| (user, validator) == (user_token, validator_token);
                PoolFlow {
                    user_token,
                    validator_token,
                    reserve_user: pool.reserve_user_token.changed(diff),
                    reserve_validator: pool.reserve_validator_token.changed(diff),
                    total_supply: manager.total_supply[id].changed(diff),
                    lp: manager.liquidity_balances[id]
                        .changed(diff)
                        .into_iter()
                        .filter_map(|(holder, lp)| Some((holder, lp.changed(diff)?)))
                        .collect(),
                    mints: events
                        .iter()
                        .filter_map(|event| match event {
                            ITIPFeeAMMEvents::Mint(m) if ours(m.userToken, m.validatorToken) => {
                                Some(m.clone())
                            }
                            _ => None,
                        })
                        .collect(),
                    burned_or_rebalanced: events.iter().any(|event| match event {
                        ITIPFeeAMMEvents::Burn(b) => ours(b.userToken, b.validatorToken),
                        ITIPFeeAMMEvents::RebalanceSwap(r) => ours(r.userToken, r.validatorToken),
                        ITIPFeeAMMEvents::Mint(_) => false,
                    }),
                }
            })
            .collect();
        let attributed = pools
            .iter()
            .filter(|pool| {
                written.contains(&manager.pool_id(pool.user_token, pool.validator_token))
            })
            .count();
        let fees = manager
            .collected_fees
            .changed(diff)
            .into_iter()
            .flat_map(|(validator, fees)| {
                fees.changed(diff)
                    .into_iter()
                    .filter_map(move |(token, fee)| Some(((validator, token), fee.changed(diff)?)))
            })
            .collect();
        Self {
            held,
            pools,
            unknown_pools: written.len() - attributed,
            fees,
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
            .chain(self.fees.keys().map(|(_, token)| *token))
            .collect()
    }

    /// The changes to what the fee manager owes in `token`: pool reserves and collected fees.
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
                    .filter(move |((_, t), _)| *t == token)
                    .map(|(_, fee)| *fee),
            )
    }

    /// The pools the step only minted into: no burn, rebalance or fee swap (which moves the user
    /// reserve) touched them.
    fn only_minted(&self) -> impl Iterator<Item = &PoolFlow> {
        self.pools
            .iter()
            .filter(|p| !p.mints.is_empty() && !p.burned_or_rebalanced && p.reserve_user.is_none())
    }
}

/// What a step wrote of one pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolFlow {
    /// The token users pay fees in.
    pub user_token: Address,
    /// The token validators collect fees in.
    pub validator_token: Address,
    /// The user token reserve's change, `None` if unchanged.
    pub reserve_user: Option<Change<u128>>,
    /// The validator token reserve's change, `None` if unchanged.
    pub reserve_validator: Option<Change<u128>>,
    /// The LP supply's change, `None` if unchanged.
    pub total_supply: Option<Change<U256>>,
    /// The LP balances it changed.
    pub lp: BTreeMap<Address, Change<U256>>,
    /// Its `Mint`s into the pool.
    pub mints: Vec<Mint>,
    /// Whether it also burned from or rebalanced the pool.
    pub burned_or_rebalanced: bool,
}

impl fmt::Display for PoolFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pool ({}, {})", self.user_token, self.validator_token)
    }
}

/// One pool, as the fee manager reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolState {
    pub user_token: Address,
    pub validator_token: Address,
    pub reserve_user: U256,
    pub reserve_validator: U256,
    pub total_supply: U256,
    /// LP balances of the observed holders.
    pub lp: BTreeMap<Address, U256>,
}

impl PoolState {
    /// The observed holders' LP, or `None` if it overflows.
    fn lp_sum(&self) -> Option<U256> {
        self.lp
            .values()
            .try_fold(U256::ZERO, |sum, lp| sum.checked_add(*lp))
    }
}

impl fmt::Display for PoolState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pool ({}, {})", self.user_token, self.validator_token)
    }
}

/// The fee manager's books over the observed tokens, pools and validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Books {
    /// The fee manager read.
    pub fee_manager: Address,
    /// Its own balance of each token.
    pub holdings: BTreeMap<Address, U256>,
    pub pools: Vec<PoolState>,
    /// `collectedFees(validator, token)`, keyed `(validator, token)`.
    pub collected: BTreeMap<(Address, Address), U256>,
}

impl Books {
    /// What the fee manager owes in `token`: pool reserves and collected
    /// fees, or `None` if the sum overflows.
    pub fn owed(&self, token: Address) -> Option<(U256, U256)> {
        let reserves = self.pools.iter().try_fold(U256::ZERO, |sum, p| {
            let mut s = sum;
            if p.user_token == token {
                s = s.checked_add(p.reserve_user)?;
            }
            if p.validator_token == token {
                s = s.checked_add(p.reserve_validator)?;
            }
            Some(s)
        })?;
        let fees = self
            .collected
            .iter()
            .filter(|((_, t), _)| *t == token)
            .try_fold(U256::ZERO, |sum, (_, v)| sum.checked_add(*v))?;
        Some((reserves, fees))
    }
}

impl Observe for Books {
    type At<'a> = At<'a>;

    /// Reads the fee manager at `fee_manager`: its balance of every token in
    /// `tokens` and of every pool's, the pools `pairs` (`(userToken,
    /// validatorToken)`), the LP balances of `holders` in each, and
    /// `collectedFees` of every validator in `validators` for every token.
    fn observe<V: Views>(views: &mut V, at: Self::At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At {
            fee_manager,
            tokens,
            pairs,
            validators,
            holders,
        } = at;
        let mut all: Vec<Address> = tokens.to_vec();
        all.extend(pairs.iter().flat_map(|&(u, v)| [u, v]));
        all.sort();
        all.dedup();

        let mut batch = Batch::default();
        let reads: Vec<_> = pairs
            .iter()
            .map(|&(user_token, validator_token)| {
                let call = ITIPFeeAMM::getPoolIdCall {
                    userToken: user_token,
                    validatorToken: validator_token,
                };
                batch.push(None, fee_manager, &call)
            })
            .collect();
        let answers = batch.run(views)?;
        let ids: Vec<B256> = reads
            .iter()
            .map(|read| answers.decode(read))
            .collect::<Result<_, _>>()?;

        let mut batch = Batch::default();
        let held: Vec<_> = all
            .iter()
            .map(|&token| {
                let call = ITIP20::balanceOfCall {
                    account: fee_manager,
                };
                batch.push(None, token, &call)
            })
            .collect();
        let pool_reads: Vec<_> = pairs
            .iter()
            .zip(&ids)
            .map(|(&(user_token, validator_token), &pool_id)| {
                let get = ITIPFeeAMM::getPoolCall {
                    userToken: user_token,
                    validatorToken: validator_token,
                };
                let pool = batch.push(None, fee_manager, &get);
                let supply = ITIPFeeAMM::totalSupplyCall { poolId: pool_id };
                let supply = batch.push(None, fee_manager, &supply);
                let lp: Vec<_> = holders
                    .iter()
                    .map(|&user| {
                        let call = ITIPFeeAMM::liquidityBalancesCall {
                            poolId: pool_id,
                            user,
                        };
                        (user, batch.push(None, fee_manager, &call))
                    })
                    .collect();
                (pool, supply, lp)
            })
            .collect();
        let fee_reads: Vec<_> = validators
            .iter()
            .flat_map(|&validator| all.iter().map(move |&token| (validator, token)))
            .map(|(validator, token)| {
                let call = IFeeManager::collectedFeesCall { validator, token };
                ((validator, token), batch.push(None, fee_manager, &call))
            })
            .collect();
        let answers = batch.run(views)?;

        let mut holdings = BTreeMap::new();
        for (&token, read) in all.iter().zip(&held) {
            holdings.insert(token, answers.decode(read)?);
        }
        let mut pools = Vec::with_capacity(pairs.len());
        for (&(user_token, validator_token), (pool, supply, lp_reads)) in
            pairs.iter().zip(&pool_reads)
        {
            let pool = answers.decode(pool)?;
            let total_supply = answers.decode(supply)?;
            let mut lp = BTreeMap::new();
            for (user, read) in lp_reads {
                lp.insert(*user, answers.decode(read)?);
            }
            pools.push(PoolState {
                user_token,
                validator_token,
                reserve_user: U256::from(pool.reserveUserToken),
                reserve_validator: U256::from(pool.reserveValidatorToken),
                total_supply,
                lp,
            });
        }
        let mut collected = BTreeMap::new();
        for (key, read) in &fee_reads {
            collected.insert(*key, answers.decode(read)?);
        }
        Ok(Self {
            fee_manager,
            holdings,
            pools,
            collected,
        })
    }
}

/// The fee manager and the tokens, pools, validators and LP holders to read of it.
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    pub fee_manager: Address,
    pub tokens: &'a [Address],
    /// Pools as `(userToken, validatorToken)`.
    pub pairs: &'a [(Address, Address)],
    pub validators: &'a [Address],
    pub holders: &'a [Address],
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{cell::RefCell, convert::Infallible};

    use alloy_primitives::address;
    use invariants_core::{Call, Effects, FnViews, Outcome, Probe, SlotChange};
    use tempo_precompiles::storage::{StorageKey, slot_keys};
    use test_case::test_case;

    use crate::{
        Check, Checked, Observe, Ran, StepChecked, TempoHardfork, configurable_account::LeafChange,
        storage::Diff,
    };

    type NoViews = FnViews<fn(&[Call]) -> Result<Vec<Option<Outcome>>, Infallible>>;

    const A: Address = address!("0x20C0000000000000000000000000000000000001");
    const B: Address = address!("0x20C0000000000000000000000000000000000002");

    /// Counts the exits a check probes.
    struct Probes(usize, NoViews);

    impl Reader for Probes {
        type Views = NoViews;

        fn after(&mut self) -> &mut NoViews {
            &mut self.1
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
        }

        fn sload(&mut self, _: Address, _: U256) -> Option<U256> {
            None
        }

        fn leaf(&mut self, _: Address) -> Option<LeafChange> {
            None
        }

        fn run<C>(&mut self, _: &[Check<C>], _: &C) {}

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Probe + Checked<TempoHardfork>,
        {
            self.0 += 1;
        }
    }

    enum Wrote {
        Nothing,
        Pool,
        Paused,
    }

    #[test_case(None => 0)]
    #[test_case(Some(Wrote::Nothing) => 0)]
    #[test_case(Some(Wrote::Pool) => 1)]
    #[test_case(Some(Wrote::Paused) => 2)]
    fn exits_are_probed_for_the_pools_a_step_wrote_or_whose_tokens_it_paused(
        wrote: Option<Wrote>,
    ) -> usize {
        let manager = TipFeeManager::new();
        let keys = RefCell::default();
        let pool = slot_keys::record(&keys, || {
            manager.pool_id(A, B).mapping_slot(manager.pools.slot())
        });
        let changes = wrote.as_ref().map(|wrote| match wrote {
            Wrote::Nothing => Vec::new(),
            Wrote::Pool => vec![SlotChange {
                address: TIP_FEE_MANAGER_ADDRESS,
                slot: pool,
                before: U256::ZERO,
                after: U256::from(5),
            }],
            Wrote::Paused => vec![SlotChange {
                address: A,
                slot: TIP20Token::from_address_unchecked(A).paused.slot(),
                before: U256::ZERO,
                after: U256::ONE,
            }],
        });
        let diff = changes.map(|changes| {
            Diff::new(
                Effects {
                    changes,
                    logs: Vec::new(),
                    calls: None,
                    ran: Ran::PostBlock,
                },
                &keys.borrow(),
                |_| true,
            )
        });
        let mut reader = Probes(
            0,
            FnViews {
                call: |_| unreachable!("the check reads nothing through `after`"),
                partial: false,
            },
        );
        let scope = Scope {
            tokens: &[A, B],
            holders: &[],
            changed: &[],
            beneficiary: Address::ZERO,
            diff: diff.as_ref(),
            selected: &|_| true,
        };
        check(&mut reader, &scope);
        reader.0
    }

    #[test]
    fn flows_hold_only_when_the_books_move_as_the_mints_and_claims_say() {
        const HOLDER: Address = Address::repeat_byte(0x11);
        let change = |before: u64, after: u64| Change {
            before: U256::from(before),
            after: U256::from(after),
        };
        let fired = |flows: &Flows| {
            let mut report = crate::Report::default();
            report.run(FLOW_CHECKS, flows, None);
            report
                .violations
                .into_iter()
                .map(|v| v.id)
                .collect::<Vec<_>>()
        };
        let minted = Flows {
            held: BTreeMap::from([(B, change(1_000, 1_100))]),
            pools: vec![PoolFlow {
                user_token: A,
                validator_token: B,
                reserve_user: None,
                reserve_validator: Some(Change {
                    before: 0,
                    after: 100,
                }),
                total_supply: Some(change(0, 1_050)),
                lp: BTreeMap::from([(HOLDER, change(0, 50))]),
                mints: vec![Mint {
                    sender: HOLDER,
                    to: HOLDER,
                    userToken: A,
                    validatorToken: B,
                    amountValidatorToken: U256::from(100),
                    liquidity: U256::from(50),
                }],
                burned_or_rebalanced: false,
            }],
            unknown_pools: 0,
            fees: BTreeMap::new(),
        };
        assert_eq!(fired(&minted), [] as [&str; 0]);

        let broken = |edit: &dyn Fn(&mut Flows)| {
            let mut flows = minted.clone();
            edit(&mut flows);
            fired(&flows)
        };
        assert_eq!(
            broken(&|f| f.pools[0].total_supply = Some(change(0, 1_049))),
            [MINT_SUPPLY]
        );
        assert_eq!(broken(&|f| f.pools[0].total_supply = None), [MINT_SUPPLY]);
        // A mint reporting no liquidity still moves the supply.
        assert_eq!(
            broken(&|f| {
                f.pools[0].total_supply = None;
                f.pools[0].lp.clear();
                f.pools[0].mints[0].liquidity = U256::ZERO;
            }),
            [MINT_SUPPLY]
        );
        assert_eq!(
            broken(&|f| _ = f.pools[0].lp.insert(Address::ZERO, change(0, 1))),
            [MINT_BALANCE]
        );
        assert_eq!(
            broken(&|f| f.pools[0].reserve_validator = None),
            [MINT_RESERVE]
        );
        assert_eq!(broken(&|f| f.held.clear()), [CUSTODY_STEP]);
        // A pool no known pair names leaves the tokens it owes unknown.
        assert_eq!(
            broken(&|f| {
                f.held.clear();
                f.unknown_pools = 1;
            }),
            [] as [&str; 0]
        );
        // A fee swap moving the user reserve leaves the mints unjudged.
        assert_eq!(
            broken(&|f| {
                f.pools[0].total_supply = None;
                f.pools[0].reserve_user = Some(Change {
                    before: 0,
                    after: 1,
                });
                f.held.insert(A, change(0, 1));
            }),
            [] as [&str; 0]
        );
    }
}
