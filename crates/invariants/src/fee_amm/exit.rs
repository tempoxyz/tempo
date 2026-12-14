//! Every observed LP holder of a pool burning its whole position in turn, every observed account a
//! validator token's transfer policy forbids sending minting with it, and a validator's collected
//! fees in a token being distributed, on throwaway copies of the state.

use std::fmt;

use alloy_primitives::{Address, U256};
use alloy_sol_types::{ContractError, GenericContractError, Panic, SolCall};
use invariants_core::{Answers, Handle, Outcome, Probe, Simulate, check, ensure, ensure_eq};
use tempo_contracts::{
    precompiles::{ITIP20, ITIP403Registry, RECEIVE_POLICY_GUARD_ADDRESS, TIP403_REGISTRY_ADDRESS},
    zones::ZoneDepositAddress,
};
use tempo_precompiles::tip403_registry::ALLOW_ALL_POLICY_ID;
use tempo_primitives::{TempoAddressExt, is_tip20_prefix};

use super::{IFeeManager, ITIPFeeAMM, MIN_LIQUIDITY};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict, optional};

pub const BURN_PRO_RATA: &str = "TEMPO-AMM-BURN-PRO-RATA";
pub const EXIT: &str = "TEMPO-AMM-EXIT";
pub const BLOCKED_BURN: &str = "TEMPO-AMM-BLOCKED-BURN";
pub const BLOCKED_MINT: &str = "TEMPO-AMM-BLOCKED-MINT";
pub const PAYOUT: &str = "TEMPO-FEE-PAYOUT";

/// A pool before its observed LP holders exit it, and how each exit ended, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exit {
    /// The pool's user token.
    pub user_token: Address,
    /// The pool's validator token.
    pub validator_token: Address,
    /// The user-token reserve before any exit.
    pub reserve_user: U256,
    /// The validator-token reserve before any exit.
    pub reserve_validator: U256,
    /// The LP supply before any exit.
    pub total_supply: U256,
    /// The holders' burns, in the order they ran.
    pub burns: Vec<ExitBurn>,
    /// The blocked accounts' mints, each on its own copy of the state.
    pub mints: Vec<BlockedMint>,
}

impl Probe for Exit {
    type At<'a> = At<'a>;

    /// Burns each holder's whole LP in turn, then mints with each blocked account's whole balance.
    fn probe<V: Simulate>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At {
            fee_manager,
            user_token,
            validator_token,
            holders,
            actors,
        } = at;
        let tokens = [user_token, validator_token];
        let mut batch = Batch::default();
        let policies =
            tokens.map(|token| batch.push(None, token, &ITIP20::transferPolicyIdCall {}));
        let paused = tokens.map(|token| batch.push(None, token, &ITIP20::pausedCall {}));
        let id = batch.push(
            None,
            fee_manager,
            &ITIPFeeAMM::getPoolIdCall {
                userToken: user_token,
                validatorToken: validator_token,
            },
        );
        let answers = batch.run(views)?;
        let pool_id = answers.decode(&id)?;
        let policy_ids = policies.map(|read| {
            answers
                .outcome(&read)?
                .returns::<ITIP20::transferPolicyIdCall>()
        });
        let unpaused = paused.iter().try_fold(true, |yes, read| {
            Some(yes && !answers.outcome(read)?.returns::<ITIP20::pausedCall>()?)
        });

        let mut batch = Batch::default();
        let pool = batch.push(
            None,
            fee_manager,
            &ITIPFeeAMM::getPoolCall {
                userToken: user_token,
                validatorToken: validator_token,
            },
        );
        let supply = batch.push(
            None,
            fee_manager,
            &ITIPFeeAMM::totalSupplyCall { poolId: pool_id },
        );
        let push_sends = |batch: &mut Batch, user| {
            push_authorized(batch, policy_ids, |policy_id| {
                ITIP403Registry::isAuthorizedSenderCall {
                    policyId: policy_id,
                    user,
                }
            })
        };
        let manager_sends = push_sends(&mut batch, fee_manager);
        let balances: Vec<_> = holders
            .iter()
            .map(|&user| {
                let call = ITIPFeeAMM::liquidityBalancesCall {
                    poolId: pool_id,
                    user,
                };
                let receives = push_authorized(&mut batch, policy_ids, |policy_id| {
                    ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: policy_id,
                        user,
                    }
                });
                (
                    user,
                    batch.push(None, fee_manager, &call),
                    push_sends(&mut batch, user),
                    receives,
                )
            })
            .collect();
        let [_, validator_policy] = policy_ids;
        let minters: Vec<_> = match validator_policy {
            Some(policy_id) if policy_id != ALLOW_ALL_POLICY_ID => actors
                .iter()
                .map(|&user| {
                    let sends = batch.push(
                        None,
                        TIP403_REGISTRY_ADDRESS,
                        &ITIP403Registry::isAuthorizedSenderCall {
                            policyId: policy_id,
                            user,
                        },
                    );
                    let balance = batch.push(
                        None,
                        validator_token,
                        &ITIP20::balanceOfCall { account: user },
                    );
                    (user, sends, balance)
                })
                .collect(),
            _ => Vec::new(),
        };
        let answers = batch.run(views)?;
        let pool = answers.decode(&pool)?;
        let total_supply = answers.decode(&supply)?;
        let manager_sends = all(&answers, manager_sends);

        let mut mints = Vec::new();
        for (minter, sends, balance) in minters {
            if answers
                .outcome(&sends)
                .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedSenderCall>())
                == Some(false)
                && let Some(amount) = optional(views, answers.decode(&balance))?
                && !amount.is_zero()
            {
                let mut batch = Batch::default();
                let mint = batch.push(
                    Some(minter),
                    fee_manager,
                    &ITIPFeeAMM::mintCall {
                        userToken: user_token,
                        validatorToken: validator_token,
                        amountValidatorToken: amount,
                        // Every mint pays the fee manager, so it can always receive the validator
                        // token and only the sender check can stop the mint.
                        to: fee_manager,
                    },
                );
                mints.push(BlockedMint {
                    minter,
                    amount,
                    outcome: batch.simulate(views)?.outcome(&mint).cloned(),
                });
            }
        }

        let mut batch = Batch::default();
        let mut burns = Vec::new();
        for (holder, read, sends, receives) in balances {
            if total_supply >= MIN_LIQUIDITY
                && let Some(liquidity) = optional(views, answers.decode(&read))?
                && !liquidity.is_zero()
            {
                let call = ITIPFeeAMM::burnCall {
                    userToken: user_token,
                    validatorToken: validator_token,
                    liquidity,
                    to: holder,
                };
                let access = Access::paying(
                    holder,
                    unpaused,
                    manager_sends,
                    all(&answers, sends),
                    all(&answers, receives),
                );
                burns.push((
                    holder,
                    liquidity,
                    access,
                    batch.push(Some(holder), fee_manager, &call),
                ));
            }
        }
        let answers = batch.simulate(views)?;
        let burns = burns
            .into_iter()
            .map(|(holder, liquidity, access, burn)| ExitBurn {
                holder,
                liquidity,
                access,
                outcome: answers.outcome(&burn).cloned(),
            })
            .collect();

        Ok(Self {
            user_token,
            validator_token,
            reserve_user: U256::from(pool.reserveUserToken),
            reserve_validator: U256::from(pool.reserveValidatorToken),
            total_supply,
            burns,
            mints,
        })
    }
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pool ({}, {})", self.user_token, self.validator_token)
    }
}

/// One holder burning all its liquidity to itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitBurn {
    /// The LP holder, which burns to itself.
    pub holder: Address,
    /// Its whole LP balance, burned.
    pub liquidity: U256,
    /// What the tokens' pauses and transfer policies allow it, `None` when a read went unanswered.
    pub access: Option<Access>,
    /// `None` when nothing answered it.
    pub outcome: Option<Outcome>,
}

/// What the tokens' pauses and transfer policies allow a payment out of the fee manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// Nothing is paused and every policy lets the payment's transfers through.
    pub free: bool,
    /// A policy forbids the fee manager sending a token or the recipient receiving it.
    pub forbidden: bool,
}

impl Access {
    /// What the tokens allow paying `recipient`, given whether none is paused, every policy lets the
    /// fee manager send them and `recipient` send and receive them. `None` when one of those is
    /// unknown, or TIP-20 resolves or reserves `recipient`, so its own policies do not say whether
    /// it can be paid.
    fn paying(
        recipient: Address,
        unpaused: Option<bool>,
        manager_sends: Option<bool>,
        sends: Option<bool>,
        receives: Option<bool>,
    ) -> Option<Self> {
        if paid_elsewhere(recipient) {
            return None;
        }
        let (unpaused, manager_sends, sends, receives) =
            (unpaused?, manager_sends?, sends?, receives?);
        Some(Self {
            // The zero address and token addresses never receive a transfer.
            free: unpaused
                && !recipient.is_zero()
                && !is_tip20_prefix(recipient)
                && manager_sends
                && sends
                && receives,
            forbidden: !manager_sends || !receives,
        })
    }
}

/// Whether TIP-20 resolves or reserves `recipient`, so what is paid to it is credited elsewhere if
/// at all.
fn paid_elsewhere(recipient: Address) -> bool {
    recipient.is_virtual()
        || ZoneDepositAddress::is_reserved(&recipient)
        || recipient == RECEIVE_POLICY_GUARD_ADDRESS
}

/// A mint with the whole validator token balance of an account its policy forbids sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedMint {
    /// The account the policy forbids sending.
    pub minter: Address,
    /// Its whole balance of the validator token, minted with.
    pub amount: U256,
    /// `None` when nothing answered it.
    pub outcome: Option<Outcome>,
}

impl fmt::Display for BlockedMint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} mints with {}", self.minter, self.amount)
    }
}

/// The fee manager, the pool, the accounts whose LP to burn and the accounts to mint with.
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    /// The fee manager to read and burn at.
    pub fee_manager: Address,
    /// The pool's user token.
    pub user_token: Address,
    /// The pool's validator token.
    pub validator_token: Address,
    /// The accounts whose LP to burn.
    pub holders: &'a [Address],
    /// The accounts to mint with when the validator token's policy forbids them sending it.
    pub actors: &'a [Address],
}

/// Pushes an authorization read under each token's policy, `None` for a policy not read.
fn push_authorized<C: SolCall, const N: usize>(
    batch: &mut Batch,
    policy_ids: [Option<u64>; N],
    call: impl Fn(u64) -> C,
) -> [Option<Handle<C>>; N] {
    policy_ids.map(|id| Some(batch.push(None, TIP403_REGISTRY_ADDRESS, &call(id?))))
}

/// Whether every authorization read said yes, `None` when one is missing or reverted.
fn all<C: SolCall<Return = bool>, const N: usize>(
    answers: &Answers,
    reads: [Option<Handle<C>>; N],
) -> Option<bool> {
    reads.iter().try_fold(true, |yes, read| {
        Some(yes && answers.outcome(read.as_ref()?)?.returns::<C>()?)
    })
}

/// A validator's collected fees in a token, distributed on a throwaway copy of the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payout {
    /// The validator they are collected for.
    pub validator: Address,
    /// The token they are collected in.
    pub token: Address,
    /// The collected fees distributed.
    pub amount: U256,
    /// What the token's pause and transfer policy allow paying the validator, `None` when a read
    /// went unanswered.
    pub access: Option<Access>,
    /// `None` when nothing answered it.
    pub outcome: Option<Outcome>,
    /// The validator's collected fees in the token after the distribution, `None` when unanswered.
    pub left: Option<U256>,
    /// What the distribution credited the validator, counting what the receive policy guard holds
    /// for it. `None` when a balance went unanswered, or the validator is the fee manager or an
    /// address TIP-20 pays elsewhere.
    pub credited: Option<U256>,
}

/// The fee manager, and the validator's collected fees in a token to distribute.
#[derive(Debug, Clone, Copy)]
pub struct PayoutAt {
    /// The fee manager to read and distribute at.
    pub fee_manager: Address,
    /// The validator the fees are collected for.
    pub validator: Address,
    /// The token the fees are collected in.
    pub token: Address,
    /// The collected fees.
    pub amount: U256,
}

impl Probe for Payout {
    type At<'a> = PayoutAt;

    /// Distributes the validator's fees, called by the validator.
    fn probe<V: Simulate>(views: &mut V, at: PayoutAt) -> Result<Self, ObserveError<V::Error>> {
        let PayoutAt {
            fee_manager,
            validator,
            token,
            amount,
        } = at;
        let balances = |batch: &mut Batch| {
            [validator, RECEIVE_POLICY_GUARD_ADDRESS]
                .map(|account| batch.push(None, token, &ITIP20::balanceOfCall { account }))
        };
        let mut batch = Batch::default();
        let policy = batch.push(None, token, &ITIP20::transferPolicyIdCall {});
        let paused = batch.push(None, token, &ITIP20::pausedCall {});
        // Read apart from the simulation, so a balance missing from a partial state leaves only
        // the credit unknown rather than every call simulated after it.
        let before = balances(&mut batch);
        let answers = batch.run(views)?;
        let before = before.map(|read| {
            answers
                .outcome(&read)
                .and_then(|o| o.returns::<ITIP20::balanceOfCall>())
        });
        let policy_id = answers
            .outcome(&policy)
            .and_then(|o| o.returns::<ITIP20::transferPolicyIdCall>());
        let unpaused = answers
            .outcome(&paused)
            .and_then(|o| o.returns::<ITIP20::pausedCall>())
            .map(|paused| !paused);

        let mut batch = Batch::default();
        let manager_sends = push_authorized(&mut batch, [policy_id], |policy_id| {
            ITIP403Registry::isAuthorizedSenderCall {
                policyId: policy_id,
                user: fee_manager,
            }
        });
        let receives = push_authorized(&mut batch, [policy_id], |policy_id| {
            ITIP403Registry::isAuthorizedRecipientCall {
                policyId: policy_id,
                user: validator,
            }
        });
        let answers = batch.run(views)?;
        let access = Access::paying(
            validator,
            unpaused,
            all(&answers, manager_sends),
            // The fee manager sends, so the validator's own sending is never checked.
            Some(true),
            all(&answers, receives),
        );

        let mut batch = Batch::default();
        let distribute = batch.push(
            Some(validator),
            fee_manager,
            &IFeeManager::distributeFeesCall { validator, token },
        );
        let left = batch.push(
            None,
            fee_manager,
            &IFeeManager::collectedFeesCall { validator, token },
        );
        let after = balances(&mut batch);
        let answers = batch.simulate(views)?;
        let credited = (validator != fee_manager && !paid_elsewhere(validator))
            .then(|| {
                before
                    .into_iter()
                    .zip(after)
                    .try_fold(U256::ZERO, |sum, (before, after)| {
                        let after = answers
                            .outcome(&after)?
                            .returns::<ITIP20::balanceOfCall>()?;
                        Some(sum.saturating_add(after.saturating_sub(before?)))
                    })
            })
            .flatten();
        Ok(Self {
            validator,
            token,
            amount,
            access,
            outcome: answers.outcome(&distribute).cloned(),
            left: answers
                .outcome(&left)
                .and_then(|o| o.returns::<IFeeManager::collectedFeesCall>()),
            credited,
        })
    }
}

impl fmt::Display for Payout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} fees collected for {} in {}",
            self.amount, self.validator, self.token
        )
    }
}

/// The verdict on a burn, mint or payout that panicked.
fn panicked(panic: &Panic) -> Option<Verdict> {
    Some(Verdict::Broken(format!(
        "panicked with code {}",
        panic.code
    )))
}

/// A burn with the pool as the burns before it left it.
#[derive(Debug, Clone, Copy)]
struct Turn<'a> {
    burn: &'a ExitBurn,
    reserve_user: U256,
    reserve_validator: U256,
    total_supply: U256,
}

impl fmt::Display for Turn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} exits", self.burn.holder)
    }
}

/// The exit's burns, each with the pool as the returned burns before it left it, up to the first
/// burn whose effect is unknown: one nothing answered, or one that returned what does not decode.
fn turns(exit: &Exit) -> Vec<Turn<'_>> {
    let (mut reserve_user, mut reserve_validator, mut total_supply) =
        (exit.reserve_user, exit.reserve_validator, exit.total_supply);
    let mut turns = Vec::with_capacity(exit.burns.len());
    for burn in &exit.burns {
        turns.push(Turn {
            burn,
            reserve_user,
            reserve_validator,
            total_supply,
        });
        match &burn.outcome {
            None => break,
            Some(Outcome::Revert(_) | Outcome::Halt) => {}
            Some(outcome @ Outcome::Return(_)) => {
                let Some(paid) = outcome.returns::<ITIPFeeAMM::burnCall>() else {
                    break;
                };
                let (Some(user), Some(validator), Some(supply)) = (
                    reserve_user.checked_sub(paid.amountUserToken),
                    reserve_validator.checked_sub(paid.amountValidatorToken),
                    total_supply.checked_sub(burn.liquidity),
                ) else {
                    break;
                };
                (reserve_user, reserve_validator, total_supply) = (user, validator, supply);
            }
        }
    }
    turns
}

pub const CHECKS: &[Check<Exit>] = &[
    check! {
        id: BURN_PRO_RATA,
        doc: "A burn pays `liquidity * reserve / totalSupply` of each token, rounded down.",
        covers: ["TEMPO-AMM17"],
        over: |e: &Exit| turns(e),
        judge: |_, turn| {
            let paid = turn.burn.outcome.as_ref()?.returns::<ITIPFeeAMM::burnCall>()?;
            // The replayed supply reaches zero only on a corrupted pre-state, after which no burn is
            // judged, as is none whose product overflows.
            let share = |reserve: U256| {
                turn.burn.liquidity.checked_mul(reserve)?.checked_div(turn.total_supply)
            };
            let (user, validator) = (share(turn.reserve_user)?, share(turn.reserve_validator)?);
            ensure_eq!(
                (paid.amountUserToken, paid.amountValidatorToken),
                (user, validator),
                "burning {} of {} LP",
                turn.burn.liquidity,
                turn.total_supply
            )
        },
    },
    check! {
        id: EXIT,
        doc: "An LP holder burning its whole position never halts or panics, and succeeds whenever neither token is paused and their transfer policies let it send and receive them and the fee manager send them.",
        covers: ["TEMPO-AMM24", "TEMPO-AMM34"],
        over: |e: &Exit| turns(e),
        judge: |_, turn| match turn.burn.outcome.as_ref()? {
            Outcome::Halt => Some(Verdict::Broken("halted".to_string())),
            Outcome::Return(_) => Some(Verdict::Holds),
            outcome => match outcome.revert::<GenericContractError>() {
                Some(ContractError::Panic(panic)) => panicked(&panic),
                _ => ensure!(
                    !turn.burn.access.is_some_and(|a| a.free),
                    "reverted with {outcome:?} with nothing in its way"
                ),
            },
        },
    },
    check! {
        id: BLOCKED_BURN,
        doc: "A burn never succeeds while a pool token's transfer policy forbids the fee manager sending it or the holder receiving it.",
        covers: ["TEMPO-AMM32"],
        over: |e: &Exit| turns(e),
        judge: |_, turn| {
            let outcome = turn.burn.outcome.as_ref()?;
            if !turn.burn.access?.forbidden {
                return None;
            }
            ensure!(!outcome.succeeded(), "burned {} LP", turn.burn.liquidity)
        },
    },
    check! {
        id: BLOCKED_MINT,
        doc: "An account the validator token's transfer policy forbids sending never mints LP with it, its mint reverting with an error rather than panicking or halting.",
        covers: ["TEMPO-AMM33"],
        over: |e: &Exit| e.mints.iter(),
        judge: |_, mint| {
            let outcome = mint.outcome.as_ref()?;
            match outcome {
                Outcome::Halt => Some(Verdict::Broken("halted".to_string())),
                Outcome::Return(_) => Some(Verdict::Broken("minted".to_string())),
                Outcome::Revert(data) if data.len() < 4 => {
                    Some(Verdict::Broken("reverted without an error".to_string()))
                }
                Outcome::Revert(_) => match outcome.revert::<GenericContractError>() {
                    Some(ContractError::Panic(panic)) => panicked(&panic),
                    _ => Some(Verdict::Holds),
                },
            }
        },
    },
];

impl Checked<TempoHardfork> for Exit {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

pub const PAYOUT_CHECKS: &[Check<Payout>] = &[check! {
    id: PAYOUT,
    doc: "Distributing a validator's collected fees in a token never halts or panics, never succeeds while the token's transfer policy forbids the fee manager sending it or the validator receiving it, and succeeds whenever the token is not paused and its policy lets both through. A distribution that succeeds clears the validator's collected fees in the token and credits the validator, or the receive policy guard for it, exactly them.",
    covers: ["TEMPO-AMM24", "TEMPO-AMM34"],
    judge: |payout: &Payout| match payout.outcome.as_ref()? {
        Outcome::Halt => Some(Verdict::Broken("halted".to_string())),
        Outcome::Return(_) if payout.access.is_some_and(|a| a.forbidden) => Some(
            Verdict::Broken("paid out though the policy forbids it".to_string()),
        ),
        Outcome::Return(_) => match (payout.left, payout.credited) {
            (Some(left), _) if !left.is_zero() => {
                Some(Verdict::Broken(format!("left {left} collected")))
            }
            (_, Some(credited)) => ensure_eq!(credited, payout.amount),
            _ => Some(Verdict::Holds),
        },
        outcome => match outcome.revert::<GenericContractError>() {
            Some(ContractError::Panic(panic)) => panicked(&panic),
            _ => ensure!(
                !payout.access.is_some_and(|a| a.free),
                "reverted with {outcome:?} with nothing in its way"
            ),
        },
    },
}];

impl Checked<TempoHardfork> for Payout {
    const CHECKS: &'static [Check<Self>] = PAYOUT_CHECKS;
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{Bytes, address};
    use alloy_sol_types::{PanicKind, SolCall, SolError};
    use invariants_core::Report;

    const ALICE: Address = address!("0x0000000000000000000000000000000000000a11");
    const BOB: Address = address!("0x0000000000000000000000000000000000000b0b");

    fn paid(user: u64, validator: u64) -> Option<Outcome> {
        let returned = ITIPFeeAMM::burnCall::abi_encode_returns(&ITIPFeeAMM::burnReturn {
            amountUserToken: U256::from(user),
            amountValidatorToken: U256::from(validator),
        });
        Some(Outcome::Return(returned.into()))
    }

    /// A pool of 1000 user and 3000 validator tokens over 2000 LP, which Alice exits with 1000 LP
    /// and then Bob with 500.
    fn exit(alice: Option<Outcome>, bob: Option<Outcome>) -> Exit {
        let burn = |holder, liquidity: u64, outcome| ExitBurn {
            holder,
            liquidity: U256::from(liquidity),
            access: None,
            outcome,
        };
        Exit {
            user_token: Address::ZERO,
            validator_token: Address::ZERO,
            reserve_user: U256::from(1000),
            reserve_validator: U256::from(3000),
            total_supply: U256::from(2000),
            burns: vec![burn(ALICE, 1000, alice), burn(BOB, 500, bob)],
            mints: Vec::new(),
        }
    }

    fn judge(exit: &Exit) -> [(u64, u64, u64); 2] {
        let mut report = Report::default();
        report.run(CHECKS, exit, None);
        [BURN_PRO_RATA, EXIT].map(|id| {
            let counts = report.counts[id];
            (counts.evaluated, counts.armed, counts.fired)
        })
    }

    #[test]
    fn each_exit_pays_pro_rata_of_what_the_exits_before_it_left() {
        // Alice takes half, leaving 500 / 1500 over 1000 LP, of which Bob takes half again.
        assert_eq!(
            judge(&exit(paid(500, 1500), paid(250, 750))),
            [(2, 2, 0), (2, 2, 0)]
        );
        assert_eq!(
            judge(&exit(paid(500, 1500), paid(250, 749))),
            [(2, 2, 1), (2, 2, 0)]
        );
        // A burn that reverted left the pool as it was for the next.
        let reverted = Some(Outcome::Revert(Bytes::from_static(&[1, 2, 3, 4])));
        assert_eq!(
            judge(&exit(reverted, paid(250, 750))),
            [(2, 1, 0), (2, 2, 0)]
        );
        // An unanswered burn leaves the rest unknown.
        assert_eq!(judge(&exit(None, paid(250, 750))), [(1, 0, 0), (1, 0, 0)]);
        // On a corrupted pre-state Alice's 1000 LP is the whole supply, so Bob's burn is not
        // judged against the zero supply she left.
        let mut drained = exit(paid(1000, 3000), paid(0, 0));
        drained.total_supply = U256::from(1000);
        assert_eq!(judge(&drained), [(2, 1, 0), (2, 2, 0)]);
        // Nor is a burn whose `liquidity * reserve` overflows.
        let mut huge = exit(paid(500, 1500), paid(250, 750));
        huge.total_supply = U256::MAX;
        huge.burns[0].liquidity = U256::MAX;
        assert_eq!(judge(&huge), [(2, 0, 0), (2, 2, 0)]);
    }

    #[test]
    fn an_exit_never_halts_or_panics() {
        let panicked = Some(Outcome::Revert(
            alloy_sol_types::Panic::from(PanicKind::UnderOverflow)
                .abi_encode()
                .into(),
        ));
        assert_eq!(judge(&exit(panicked, paid(250, 750)))[1], (2, 2, 1));
        assert_eq!(
            judge(&exit(Some(Outcome::Halt), paid(250, 750)))[1],
            (2, 2, 1)
        );
    }

    #[test]
    fn a_payout_succeeds_exactly_when_the_token_lets_it() {
        let judge = |access: Option<(bool, bool)>, outcome: Option<Outcome>| {
            let payout = Payout {
                validator: ALICE,
                token: Address::ZERO,
                amount: U256::from(100),
                access: access.map(|(free, forbidden)| Access { free, forbidden }),
                outcome,
                left: Some(U256::ZERO),
                credited: Some(U256::from(100)),
            };
            let mut report = Report::default();
            report.run(PAYOUT_CHECKS, &payout, None);
            let counts = report.counts[PAYOUT];
            (counts.evaluated, counts.armed, counts.fired)
        };
        let returned = || Some(Outcome::Return(Bytes::new()));
        let reverted = || Some(Outcome::Revert(Bytes::from_static(&[1, 2, 3, 4])));
        let panicked = Some(Outcome::Revert(
            alloy_sol_types::Panic::from(PanicKind::UnderOverflow)
                .abi_encode()
                .into(),
        ));
        assert_eq!(judge(Some((true, false)), returned()), (1, 1, 0));
        assert_eq!(judge(Some((false, true)), reverted()), (1, 1, 0));
        assert_eq!(judge(Some((false, false)), reverted()), (1, 1, 0));
        assert_eq!(judge(None, reverted()), (1, 1, 0));
        assert_eq!(judge(None, None), (1, 0, 0));
        assert_eq!(judge(Some((false, true)), returned()), (1, 1, 1));
        assert_eq!(judge(Some((true, false)), reverted()), (1, 1, 1));
        assert_eq!(judge(None, panicked), (1, 1, 1));
        assert_eq!(judge(None, Some(Outcome::Halt)), (1, 1, 1));
    }

    #[test]
    fn a_payout_clears_the_collected_fees_and_credits_exactly_them() {
        let judge = |left: Option<u64>, credited: Option<u64>| {
            let payout = Payout {
                validator: ALICE,
                token: Address::ZERO,
                amount: U256::from(100),
                access: None,
                outcome: Some(Outcome::Return(Bytes::new())),
                left: left.map(U256::from),
                credited: credited.map(U256::from),
            };
            let mut report = Report::default();
            report.run(PAYOUT_CHECKS, &payout, None);
            report.counts[PAYOUT].fired
        };
        assert_eq!(judge(Some(0), Some(100)), 0);
        assert_eq!(judge(None, None), 0);
        assert_eq!(judge(Some(100), Some(100)), 1);
        assert_eq!(judge(Some(0), Some(99)), 1);
        assert_eq!(judge(Some(0), Some(0)), 1);
    }
}
