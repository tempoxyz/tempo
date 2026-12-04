//! Every live order whose maker its tokens' transfer policies now block, cancelled as stale by
//! someone else in turn, on a throwaway copy of the state.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use invariants_core::{Outcome, Probe, Simulate, check};
use tempo_contracts::precompiles::{
    ITIP20,
    ITIP403Registry::{
        self,
        ITIP403RegistryErrors::{InvalidPolicyType, PolicyNotFound},
    },
    TIP403_REGISTRY_ADDRESS,
};

use super::{At, Escrow, IStablecoinDEX};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const STALE_CANCEL: &str = "TEMPO-DEX-STALE-CANCEL";
pub const STALE_CANCEL_PAYOUT: &str = "TEMPO-DEX-STALE-CANCEL-PAYOUT";

/// Who cancels the stale orders: anyone may.
const CANCELLER: Address = Address::repeat_byte(0x5a);

/// The live orders whose makers a transfer policy blocks, each cancelled as stale in turn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stale {
    pub cancels: Vec<StaleCancel>,
}

impl Probe for Stale {
    type At<'a> = At<'a>;

    /// Reads the live orders among `orders`, their books and the policies of their tokens, then
    /// cancels each order whose maker a policy blocks. A policy nothing answers blocks no one.
    fn probe<V: Simulate>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At { dex, orders, .. } = at;
        let mut batch = Batch::default();
        let reads: Vec<_> = orders
            .iter()
            .map(|&id| batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: id }))
            .collect();
        let answers = batch.run(views)?;
        let live: Vec<_> = reads
            .iter()
            .filter_map(|read| {
                answers
                    .outcome(read)?
                    .returns::<IStablecoinDEX::getOrderCall>()
            })
            // The canceller's own orders would be cancelled by their maker.
            .filter(|order| !order.maker.is_zero() && order.maker != CANCELLER)
            .collect();
        if live.is_empty() {
            return Ok(Self::default());
        }

        let keys: BTreeSet<B256> = live.iter().map(|o| o.bookKey).collect();
        let mut batch = Batch::default();
        let reads: Vec<_> = keys
            .iter()
            .map(|&pair_key| {
                batch.push(None, dex, &IStablecoinDEX::booksCall { pairKey: pair_key })
            })
            .collect();
        let answers = batch.run(views)?;
        let books: BTreeMap<B256, _> = keys
            .iter()
            .zip(&reads)
            .filter_map(|(&key, read)| {
                Some((
                    key,
                    answers
                        .outcome(read)?
                        .returns::<IStablecoinDEX::booksCall>()?,
                ))
            })
            .collect();

        let tokens: BTreeSet<Address> = books.values().flat_map(|b| [b.base, b.quote]).collect();
        let mut batch = Batch::default();
        let reads: Vec<_> = tokens
            .iter()
            .map(|&token| batch.push(None, token, &ITIP20::transferPolicyIdCall {}))
            .collect();
        let answers = batch.run(views)?;
        let policies: BTreeMap<Address, u64> = tokens
            .iter()
            .zip(&reads)
            .filter_map(|(&token, read)| {
                Some((
                    token,
                    answers
                        .outcome(read)?
                        .returns::<ITIP20::transferPolicyIdCall>()?,
                ))
            })
            .collect();

        // Each order's escrow and payout token, with the maker's authorization on each.
        let mut batch = Batch::default();
        let mut asks = Vec::new();
        for order in &live {
            let Some(b) = books.get(&order.bookKey) else {
                continue;
            };
            let (escrow, payout) = if order.isBid {
                (b.quote, b.base)
            } else {
                (b.base, b.quote)
            };
            let Some(&escrow_policy) = policies.get(&escrow) else {
                continue;
            };
            let sender = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::isAuthorizedSenderCall {
                    policyId: escrow_policy,
                    user: order.maker,
                },
            );
            // The DEX asks the payout token only once the sender passes, so an unread payout
            // policy leaves only the payout half unprobed.
            let recipient = policies.get(&payout).map(|&payout_policy| {
                batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: payout_policy,
                        user: order.maker,
                    },
                )
            });
            let amount = if order.isBid {
                Escrow::bid(order.remaining, order.tick)
            } else {
                U256::from(order.remaining)
            };
            let escrow = Escrow {
                order: order.orderId,
                token: escrow,
                amount,
            };
            asks.push((order.maker, escrow, sender, recipient));
        }
        let answers = batch.run(views)?;

        let blocked: Vec<_> = asks
            .into_iter()
            .filter_map(|(maker, escrow, sender, recipient)| {
                let sender_blocked =
                    denied::<ITIP403Registry::isAuthorizedSenderCall>(answers.outcome(&sender));
                let recipient_blocked = denied::<ITIP403Registry::isAuthorizedRecipientCall>(
                    recipient.as_ref().and_then(|r| answers.outcome(r)),
                );
                (sender_blocked || recipient_blocked).then_some((
                    maker,
                    escrow,
                    sender_blocked,
                    recipient_blocked,
                ))
            })
            .collect();

        // Each blocked maker's balance before, read apart so a miss on it never stops its cancel.
        let mut batch = Batch::default();
        let balances: Vec<_> = blocked
            .iter()
            .map(|(maker, escrow, ..)| {
                batch.push(
                    None,
                    dex,
                    &IStablecoinDEX::balanceOfCall {
                        user: *maker,
                        token: escrow.token,
                    },
                )
            })
            .collect();
        let answers = batch.run(views)?;

        // Each blocked order cancelled on its own copy of the state, so one an exact pre-state
        // cannot answer leaves the others judged.
        let mut cancels = Vec::new();
        for ((maker, escrow, sender_blocked, recipient_blocked), before) in
            blocked.into_iter().zip(balances)
        {
            let order = escrow.order;
            let mut batch = Batch::default();
            let cancel = batch.push(
                Some(CANCELLER),
                dex,
                &IStablecoinDEX::cancelStaleOrderCall { orderId: order },
            );
            // The balance after, read before the read back, whose miss on slots a deleted order
            // never wrote would leave it unanswered.
            let after = batch.push(
                None,
                dex,
                &IStablecoinDEX::balanceOfCall {
                    user: maker,
                    token: escrow.token,
                },
            );
            let read = batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: order });
            let ran = batch.simulate(views)?;
            cancels.push(StaleCancel {
                maker,
                escrow,
                sender_blocked,
                recipient_blocked,
                before: answers.outcome(&before).cloned(),
                outcome: ran.outcome(&cancel).cloned(),
                read: ran.outcome(&read).cloned(),
                after: ran.outcome(&after).cloned(),
            });
        }
        Ok(Self { cancels })
    }
}

impl fmt::Display for Stale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} stale orders", self.cancels.len())
    }
}

/// A stale order and how cancelling it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleCancel {
    /// The order's maker.
    pub maker: Address,
    /// The order's escrow.
    pub escrow: Escrow,
    /// Whether the escrow token's policy blocks the maker sending.
    pub sender_blocked: bool,
    /// Whether the payout token's policy blocks the maker receiving.
    pub recipient_blocked: bool,
    /// The maker's internal balance of the escrow token before the cancel.
    pub before: Option<Outcome>,
    /// How the cancel ended.
    pub outcome: Option<Outcome>,
    /// Reading the order after the cancel.
    pub read: Option<Outcome>,
    /// The maker's internal balance of the escrow token after the cancel.
    pub after: Option<Outcome>,
}

impl fmt::Display for StaleCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "order {} of {}", self.escrow.order, self.maker)
    }
}

/// Whether a policy lookup denies the user: it returned false, or failed as the DEX takes for a
/// denial. Nothing answering it is no denial.
fn denied<C: SolCall<Return = bool>>(outcome: Option<&Outcome>) -> bool {
    outcome.is_some_and(|o| {
        o.returns::<C>() == Some(false)
            || matches!(
                o.revert::<ITIP403Registry::ITIP403RegistryErrors>(),
                Some(PolicyNotFound(_) | InvalidPolicyType(_))
            )
    })
}

/// Whether cancelling `c` as stale returned, deleted it and refunded its escrow to its maker's
/// internal balance, `None` when nothing answered the cancel or, once it returned, a balance read.
fn cancelled(c: &StaleCancel) -> Option<Verdict> {
    let outcome = c.outcome.as_ref()?;
    if !outcome.succeeded() {
        return Some(Verdict::Broken(format!("cancel ended with {outcome:?}")));
    }
    // An unanswered read back leaves only the refund to judge.
    if let Some(read) = &c.read
        && !matches!(
            read.revert::<IStablecoinDEX::IStablecoinDEXErrors>(),
            Some(IStablecoinDEX::IStablecoinDEXErrors::OrderDoesNotExist(_))
        )
    {
        return Some(Verdict::Broken(format!(
            "cancelled but reading the order back {read}"
        )));
    }
    let balance =
        |outcome: &Option<Outcome>| outcome.as_ref()?.returns::<IStablecoinDEX::balanceOfCall>();
    let (before, after) = (balance(&c.before)?, balance(&c.after)?);
    Some(
        if after.checked_sub(before).map(U256::from) == Some(c.escrow.amount) {
            Verdict::Holds
        } else {
            Verdict::Broken(format!(
                "moved its maker's internal balance from {before} to {after} of {}, not by its escrow {}",
                c.escrow.token, c.escrow.amount
            ))
        },
    )
}

pub const CHECKS: &[Check<Stale>] = &[
    check! {
        id: STALE_CANCEL,
        doc: "Anyone can cancel a live order whose maker its escrow token's transfer policy blocks from sending, deleting it and refunding its escrow to the maker's internal balance.",
        covers: ["TEMPO-DEX18"],
        // The registry answers by role only from T2.
        since: TempoHardfork::T2,
        over: |s: &Stale| s.cancels.iter().filter(|c| c.sender_blocked),
        judge: |_, c| cancelled(c),
    },
    check! {
        id: STALE_CANCEL_PAYOUT,
        doc: "Anyone can cancel a live order whose maker its payout token's transfer policy blocks from receiving, deleting it and refunding its escrow to the maker's internal balance.",
        covers: ["TEMPO-DEX18"],
        since: TempoHardfork::T4,
        over: |s: &Stale| s.cancels.iter().filter(|c| c.recipient_blocked && !c.sender_blocked),
        judge: |_, c| cancelled(c),
    },
];

impl Checked<TempoHardfork> for Stale {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
