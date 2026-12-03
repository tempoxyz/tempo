//! Every live order whose maker its tokens' transfer policies now block, cancelled as stale by
//! someone else in turn, on a throwaway copy of the state.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use invariants_core::{Outcome, Probe, Simulate, check};
use tempo_contracts::precompiles::{ITIP20, ITIP403Registry, TIP403_REGISTRY_ADDRESS};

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

/// A stale order, how cancelling it ended, and its maker's internal balance of its escrow around
/// the cancel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleCancel {
    pub maker: Address,
    pub escrow: Escrow,
    /// Whether the escrow token's policy blocks the maker sending.
    pub sender_blocked: bool,
    /// Whether the payout token's policy blocks the maker receiving.
    pub recipient_blocked: bool,
    /// The maker's internal balance of the escrow token before the cancel.
    pub before: Option<Outcome>,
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

impl fmt::Display for Stale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} stale orders", self.cancels.len())
    }
}

impl Probe for Stale {
    type At<'a> = At<'a>;

    /// Reads the live orders among `orders`, their books and the policies of their tokens, then
    /// cancels each order whose maker a policy blocks. An order whose policy nothing answers is
    /// not cancelled.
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
            .filter(|order| !order.maker.is_zero())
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
        let mut books = BTreeMap::new();
        for (&key, read) in keys.iter().zip(&reads) {
            books.insert(key, answers.decode(read)?);
        }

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
            let b = &books[&order.bookKey];
            let (escrow, payout) = if order.isBid {
                (b.quote, b.base)
            } else {
                (b.base, b.quote)
            };
            let (Some(&escrow_policy), Some(&payout_policy)) =
                (policies.get(&escrow), policies.get(&payout))
            else {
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
            let recipient = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::isAuthorizedRecipientCall {
                    policyId: payout_policy,
                    user: order.maker,
                },
            );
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

        // Each blocked order's maker balance around cancelling it and reading it back.
        let mut batch = Batch::default();
        let runs: Vec<_> = asks
            .into_iter()
            .filter_map(|(maker, escrow, sender, recipient)| {
                let sender_blocked = !answers
                    .outcome(&sender)?
                    .returns::<ITIP403Registry::isAuthorizedSenderCall>()?;
                let recipient_blocked = !answers
                    .outcome(&recipient)?
                    .returns::<ITIP403Registry::isAuthorizedRecipientCall>()?;
                if !sender_blocked && !recipient_blocked {
                    return None;
                }
                let balance = IStablecoinDEX::balanceOfCall {
                    user: maker,
                    token: escrow.token,
                };
                let order = escrow.order;
                let handles = (
                    batch.push(None, dex, &balance),
                    batch.push(
                        Some(CANCELLER),
                        dex,
                        &IStablecoinDEX::cancelStaleOrderCall { orderId: order },
                    ),
                    batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: order }),
                    batch.push(None, dex, &balance),
                );
                Some((maker, escrow, sender_blocked, recipient_blocked, handles))
            })
            .collect();
        if runs.is_empty() {
            return Ok(Self::default());
        }
        let answers = batch.simulate(views)?;
        let cancels = runs
            .into_iter()
            .map(
                |(
                    maker,
                    escrow,
                    sender_blocked,
                    recipient_blocked,
                    (before, cancel, read, after),
                )| {
                    StaleCancel {
                        maker,
                        escrow,
                        sender_blocked,
                        recipient_blocked,
                        before: answers.outcome(&before).cloned(),
                        outcome: answers.outcome(&cancel).cloned(),
                        read: answers.outcome(&read).cloned(),
                        after: answers.outcome(&after).cloned(),
                    }
                },
            )
            .collect();
        Ok(Self { cancels })
    }
}

/// Whether cancelling `c` as stale returned, deleted it and refunded its escrow to its maker's
/// internal balance, `None` when nothing answered the cancel or a balance read.
fn cancelled(c: &StaleCancel) -> Option<Verdict> {
    let balance =
        |outcome: &Option<Outcome>| outcome.as_ref()?.returns::<IStablecoinDEX::balanceOfCall>();
    let (before, after) = (balance(&c.before)?, balance(&c.after)?);
    Some(match c.outcome.as_ref()? {
        Outcome::Return(_) if c.read.as_ref().is_some_and(Outcome::succeeded) => {
            Verdict::Broken("cancelled but the order still reads".into())
        }
        Outcome::Return(_)
            if after.checked_sub(before).map(U256::from) != Some(c.escrow.amount) =>
        {
            Verdict::Broken(format!(
                "moved its maker's internal balance from {before} to {after} of {}, not by its escrow {}",
                c.escrow.token, c.escrow.amount
            ))
        }
        Outcome::Return(_) => Verdict::Holds,
        outcome => Verdict::Broken(format!("cancel ended with {outcome:?}")),
    })
}

pub const CHECKS: &[Check<Stale>] = &[
    check! {
        id: STALE_CANCEL,
        doc: "Anyone can cancel a live order whose maker its escrow token's transfer policy blocks from sending, deleting it and refunding its escrow to the maker's internal balance.",
        covers: ["TEMPO-DEX18"],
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
