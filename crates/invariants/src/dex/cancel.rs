//! Cancelling live orders, each on its own throwaway copy of the state, and every live order a
//! step wrote cancelled so by its maker.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use invariants_core::{Outcome, Probe, Simulate, check};

use super::{Escrow, IStablecoinDEX, STABLECOIN_DEX_ADDRESS};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const MAKER_CANCEL: &str = "TEMPO-DEX-MAKER-CANCEL";

/// A live order, with what it escrows and the token it pays out.
pub(super) struct Live {
    pub(super) order: IStablecoinDEX::Order,
    pub(super) escrow: Escrow,
    pub(super) payout: Address,
}

/// The live orders among `ids` for which `keep` holds, read with their books. An order whose
/// read or book nothing answers is left out.
pub(super) fn live<V: Simulate>(
    views: &mut V,
    ids: &[u128],
    keep: impl Fn(&IStablecoinDEX::Order) -> bool,
) -> Result<Vec<Live>, ObserveError<V::Error>> {
    let dex = STABLECOIN_DEX_ADDRESS;
    let mut batch = Batch::default();
    let reads: Vec<_> = ids
        .iter()
        .map(|&id| batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: id }))
        .collect();
    let answers = batch.run(views)?;
    let orders: Vec<_> = reads
        .iter()
        .filter_map(|read| {
            answers
                .outcome(read)?
                .returns::<IStablecoinDEX::getOrderCall>()
        })
        .filter(|order| !order.maker.is_zero() && keep(order))
        .collect();
    if orders.is_empty() {
        return Ok(Vec::new());
    }

    let keys: BTreeSet<B256> = orders.iter().map(|o| o.bookKey).collect();
    let mut batch = Batch::default();
    let reads: Vec<_> = keys
        .iter()
        .map(|&pair_key| batch.push(None, dex, &IStablecoinDEX::booksCall { pairKey: pair_key }))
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

    Ok(orders
        .into_iter()
        .filter_map(|order| {
            let b = books.get(&order.bookKey)?;
            let (token, payout, amount) = if order.isBid {
                (b.quote, b.base, Escrow::bid(order.remaining, order.tick))
            } else {
                (b.base, b.quote, U256::from(order.remaining))
            };
            let escrow = Escrow {
                order: order.orderId,
                token,
                amount,
            };
            Some(Live {
                order,
                escrow,
                payout,
            })
        })
        .collect())
}

/// A live order cancelled and how that went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancel {
    /// The order's maker.
    pub maker: Address,
    /// The order's escrow.
    pub escrow: Escrow,
    /// The maker's internal balance of the escrow token before the cancel.
    pub before: Option<Outcome>,
    /// How the cancel ended.
    pub outcome: Option<Outcome>,
    /// Reading the order after the cancel.
    pub read: Option<Outcome>,
    /// The maker's internal balance of the escrow token after the cancel.
    pub after: Option<Outcome>,
}

impl Cancel {
    /// Whether the cancel returned, deleted the order and refunded its escrow to its maker's
    /// internal balance, `None` when nothing answered the cancel or, once it returned, a balance
    /// read.
    pub(super) fn judge(&self) -> Option<Verdict> {
        let outcome = self.outcome.as_ref()?;
        if !outcome.succeeded() {
            return Some(Verdict::Broken(format!("cancel ended with {outcome:?}")));
        }
        // An unanswered read back leaves only the refund to judge.
        if let Some(read) = &self.read
            && !matches!(
                read.revert::<IStablecoinDEX::IStablecoinDEXErrors>(),
                Some(IStablecoinDEX::IStablecoinDEXErrors::OrderDoesNotExist(_))
            )
        {
            return Some(Verdict::Broken(format!(
                "cancelled but reading the order back {read}"
            )));
        }
        let balance = |outcome: &Option<Outcome>| {
            outcome.as_ref()?.returns::<IStablecoinDEX::balanceOfCall>()
        };
        let (before, after) = (balance(&self.before)?, balance(&self.after)?);
        Some(
            if after.checked_sub(before).map(U256::from) == Some(self.escrow.amount) {
                Verdict::Holds
            } else {
                Verdict::Broken(format!(
                    "moved its maker's internal balance from {before} to {after} of {}, not by its escrow {}",
                    self.escrow.token, self.escrow.amount
                ))
            },
        )
    }
}

impl fmt::Display for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "order {} of {}", self.escrow.order, self.maker)
    }
}

/// Cancels each of `orders` with the call `cancel` names for it, made from the address it names.
pub(super) fn cancel_each<V: Simulate, C: SolCall>(
    views: &mut V,
    orders: &[&Live],
    cancel: impl Fn(&Live) -> (Address, C),
) -> Result<Vec<Cancel>, ObserveError<V::Error>> {
    let dex = STABLECOIN_DEX_ADDRESS;
    // Each maker's balance before, read apart so a miss on it never stops its cancel.
    let mut batch = Batch::default();
    let balances: Vec<_> = orders
        .iter()
        .map(|live| {
            batch.push(
                None,
                dex,
                &IStablecoinDEX::balanceOfCall {
                    user: live.order.maker,
                    token: live.escrow.token,
                },
            )
        })
        .collect();
    let answers = batch.run(views)?;

    // Each order cancelled on its own copy of the state, so one an exact pre-state cannot answer
    // leaves the others judged.
    let mut cancels = Vec::new();
    for (live, before) in orders.iter().zip(balances) {
        let (maker, id) = (live.order.maker, live.escrow.order);
        let mut batch = Batch::default();
        let (from, call) = cancel(live);
        let cancelled = batch.push(Some(from), dex, &call);
        // The balance after, read before the read back, whose miss on slots a deleted order never
        // wrote would leave it unanswered.
        let after = batch.push(
            None,
            dex,
            &IStablecoinDEX::balanceOfCall {
                user: maker,
                token: live.escrow.token,
            },
        );
        let read = batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: id });
        let ran = batch.simulate(views)?;
        cancels.push(Cancel {
            maker,
            escrow: live.escrow.clone(),
            before: answers.outcome(&before).cloned(),
            outcome: ran.outcome(&cancelled).cloned(),
            read: ran.outcome(&read).cloned(),
            after: ran.outcome(&after).cloned(),
        });
    }
    Ok(cancels)
}

/// The live orders a step wrote, each cancelled by its maker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MakerCancels {
    /// Each live order the step wrote, cancelled on its own copy of the state.
    pub cancels: Vec<Cancel>,
}

impl Probe for MakerCancels {
    type At<'a> = &'a [u128];

    /// Reads the live orders among `orders` and their books, then has each order's maker cancel it.
    fn probe<V: Simulate>(views: &mut V, orders: &[u128]) -> Result<Self, ObserveError<V::Error>> {
        let live_orders = live(views, orders, |_| true)?;
        let cancels = cancel_each(views, &live_orders.iter().collect::<Vec<_>>(), |live| {
            let call = IStablecoinDEX::cancelCall {
                orderId: live.order.orderId,
            };
            (live.order.maker, call)
        })?;
        Ok(Self { cancels })
    }
}

impl fmt::Display for MakerCancels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} orders cancelled by their makers", self.cancels.len())
    }
}

pub const CHECKS: &[Check<MakerCancels>] = &[check! {
    id: MAKER_CANCEL,
    doc: "A maker can cancel any live order of theirs a step wrote, deleting it and refunding its escrow to their internal balance.",
    covers: ["TEMPO-DEX3"],
    over: |m: &MakerCancels| m.cancels.iter(),
    judge: |_, c| c.judge(),
}];

impl Checked<TempoHardfork> for MakerCancels {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use alloy_sol_types::SolError;

    use super::*;
    use crate::Report;

    fn balance(amount: u128) -> Option<Outcome> {
        Some(Outcome::Return(
            IStablecoinDEX::balanceOfCall::abi_encode_returns(&amount).into(),
        ))
    }

    /// The checks breaking where a maker's cancel ended in `outcome`, reading the order back
    /// ended in `read`, and moved their internal balance from 10 to `after`.
    fn fired(outcome: Outcome, read: Outcome, after: u128) -> Vec<Cow<'static, str>> {
        let cancel = Cancel {
            maker: Address::repeat_byte(0x11),
            escrow: Escrow {
                order: 1,
                token: Address::repeat_byte(0x22),
                amount: U256::from(5),
            },
            before: balance(10),
            outcome: Some(outcome),
            read: Some(read),
            after: balance(after),
        };
        let mut report = Report::default();
        report.run(
            CHECKS,
            &MakerCancels {
                cancels: vec![cancel],
            },
            None::<&TempoHardfork>,
        );
        report.violations.into_iter().map(|v| v.id).collect()
    }

    #[test]
    fn a_maker_cancel_breaks_where_it_fails_keeps_the_order_or_misrefunds() {
        let returned = || Outcome::Return(Default::default());
        let gone = || Outcome::Revert(IStablecoinDEX::OrderDoesNotExist {}.abi_encode().into());
        let unauthorized = Outcome::Revert(IStablecoinDEX::Unauthorized {}.abi_encode().into());
        assert_eq!(fired(returned(), gone(), 15), [] as [&str; 0]);
        assert_eq!(fired(unauthorized, gone(), 10), [MAKER_CANCEL]);
        assert_eq!(fired(returned(), returned(), 15), [MAKER_CANCEL]);
        assert_eq!(fired(returned(), gone(), 14), [MAKER_CANCEL]);
    }
}
