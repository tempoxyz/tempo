//! Every live order whose maker its tokens' transfer policies now block, cancelled as stale by
//! someone else in turn, on a throwaway copy of the state.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::Address;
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

use super::{
    At, IStablecoinDEX,
    cancel::{Cancel, cancel_each, live},
};
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork};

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
        // The canceller's own orders would be cancelled by their maker.
        let live_orders = live(views, at.orders, |order| order.maker != CANCELLER)?;
        if live_orders.is_empty() {
            return Ok(Self::default());
        }

        let tokens: BTreeSet<Address> = live_orders
            .iter()
            .flat_map(|live| [live.escrow.token, live.payout])
            .collect();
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

        // The maker's authorization on each order's escrow and payout token.
        let mut batch = Batch::default();
        let mut asks = Vec::new();
        for live in &live_orders {
            let Some(&escrow_policy) = policies.get(&live.escrow.token) else {
                continue;
            };
            let sender = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::isAuthorizedSenderCall {
                    policyId: escrow_policy,
                    user: live.order.maker,
                },
            );
            // The DEX asks the payout token only once the sender passes, so an unread payout
            // policy leaves only the payout half unprobed.
            let recipient = policies.get(&live.payout).map(|&payout_policy| {
                batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: payout_policy,
                        user: live.order.maker,
                    },
                )
            });
            asks.push((live, sender, recipient));
        }
        let answers = batch.run(views)?;

        let (blocked, flags): (Vec<_>, Vec<_>) = asks
            .into_iter()
            .filter_map(|(live, sender, recipient)| {
                let sender_blocked =
                    denied::<ITIP403Registry::isAuthorizedSenderCall>(answers.outcome(&sender));
                let recipient_blocked = denied::<ITIP403Registry::isAuthorizedRecipientCall>(
                    recipient.as_ref().and_then(|r| answers.outcome(r)),
                );
                (sender_blocked || recipient_blocked)
                    .then_some((live, (sender_blocked, recipient_blocked)))
            })
            .unzip();
        let cancels = cancel_each(views, &blocked, |live| {
            let call = IStablecoinDEX::cancelStaleOrderCall {
                orderId: live.order.orderId,
            };
            (CANCELLER, call)
        })?;
        let cancels = cancels
            .into_iter()
            .zip(flags)
            .map(
                |(cancel, (sender_blocked, recipient_blocked))| StaleCancel {
                    cancel,
                    sender_blocked,
                    recipient_blocked,
                },
            )
            .collect();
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
    /// The order cancelled as stale.
    pub cancel: Cancel,
    /// Whether the escrow token's policy blocks the maker sending.
    pub sender_blocked: bool,
    /// Whether the payout token's policy blocks the maker receiving.
    pub recipient_blocked: bool,
}

impl fmt::Display for StaleCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cancel.fmt(f)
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

pub const CHECKS: &[Check<Stale>] = &[
    check! {
        id: STALE_CANCEL,
        doc: "Anyone can cancel a live order whose maker its escrow token's transfer policy blocks from sending, deleting it and refunding its escrow to the maker's internal balance.",
        covers: ["TEMPO-DEX18"],
        over: |s: &Stale| s.cancels.iter().filter(|c| c.sender_blocked),
        judge: |_, c| c.cancel.judge(),
    },
    check! {
        id: STALE_CANCEL_PAYOUT,
        doc: "Anyone can cancel a live order whose maker its payout token's transfer policy blocks from receiving, deleting it and refunding its escrow to the maker's internal balance.",
        covers: ["TEMPO-DEX18"],
        over: |s: &Stale| s.cancels.iter().filter(|c| c.recipient_blocked && !c.sender_blocked),
        judge: |_, c| c.cancel.judge(),
    },
];

impl Checked<TempoHardfork> for Stale {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
