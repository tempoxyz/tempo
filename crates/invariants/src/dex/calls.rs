//! The committed calls into the DEX that place, cancel or swap, paired with the events each
//! emitted and the tokens it moved: an order a call places or cancels is the one it names, and
//! escrows or refunds exactly its escrow, and a swap stays within its limits and moves exactly its
//! amounts.

use std::fmt;

use alloy_primitives::{Address, Log, U256, U512};
use alloy_sol_types::{SolCall, SolEventInterface};
use invariants_core::Frame;

use super::{Flows, IStablecoinDEX, STABLECOIN_DEX_ADDRESS};
use crate::{Verdict, storage::Diff, tip20};

use IStablecoinDEX::IStablecoinDEXEvents as Event;

/// A committed call into the DEX that places, cancels or swaps, with what it emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexCall {
    /// Who called.
    pub caller: Address,
    /// What it called, with what it returned.
    pub called: Called,
    /// The DEX events it emitted, in order.
    pub events: Vec<Event>,
    /// The logs it and the calls it made emitted, in order.
    pub logs: Vec<Log>,
    /// Whether it is the step's only committed call into the DEX, so the internal balances the
    /// step changed are its own.
    pub alone: bool,
}

/// A call that places, cancels or swaps, with what it returned, `None` when that does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    /// A `place`, or a `placeFlip` with its flip tick, with the order ID it returned.
    Place {
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        flip_tick: Option<i16>,
        id: Option<u128>,
    },
    /// A `cancel`, or a `cancelStaleOrder` when `stale`.
    Cancel { id: u128, stale: bool },
    /// With the amount out it returned.
    SwapIn(IStablecoinDEX::swapExactAmountInCall, Option<u128>),
    /// With the amount in it returned.
    SwapOut(IStablecoinDEX::swapExactAmountOutCall, Option<u128>),
}

impl fmt::Display for DexCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let function = match self.called {
            Called::Place {
                flip_tick: None, ..
            } => "place",
            Called::Place { .. } => "placeFlip",
            Called::Cancel { stale: false, .. } => "cancel",
            Called::Cancel { stale: true, .. } => "cancelStaleOrder",
            Called::SwapIn(..) => "swapExactAmountIn",
            Called::SwapOut(..) => "swapExactAmountOut",
        };
        write!(f, "{} called {function}", self.caller)
    }
}

/// The committed calls into the DEX in `diff` that place, cancel or swap, in order, `None` when
/// calls were not traced.
pub(super) fn read(diff: &Diff) -> Option<Vec<DexCall>> {
    diff.calls.as_ref()?;
    let committed: Vec<&Frame> = diff
        .calls_to(STABLECOIN_DEX_ADDRESS)
        .filter(|frame| frame.committed)
        .collect();
    let alone = committed.len() == 1;
    Some(
        committed
            .into_iter()
            .filter_map(|frame| call(diff, frame, alone))
            .collect(),
    )
}

fn call(diff: &Diff, frame: &Frame, alone: bool) -> Option<DexCall> {
    use IStablecoinDEX::*;
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let called = match selector {
        placeCall::SELECTOR => {
            let c: placeCall = frame.decode()?;
            Called::Place {
                token: c.token,
                amount: c.amount,
                is_bid: c.isBid,
                tick: c.tick,
                flip_tick: None,
                id: frame.outcome.returns::<placeCall>(),
            }
        }
        placeFlipCall::SELECTOR => {
            let c: placeFlipCall = frame.decode()?;
            Called::Place {
                token: c.token,
                amount: c.amount,
                is_bid: c.isBid,
                tick: c.tick,
                flip_tick: Some(c.flipTick),
                id: frame.outcome.returns::<placeFlipCall>(),
            }
        }
        cancelCall::SELECTOR => Called::Cancel {
            id: frame.decode::<cancelCall>()?.orderId,
            stale: false,
        },
        cancelStaleOrderCall::SELECTOR => Called::Cancel {
            id: frame.decode::<cancelStaleOrderCall>()?.orderId,
            stale: true,
        },
        swapExactAmountInCall::SELECTOR => Called::SwapIn(
            frame.decode()?,
            frame.outcome.returns::<swapExactAmountInCall>(),
        ),
        swapExactAmountOutCall::SELECTOR => Called::SwapOut(
            frame.decode()?,
            frame.outcome.returns::<swapExactAmountOutCall>(),
        ),
        _ => return None,
    };
    let logs = diff
        .logs
        .get(frame.logs.clone())
        .unwrap_or_default()
        .to_vec();
    let events = logs
        .iter()
        .filter(|log| log.address == STABLECOIN_DEX_ADDRESS)
        .filter_map(|log| Event::decode_raw_log(log.topics(), &log.data.data).ok())
        .collect();
    Some(DexCall {
        caller: frame.caller,
        called,
        events,
        logs,
        alone,
    })
}

/// Whether `call` emitted the events its arguments, caller and return value say, placed or
/// cancelled the order it names with exactly its escrow, or swapped within its limits for exactly
/// its amounts. Escrow and swap input taken from internal balances are judged only when the call is
/// the step's only one into the DEX.
pub(super) fn judge(f: &Flows, call: &DexCall) -> Option<Verdict> {
    let caller = call.caller;
    let mut wrong = Vec::new();
    match call.called {
        Called::Place {
            token,
            amount,
            is_bid,
            tick,
            flip_tick,
            id,
        } => {
            // Placing on a pair that does not exist yet creates it first.
            let placed = match call.events.as_slice() {
                [Event::OrderPlaced(e)] | [Event::PairCreated(_), Event::OrderPlaced(e)] => e,
                events => return broken(format!("emitted {events:?}")),
            };
            let named = (
                placed.maker,
                placed.token,
                placed.amount,
                placed.isBid,
                placed.tick,
                placed.isFlipOrder,
                placed.flipTick,
            );
            let asked = (
                caller,
                token,
                amount,
                is_bid,
                tick,
                flip_tick.is_some(),
                flip_tick.unwrap_or(0),
            );
            if named != asked || id.is_some_and(|id| id != placed.orderId) {
                wrong.push(format!("returned {id:?}, emitted {placed:?}"));
            }
            let order_id = placed.orderId;
            match f.orders.get(&order_id) {
                Some(change) => match (change.before, change.after) {
                    (None, Some(order)) => {
                        let stored = (
                            order.maker,
                            order.amount,
                            order.remaining,
                            order.is_bid,
                            order.tick,
                            order.is_flip,
                            order.flip_tick,
                        );
                        let expected = (
                            caller,
                            amount,
                            amount,
                            is_bid,
                            tick,
                            flip_tick.is_some(),
                            flip_tick.unwrap_or(0),
                        );
                        if stored != expected
                            || f.books
                                .get(&order.book_key)
                                .is_some_and(|b| b.base != token)
                        {
                            wrong.push(format!("stored order {order_id} as {order:?}"));
                        }
                        if let Some((escrowed, owed)) = f.escrow(&order) {
                            let paid = paid(f, call, escrowed);
                            if paid.is_some_and(|paid| paid != U512::from(owed)) {
                                wrong.push(format!(
                                    "escrowed {paid:?} of {escrowed} for order {order_id}, which escrows {owed}"
                                ));
                            }
                        }
                    }
                    change => wrong.push(format!("placed order {order_id} over {change:?}")),
                },
                None if f.missing.contains(&order_id) => {}
                None => wrong.push(format!("placed order {order_id} without writing it")),
            }
        }
        Called::Cancel { id, stale } => {
            if !matches!(call.events.as_slice(), [Event::OrderCancelled(e)] if e.orderId == id) {
                wrong.push(format!("emitted {:?}", call.events));
            }
            match f.orders.get(&id) {
                Some(change) => match (change.before, change.after) {
                    (Some(order), None) => {
                        if !stale && order.maker != caller {
                            wrong.push(format!("cancelled order {id} of {}", order.maker));
                        }
                        if let Some((token, owed)) = f.escrow(&order).filter(|_| call.alone) {
                            let refunded = f.internal.get(&(order.maker, token)).map_or(
                                U512::ZERO,
                                |balance| {
                                    U512::from(balance.after)
                                        .saturating_sub(U512::from(balance.before))
                                },
                            );
                            if refunded != U512::from(owed) {
                                wrong.push(format!(
                                    "refunded {refunded} of {token} for order {id}, which escrowed {owed}"
                                ));
                            }
                        }
                    }
                    change => wrong.push(format!("cancelled order {id} as {change:?}")),
                },
                None if f.missing.contains(&id) => {}
                None => wrong.push(format!("cancelled order {id} without writing it")),
            }
        }
        Called::SwapIn(ref c, out) => {
            if let Some(out) = out {
                if out < c.minAmountOut {
                    wrong.push(format!(
                        "paid out {out} below its minimum {}",
                        c.minAmountOut
                    ));
                }
                swapped(f, call, c.tokenIn, c.amountIn, c.tokenOut, out, &mut wrong);
            }
        }
        Called::SwapOut(ref c, amount_in) => {
            if let Some(amount_in) = amount_in {
                if amount_in > c.maxAmountIn {
                    wrong.push(format!(
                        "took {amount_in} above its maximum {}",
                        c.maxAmountIn
                    ));
                }
                swapped(
                    f,
                    call,
                    c.tokenIn,
                    amount_in,
                    c.tokenOut,
                    c.amountOut,
                    &mut wrong,
                );
            }
        }
    }
    Some(if wrong.is_empty() {
        Verdict::Holds
    } else {
        Verdict::Broken(wrong.join("; "))
    })
}

/// Judges that a swap took exactly `amount_in` of `token_in` from its caller and paid it exactly
/// `amount_out` of `token_out`. What it took from the caller's internal balance is judged only
/// when no order of the caller filled, which credits it.
fn swapped(
    f: &Flows,
    call: &DexCall,
    token_in: Address,
    amount_in: u128,
    token_out: Address,
    amount_out: u128,
    wrong: &mut Vec<String>,
) {
    let amount = U256::from(amount_out);
    if !tip20::pays(
        &call.logs,
        STABLECOIN_DEX_ADDRESS,
        call.caller,
        token_out,
        amount,
    ) {
        wrong.push(format!("did not pay {amount_out} of {token_out}"));
    }
    let filled = call.events.iter().any(|event| match event {
        Event::OrderFilled(e) => e.maker == call.caller,
        Event::OrderFlipped(e) => e.maker == call.caller,
        _ => false,
    });
    if filled {
        return;
    }
    if let Some(paid) = paid(f, call, token_in)
        && paid != U512::from(amount_in)
    {
        wrong.push(format!("took {paid} of {token_in}, not {amount_in}"));
    }
}

/// What `call`'s caller paid the DEX in `token`: its transfers to it plus what its internal
/// balance fell by, `None` unless the call is the step's only one into the DEX.
fn paid(f: &Flows, call: &DexCall, token: Address) -> Option<U512> {
    if !call.alone {
        return None;
    }
    let transferred: U512 = call
        .logs
        .iter()
        .filter(|log| log.address == token)
        .filter_map(|log| tip20::transfer(&log.data))
        .filter(|t| (t.from, t.to) == (call.caller, STABLECOIN_DEX_ADDRESS))
        .map(|t| U512::from(t.amount))
        .sum();
    let debited = f
        .internal
        .get(&(call.caller, token))
        .map_or(U512::ZERO, |balance| {
            U512::from(balance.before).saturating_sub(U512::from(balance.after))
        });
    Some(transferred + debited)
}

fn broken(why: String) -> Option<Verdict> {
    Some(Verdict::Broken(why))
}
