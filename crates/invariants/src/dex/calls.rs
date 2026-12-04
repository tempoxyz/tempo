//! The committed calls into the DEX that place, cancel or swap, paired with the events each
//! emitted and the tokens it moved: an order a call places or cancels is the one it names, and
//! escrows or refunds exactly its escrow, and a swap stays within its limits and moves exactly its
//! amounts.

use std::fmt;

use alloy_primitives::{Address, Log, U256, U512};
use alloy_sol_types::{SolCall, SolEventInterface};
use invariants_core::{CallKind, Frame};
use tempo_primitives::is_tip20_prefix;

use super::{Flows, IStablecoinDEX, STABLECOIN_DEX_ADDRESS};
use crate::{Verdict, storage::Diff, tip20};

use IStablecoinDEX::{
    IStablecoinDEXEvents, cancelCall, cancelStaleOrderCall, placeCall, placeFlipCall,
    swapExactAmountInCall, swapExactAmountOutCall, withdrawCall,
};

/// A committed call into the DEX that places, cancels, swaps or withdraws, with what it emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexCall {
    /// Who called.
    pub caller: Address,
    /// What it called, with what it returned.
    pub called: Called,
    /// The DEX events it emitted, in order.
    pub events: Vec<IStablecoinDEXEvents>,
    /// The logs it and the calls it made emitted, in order.
    pub logs: Vec<Log>,
    /// Whether it is the step's only committed call into the DEX that may write, so the orders and
    /// internal balances the step changed are its own.
    pub alone: bool,
}

/// A call that places, cancels, swaps or withdraws, with what it returned, `None` when that does not decode.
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
    SwapIn(swapExactAmountInCall, Option<u128>),
    /// With the amount in it returned.
    SwapOut(swapExactAmountOutCall, Option<u128>),
    /// A `withdraw` of `amount` of `token`.
    Withdraw { token: Address, amount: u128 },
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
            Called::Withdraw { .. } => "withdraw",
        };
        write!(f, "{} called {function}", self.caller)
    }
}

/// The committed calls into the DEX in `diff` that place, cancel, swap or withdraw, in order, `None` when
/// calls were not traced.
pub(super) fn read(diff: &Diff) -> Option<Vec<DexCall>> {
    diff.calls.as_ref()?;
    let committed: Vec<&Frame> = diff
        .calls_to(STABLECOIN_DEX_ADDRESS)
        .filter(|frame| frame.committed)
        .collect();
    let alone = committed
        .iter()
        .filter(|frame| frame.kind != CallKind::StaticCall)
        .count()
        == 1;
    Some(
        committed
            .into_iter()
            .filter_map(|frame| call(diff, frame, alone))
            .collect(),
    )
}

/// What TIP-20 transfers outside the DEX's calls paid it, `None` when calls were not traced.
pub(super) fn direct_transfers(diff: &Diff) -> Option<U512> {
    diff.calls.as_ref()?;
    let mut paid = U512::ZERO;
    for (i, log) in diff.logs.iter().enumerate() {
        if !is_tip20_prefix(log.address) {
            continue;
        }
        let Some(t) = tip20::transfer(&log.data) else {
            continue;
        };
        if t.to == STABLECOIN_DEX_ADDRESS
            && t.from != STABLECOIN_DEX_ADDRESS
            && !diff
                .calls_to(STABLECOIN_DEX_ADDRESS)
                .any(|frame| frame.committed && frame.logs.contains(&i))
        {
            paid += U512::from(t.amount);
        }
    }
    Some(paid)
}

fn call(diff: &Diff, frame: &Frame, alone: bool) -> Option<DexCall> {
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
        withdrawCall::SELECTOR => {
            let c: withdrawCall = frame.decode()?;
            Called::Withdraw {
                token: c.token,
                amount: c.amount,
            }
        }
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
        .filter_map(|log| IStablecoinDEXEvents::decode_raw_log(log.topics(), &log.data.data).ok())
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
/// its amounts. The orders it wrote and what it moved through internal balances are judged only
/// when the call is the step's only one into the DEX other than a static call.
pub(super) fn judge(f: &Flows, call: &DexCall) -> Option<Verdict> {
    let caller = call.caller;
    let mut wrong = Vec::new();
    let swap = match call.called {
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
                [IStablecoinDEXEvents::OrderPlaced(e)]
                | [
                    IStablecoinDEXEvents::PairCreated(_),
                    IStablecoinDEXEvents::OrderPlaced(e),
                ] => e,
                events => return Some(Verdict::Broken(format!("emitted {events:?}"))),
            };
            let order_id = placed.orderId;
            let asked = (
                caller,
                amount,
                is_bid,
                tick,
                flip_tick.is_some(),
                flip_tick.unwrap_or(0),
            );
            if (
                placed.maker,
                placed.amount,
                placed.isBid,
                placed.tick,
                placed.isFlipOrder,
                placed.flipTick,
            ) != asked
                || placed.token != token
                || id != Some(order_id)
            {
                wrong.push(format!("returned {id:?}, emitted {placed:?}"));
            }
            match f.orders.get(&order_id).map(|c| (c.before, c.after)) {
                _ if !call.alone => {}
                Some((None, Some(order))) => {
                    if (
                        order.maker,
                        order.amount,
                        order.is_bid,
                        order.tick,
                        order.is_flip,
                        order.flip_tick,
                    ) != asked
                        || order.remaining != amount
                        || f.books
                            .get(&order.book_key)
                            .is_some_and(|b| b.base != token)
                    {
                        wrong.push(format!("stored order {order_id} as {order:?}"));
                    }
                    if let Some((escrowed, owed)) = f.escrow(&order) {
                        let (sent, elsewhere) = paid(call, caller, escrowed);
                        let (before, after) = internal(f, caller, escrowed);
                        if sent + before != U512::from(owed) + after || !elsewhere.is_zero() {
                            wrong.push(format!(
                                "took {sent} of {escrowed}, sent {elsewhere} elsewhere and moved its internal balance from {before} to {after} for order {order_id}, which escrows {owed}"
                            ));
                        }
                    }
                }
                None if f.missing.contains(&order_id) => {}
                None => wrong.push(format!("placed order {order_id} without writing it")),
                Some(change) => wrong.push(format!("placed order {order_id} over {change:?}")),
            }
            None
        }
        Called::Cancel { id, stale } => {
            if !matches!(call.events.as_slice(), [IStablecoinDEXEvents::OrderCancelled(e)] if e.orderId == id)
            {
                wrong.push(format!("emitted {:?}", call.events));
            }
            match f.orders.get(&id).map(|c| (c.before, c.after)) {
                _ if !call.alone => {}
                Some((Some(order), None)) => {
                    if !stale && order.maker != caller {
                        wrong.push(format!("cancelled order {id} of {}", order.maker));
                    }
                    if let Some((token, owed)) = f.escrow(&order) {
                        let refunded = f
                            .internal
                            .get(&(order.maker, token))
                            .map_or(0, |b| b.after.saturating_sub(b.before));
                        if U256::from(refunded) != owed {
                            wrong.push(format!(
                                "refunded {refunded} of {token} for order {id}, which escrowed {owed}"
                            ));
                        }
                    }
                }
                None if f.missing.contains(&id) => {}
                None => wrong.push(format!("cancelled order {id} without writing it")),
                Some(change) => wrong.push(format!("cancelled order {id} as {change:?}")),
            }
            None
        }
        Called::SwapIn(ref c, out) => {
            let Some(out) = out else {
                return Some(Verdict::Broken("returned no amount out".into()));
            };
            if out < c.minAmountOut {
                wrong.push(format!(
                    "paid out {out} below its minimum {}",
                    c.minAmountOut
                ));
            }
            Some((c.tokenIn, c.amountIn, c.tokenOut, out))
        }
        Called::SwapOut(ref c, amount_in) => {
            let Some(amount_in) = amount_in else {
                return Some(Verdict::Broken("returned no amount in".into()));
            };
            if amount_in > c.maxAmountIn {
                wrong.push(format!(
                    "took {amount_in} above its maximum {}",
                    c.maxAmountIn
                ));
            }
            Some((c.tokenIn, amount_in, c.tokenOut, c.amountOut))
        }
        Called::Withdraw { token, amount } => {
            let amount = U512::from(amount);
            let sent = spent(call, STABLECOIN_DEX_ADDRESS, token);
            let received = U512::from(tip20::received(
                &call.logs,
                STABLECOIN_DEX_ADDRESS,
                caller,
                token,
            ));
            let (before, after) = internal(f, caller, token);
            if sent != amount || received != amount || call.alone && before != after + amount {
                wrong.push(format!(
                    "withdrew {amount} of {token}, sending {sent}, {received} to the caller, and moved its internal balance from {before} to {after}"
                ));
            }
            None
        }
    };
    if let Some((token_in, amount_in, token_out, amount_out)) = swap {
        // Internal balances are the swap's own only when it is alone, and a fill of the caller's
        // own order credits them too.
        let own = call.alone
            && !call.events.iter().any(|event| match event {
                IStablecoinDEXEvents::OrderFilled(e) => e.maker == caller,
                IStablecoinDEXEvents::OrderFlipped(e) => e.maker == caller,
                _ => false,
            });
        let internal = |token| {
            if own {
                internal(f, caller, token)
            } else {
                (U512::ZERO, U512::ZERO)
            }
        };
        // Net of anything moved back the other way.
        let (sent, elsewhere) = paid(call, caller, token_in);
        let returned = U512::from(tip20::received(
            &call.logs,
            STABLECOIN_DEX_ADDRESS,
            caller,
            token_in,
        ));
        let (before, after) = internal(token_in);
        let charged = U512::from(amount_in) + returned;
        if sent > charged || !elsewhere.is_zero() || own && sent + before != charged + after {
            wrong.push(format!(
                "took {sent} of {token_in}, sent {elsewhere} elsewhere and moved its internal balance from {before} to {after}, not {amount_in}"
            ));
        }
        let received = U512::from(tip20::received(
            &call.logs,
            STABLECOIN_DEX_ADDRESS,
            caller,
            token_out,
        ));
        // Anything the taker sent on, to the DEX or anyone else, it did not keep.
        let clawed = spent(call, caller, token_out);
        let (before, after) = internal(token_out);
        if received + after != U512::from(amount_out) + before + clawed {
            wrong.push(format!(
                "paid {received} of {token_out} and moved its internal balance from {before} to {after}, not {amount_out}"
            ));
        }
    }
    Some(if wrong.is_empty() {
        Verdict::Holds
    } else {
        Verdict::Broken(wrong.join("; "))
    })
}

/// What `from` transferred `to` in `token` during `call`.
fn moved(call: &DexCall, from: Address, to: Address, token: Address) -> U512 {
    transfers(call, token)
        .filter(|t| (t.from, t.to) == (from, to))
        .map(|t| U512::from(t.amount))
        .sum()
}

/// What `from` transferred the DEX and anyone else in `token` during `call`.
fn paid(call: &DexCall, from: Address, token: Address) -> (U512, U512) {
    let sent = moved(call, from, STABLECOIN_DEX_ADDRESS, token);
    (sent, spent(call, from, token) - sent)
}

/// What `from` transferred anyone in `token` during `call`.
fn spent(call: &DexCall, from: Address, token: Address) -> U512 {
    transfers(call, token)
        .filter(|t| t.from == from)
        .map(|t| U512::from(t.amount))
        .sum()
}

fn transfers(call: &DexCall, token: Address) -> impl Iterator<Item = tip20::Transfer> + '_ {
    call.logs
        .iter()
        .filter(move |log| log.address == token)
        .filter_map(|log| tip20::transfer(&log.data))
}

/// `holder`'s internal balance of `token` before and after the step, zero when the step did not
/// change it.
fn internal(f: &Flows, holder: Address, token: Address) -> (U512, U512) {
    f.internal
        .get(&(holder, token))
        .map_or((U512::ZERO, U512::ZERO), |b| {
            (U512::from(b.before), U512::from(b.after))
        })
}
