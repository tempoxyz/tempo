//! The stablecoin DEX invariants.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U512};
use invariants_core::{check, ensure};
use tempo_precompiles::stablecoin_dex::Order;

use super::{
    Books, Escrow, Flows,
    IStablecoinDEX::IStablecoinDEXEvents,
    Level, OrderPlaced,
    calls::{self, Called, DexCall},
};
use crate::{Check, Checked, Ran, Step, StepChecked, TempoHardfork, Verdict, storage::Change};

/// The DEX's views answer. Counted by runners that read the model, not judged by a check here.
pub const VIEW: &str = "TEMPO-DEX-VIEW";
pub const DEX_CUSTODY: &str = "TEMPO-DEX-CUSTODY";
pub const CUSTODY_STEP: &str = "TEMPO-DEX-CUSTODY-STEP";
pub const DUST: &str = "TEMPO-DEX-DUST";
pub const ORDER_ID: &str = "TEMPO-DEX-ORDER-ID";
pub const ORDER_RECORD: &str = "TEMPO-DEX-ORDER-RECORD";
pub const LEVEL_LIQUIDITY: &str = "TEMPO-DEX-LEVEL-LIQUIDITY";
pub const ORDER_LINKS: &str = "TEMPO-DEX-ORDER-LINKS";
pub const LEVEL_ENDS: &str = "TEMPO-DEX-LEVEL-ENDS";
pub const BITMAP: &str = "TEMPO-DEX-BITMAP";
pub const BEST_TICK: &str = "TEMPO-DEX-BEST-TICK";
pub const FLIP_TICK: &str = "TEMPO-DEX-FLIP-TICK";
pub const FLIP_TICK_STRICT: &str = "TEMPO-DEX-FLIP-TICK-STRICT";
pub const CALL: &str = "TEMPO-DEX-CALL";
pub const SWAP_PLACES: &str = "TEMPO-DEX-SWAP-PLACES";

pub const CHECKS: &[Check<Books>] = &[check! {
    id: DEX_CUSTODY,
    doc: "The DEX holds, of each token, at least its users' internal balances of it plus its live orders' escrow in it.",
    covers: ["TEMPO-DEX10"],
    over: |books: &Books| books.holdings.keys(),
    judge: |b, token| {
        let token = **token;
        let held = b.holdings[&token];
        let (internal, escrowed) = b.owed(token);
        let orders: Vec<&Escrow> = b.escrow.iter().filter(|e| e.token == token).collect();
        let owed = internal + escrowed;
        ensure!(
            owed <= held,
            "holds {held}, owes {owed} (internal balances {internal}, escrow of {} live orders {escrowed}); short {}",
            orders.len(),
            owed - held
        )
    },
}];

/// What a step changed of the DEX's books, judged over the changes and the books around them.
pub const FLOW_CHECKS: &[Check<Flows>] = &[
    // A token that leaves it must leave a user's internal balance or a live order's escrow. More
    // can come in than it comes to owe, such as a plain transfer to it.
    check! {
        id: CUSTODY_STEP,
        doc: "The DEX's holdings of each token never fall by more than what it owes in it.",
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.tokens(),
        judge: |f, token| {
            let owed = f.owed(*token)?;
            let held = f.held.get(token).copied().unwrap_or_default();
            ensure!(
                U512::from(held.after) + owed.before >= U512::from(held.before) + owed.after,
                "token {token} held {} -> {}, owed {} -> {}",
                held.before,
                held.after,
                owed.before,
                owed.after
            )
        },
    },
    // Fills round in the DEX's favour, by at most one unit an order and one a book swapped
    // through; placing, cancelling and withdrawing move exactly what they owe.
    check! {
        id: DUST,
        doc: "A step raises what the DEX holds beyond what it owes, over all its tokens, by at most one unit per order it fills plus one per book each call fills them in, plus what transfers outside its calls paid it.",
        covers: ["TEMPO-DEX8"],
        since: TempoHardfork::T1A,
        judge: |f: &Flows| {
            let direct_transfers = f.direct_transfers?;
            // A fill's book is its order's base token, from the order's record or, for one placed and
            // fully filled within the step, its `OrderPlaced`; a fill with neither is its own book.
            let calls = f.calls.as_ref()?;
            let placed: BTreeMap<u128, Address> =
                orders_placed(calls).map(|e| (e.orderId, e.token)).collect();
            let (mut fills, mut hops) = (0, 0);
            for call in calls {
                let mut books = BTreeSet::new();
                for event in &call.events {
                    if let IStablecoinDEXEvents::OrderFilled(e) = event {
                        fills += 1;
                        let recorded = f
                            .orders
                            .get(&e.orderId)
                            .and_then(|o| o.before.as_ref().or(o.after.as_ref()))
                            .and_then(|o| f.books.get(&o.book_key))
                            .map(|b| b.base)
                            .filter(|base| !base.is_zero());
                        match recorded.or_else(|| placed.get(&e.orderId).copied()) {
                            Some(base) => _ = books.insert(base),
                            None => hops += 1,
                        }
                    }
                }
                hops += books.len();
            }
            let (mut gained, mut kept) = (U512::ZERO, U512::ZERO);
            for token in f.tokens() {
                let owed = f.owed(token)?;
                if let Some(held) = f.held.get(&token) {
                    gained += U512::from(held.after);
                    kept += U512::from(held.before);
                }
                gained += owed.before;
                kept += owed.after;
            }
            ensure!(
                gained <= kept + direct_transfers + U512::from(fills + hops),
                "dust rose by {}, filling {fills} orders over {hops} books, {direct_transfers} transferred to it directly",
                gained - kept
            )
        },
    },
    check! {
        id: ORDER_ID,
        doc: "The next order ID only grows, and each order a step creates or places takes a distinct ID the step moved it past.",
        covers: ["TEMPO-DEX1"],
        since: TempoHardfork::T1A,
        judge: |f: &Flows| {
            // An order placed and cancelled within the step leaves no record, only its event.
            let placed: Vec<u128> =
                orders_placed(f.calls.iter().flatten()).map(|e| e.orderId).collect();
            let distinct: BTreeSet<u128> = placed.iter().copied().collect();
            if distinct.len() < placed.len() {
                return Some(Verdict::Broken(format!("placed orders {placed:?} reuse an ID")));
            }
            let created: BTreeSet<u128> = f
                .orders
                .iter()
                .filter(|(_, c)| c.before.is_none() && c.after.is_some())
                .map(|(&id, _)| id)
                .chain(distinct)
                .collect();
            let verdict = match f.next_order_id {
                None if created.is_empty() => return None,
                None => Verdict::Broken(format!(
                    "created orders {created:?} with the next order ID unchanged"
                )),
                Some(next) => {
                    // A next order ID of zero hands out 1.
                    let ids = next.before.max(1)..next.after;
                    Verdict::ensure(
                        next.before < next.after && created.iter().all(|id| ids.contains(id)),
                        || {
                            format!(
                                "next order ID {} -> {}, created orders {created:?}",
                                next.before, next.after
                            )
                        },
                    )
                }
            };
            // The counter and the creations read prove a break alone, but an unread written order
            // may be a creation, so only a pass needs every one read.
            (f.missing.is_empty() || matches!(verdict, Verdict::Broken(_))).then_some(verdict)
        },
    },
    check! {
        id: ORDER_RECORD,
        doc: "Every order record a step writes or links to decodes as a legacy, V1 or V2 order, or as none.",
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.orders.keys().chain(flows.undecodable.keys()),
        judge: |f, id| {
            Some(f.undecodable.get(*id).map_or(Verdict::Holds, |why| Verdict::Broken(why.clone())))
        },
    },
    check! {
        id: LEVEL_LIQUIDITY,
        doc: "Before T12, a level's total liquidity moves by exactly the remaining amounts of the orders entering, leaving or filling at it.",
        covers: ["TEMPO-DEX11"],
        since: TempoHardfork::T1A,
        until: TempoHardfork::T12,
        over: |flows: &Flows| flows.totals(),
        judge: |f, level| {
            if !f.missing.is_empty() {
                return None;
            }
            let book = f.books.get(&level.book)?;
            let Change { before, after } = *book.totals.get(&(level.is_bid, level.tick))?;
            let remaining = |side: fn(&Change<Option<Order>>) -> Option<Order>| -> U512 {
                f.orders
                    .values()
                    .filter_map(side)
                    .filter(|order| Level::of(order) == *level)
                    .map(|order| U512::from(order.remaining))
                    .sum()
            };
            let (left, entered) = (remaining(|c| c.before), remaining(|c| c.after));
            if before == after && left.is_zero() && entered.is_zero() {
                return None;
            }
            ensure!(
                U512::from(after) + left == U512::from(before) + entered,
                "total liquidity {before} -> {after}, while orders with {left} remaining left or filled and orders with {entered} remaining entered"
            )
        },
    },
    check! {
        id: ORDER_LINKS,
        doc: "A live order rests at a level with orders, links to live orders of its level that link back to it, and has no previous order exactly when it heads its level and no next one exactly when it ends it.",
        covers: ["TEMPO-DEX14"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.orders.keys().chain(flows.linked.keys()),
        judge: |f, id| {
            let (id, order) = (**id, f.after(**id)?);
            let at = Level::of(order);
            let written = |id: u128| f.orders.contains_key(&id);
            let mut wrong = Vec::new();
            // A link between two orders the step left as they were keeps holding.
            let mut link = |name: &str, linked: u128, back: fn(&Order) -> u128| {
                if linked == 0 || f.unread(linked) || !(written(id) || written(linked)) {
                    return;
                }
                match f.after(linked) {
                    Some(other) if Level::of(other) == at && back(other) == id => {}
                    Some(other) => wrong.push(format!(
                        "its {name} order {linked} at {} links back to {}",
                        Level::of(other),
                        back(other)
                    )),
                    None => wrong.push(format!("its {name} order {linked} is not live")),
                }
            };
            link("previous", order.prev, |o| o.next);
            link("next", order.next, |o| o.prev);
            if let Some(level) = f.level(&at) {
                let ends = level.after;
                if ends.head == 0 {
                    wrong.push(format!("it rests at {at}, which has no orders"));
                } else if (order.prev == 0) != (ends.head == id) {
                    wrong.push(format!("its previous order is {} at a level headed by {}", order.prev, ends.head));
                }
                if (order.next == 0) != (ends.tail == id) {
                    wrong.push(format!("its next order is {} at a level ended by {}", order.next, ends.tail));
                }
            }
            ensure!(wrong.is_empty(), "{}", wrong.join("; "))
        },
    },
    check! {
        id: LEVEL_ENDS,
        doc: "A level has a head exactly when it has a tail, and they are live orders of the level with no previous and no next order.",
        covers: ["TEMPO-DEX11", "TEMPO-DEX14", "TEMPO-DEX16"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.levels(),
        judge: |f, level| {
            let ends = f.level(level)?.after;
            if f.unread(ends.head) || f.unread(ends.tail) {
                return None;
            }
            let end = |id: u128, link: fn(&Order) -> u128| {
                f.after(id).is_some_and(|o| Level::of(o) == *level && link(o) == 0)
            };
            ensure!(
                (ends.head == 0 && ends.tail == 0)
                    || (end(ends.head, |o| o.prev) && end(ends.tail, |o| o.next)),
                "head {} and tail {}",
                ends.head,
                ends.tail
            )
        },
    },
    check! {
        id: BITMAP,
        doc: "A level's bit in its side's bitmap is set exactly when the level has orders.",
        covers: ["TEMPO-DEX15"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.levels(),
        judge: |f, level| {
            let (book, ends) = (f.books.get(&level.book)?, f.level(level)?.after);
            let marked = book.marks(level.is_bid, level.tick)?;
            ensure!(
                marked == (ends.head != 0 || ends.tail != 0),
                "bit {} with head {} and tail {}",
                u8::from(marked),
                ends.head,
                ends.tail
            )
        },
    },
    check! {
        id: BEST_TICK,
        doc: "A pair's best bid is the highest tick its bid bitmap marks, `i16::MIN` if none, and its best ask the lowest its ask bitmap marks, `i16::MAX` if none.",
        covers: ["TEMPO-DEX12", "TEMPO-DEX13"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.books.keys(),
        judge: |f, key| {
            let book = &f.books[*key];
            if book.base.is_zero() {
                return None;
            }
            let best = (
                book.marked_best(true)?.unwrap_or(i16::MIN),
                book.marked_best(false)?.unwrap_or(i16::MAX),
            );
            let ticks = (book.best_bid_tick?, book.best_ask_tick?);
            ensure!(
                ticks == best,
                "best bid {} and ask {}, while the bitmaps mark {} and {}",
                ticks.0,
                ticks.1,
                best.0,
                best.1
            )
        },
    },
    check! {
        id: FLIP_TICK,
        doc: "A flip order flips at or beyond its tick: a bid at or above it, an ask at or below it.",
        covers: ["TEMPO-DEX17"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.orders.keys(),
        judge: |f, id| {
            let order = f.orders[*id].after.filter(|order| order.is_flip)?;
            let (tick, flip_tick) = (order.tick, order.flip_tick);
            ensure!(
                if order.is_bid { flip_tick >= tick } else { flip_tick <= tick },
                "{} at tick {tick} flips at {flip_tick}",
                if order.is_bid { "bid" } else { "ask" }
            )
        },
    },
    check! {
        id: FLIP_TICK_STRICT,
        doc: "Before T5, a flip order never flips at its own tick.",
        covers: ["TEMPO-DEX17"],
        since: TempoHardfork::T1A,
        until: TempoHardfork::T5,
        over: |flows: &Flows| flows.orders.keys(),
        judge: |f, id| {
            let order = f.orders[*id].after.filter(|order| order.is_flip)?;
            ensure!(order.flip_tick != order.tick, "flips at its tick {}", order.tick)
        },
    },
    check! {
        id: CALL,
        doc: "Each committed `place` and `placeFlip` emits its `OrderPlaced` and stores the order it asked for, escrowing exactly its escrow; each `cancel` and `cancelStaleOrder` emits its `OrderCancelled`, deletes the order, the caller's own for `cancel`, and refunds its escrow to its maker; each swap stays within its `minAmountOut` or `maxAmountIn`, takes exactly its amount in and pays exactly its amount out; and each `withdraw` pays exactly its amount to the caller out of its internal balance. The order a call wrote and what it moved through internal balances are judged only when it is the step's only non-static call into the DEX.",
        covers: ["TEMPO-DEX2", "TEMPO-DEX3", "TEMPO-DEX4", "TEMPO-DEX5", "TEMPO-DEX6", "TEMPO-DEX19"],
        since: TempoHardfork::T1A,
        over: |flows: &Flows| flows.calls.iter().flatten(),
        judge: |f, call| Some(calls::judge(f, call)),
    },
    check! {
        id: SWAP_PLACES,
        doc: "From T5, a swap never emits `OrderPlaced`, nor moves the next order ID when it is the step's only DEX call: a flip order it fills flips in place under its ID.",
        tip: "TIP-1056",
        since: TempoHardfork::T5,
        over: |flows: &Flows| flows.calls.iter().flatten(),
        judge: |f, call| {
            if !matches!(call.called, Called::SwapIn(..) | Called::SwapOut(..)) {
                return None;
            }
            let placed = call
                .events
                .iter()
                .filter(|event| matches!(event, IStablecoinDEXEvents::OrderPlaced(_)))
                .count();
            let next = f.next_order_id.as_ref().filter(|_| call.alone);
            ensure!(
                placed == 0 && next.is_none(),
                "emitted {placed} `OrderPlaced`, next order ID {next:?}"
            )
        },
    },
];

impl Checked<TempoHardfork> for Books {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// [`FLOW_CHECKS`] judge what a step changed of the books, so they have no step checks.
impl StepChecked<Ran, TempoHardfork> for Books {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = &[];
}

/// The `OrderPlaced` events of `calls`, in order.
fn orders_placed<'a>(
    calls: impl IntoIterator<Item = &'a DexCall>,
) -> impl Iterator<Item = &'a OrderPlaced> {
    calls
        .into_iter()
        .flat_map(|call| &call.events)
        .filter_map(|event| match event {
            IStablecoinDEXEvents::OrderPlaced(e) => Some(e),
            _ => None,
        })
}
