//! The stablecoin DEX's custody: the TIP-20 balances it holds against what
//! it owes, its users' internal balances and its live orders' escrow.
//!
//! The DEX is a protected custody address (no privileged burn can take from
//! it). An order's escrow is what cancelling it refunds: an ask's remaining
//! base, a bid's remaining base priced at its tick and rounded up (the DEX
//! refunds a cancelled bid exactly that, "the exact escrowed amount").
//! Settlement rounds against the taker, so the holdings cover every claim.
//! Users and orders need not all be known: claims are summed over the
//! observed subset, which only makes the check weaker.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};

use tempo_contracts::precompiles::ITIP20;

use crate::{
    Batch, Observe, ObserveError, Views,
    model::{Reader, Scope},
    view,
};

pub use tempo_contracts::precompiles::{
    IStablecoinDEX::{self, OrderCancelled, OrderFilled, OrderFlipped, OrderPlaced},
    PRICE_SCALE, STABLECOIN_DEX_ADDRESS,
};

mod calls;
mod checks;
mod flows;
pub mod stale;

pub use calls::{Called, DexCall};
pub use checks::{
    BEST_TICK, BITMAP, CALL, CHECKS, CUSTODY_STEP, DEX_CUSTODY, DUST, FLIP_TICK, FLIP_TICK_STRICT,
    FLOW_CHECKS, LEVEL_ENDS, LEVEL_LIQUIDITY, ORDER_ID, ORDER_LINKS, ORDER_RECORD, SWAP_PLACES,
    VIEW,
};
pub use flows::{Book, Flows, Level};
pub use stale::{STALE_CANCEL, STALE_CANCEL_PAYOUT, Stale};

/// How many of the newest orders the books are read over.
const MAX_ORDERS: u128 = 256;

/// Checks the DEX's books, over its newest orders, when the scope selects them and, after a step,
/// what it changed of them and cancelling its stale orders.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let dex = STABLECOIN_DEX_ADDRESS;
    if !(scope.selected)(&dex) {
        return;
    }
    // Order IDs start at 1.
    let next = view(reader.after(), dex, IStablecoinDEX::nextOrderIdCall {}).unwrap_or(0);
    let orders: Vec<u128> = (next.saturating_sub(MAX_ORDERS).max(1)..next).collect();
    let at = At {
        dex,
        tokens: scope.tokens,
        users: scope.holders,
        orders: &orders,
    };
    reader.check::<Books>(at, dex, VIEW);
    if let Some(diff) = scope.diff {
        // After a step only, so a broken cancel never reads as a broken pre-state, and over orders
        // only, so an empty probe never counts as an answered view.
        if !orders.is_empty() {
            reader.probe::<Stale>(at, dex, VIEW);
        }
        // A step that fills a ghost order left from before T1A cannot balance, so skip it.
        let flows = Flows::read(reader, diff);
        if !flows.ghost_fill() {
            reader.run(FLOW_CHECKS, &flows);
        }
    }
}

/// One live order and the escrow it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escrow {
    pub order: u128,
    pub token: Address,
    pub amount: U256,
}

impl Escrow {
    /// `remaining` base at `tick`, in quote, rounded up (the DEX's
    /// `base_to_quote(.., Up)`).
    fn bid(remaining: u128, tick: i16) -> U256 {
        let price = U256::from((PRICE_SCALE as i32 + i32::from(tick)).max(0) as u32);
        (U256::from(remaining) * price).div_ceil(U256::from(PRICE_SCALE))
    }
}

/// The DEX's books over the observed tokens, users and orders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Books {
    /// Its own balance of each token.
    pub holdings: BTreeMap<Address, U256>,
    /// Internal balances, keyed `(user, token)`.
    pub internal: BTreeMap<(Address, Address), U256>,
    pub escrow: Vec<Escrow>,
}

impl Books {
    /// What the DEX owes in `token`: its users' internal balances and its live orders' escrow.
    pub fn owed(&self, token: Address) -> (U256, U256) {
        let internal = self
            .internal
            .iter()
            .filter(|((_, t), _)| *t == token)
            .map(|(_, v)| *v)
            .sum();
        let escrowed = self
            .escrow
            .iter()
            .filter(|e| e.token == token)
            .map(|e| e.amount)
            .sum();
        (internal, escrowed)
    }
}

impl Observe for Books {
    type At<'a> = At<'a>;

    /// Reads the DEX at `dex`: its balance of every token in `tokens` and of
    /// every live order's book, the internal balances of `users` in each, and
    /// the orders `orders` that are still live (a deleted one reads as absent).
    fn observe<V: Views>(views: &mut V, at: Self::At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At {
            dex,
            tokens,
            users,
            orders,
        } = at;
        // A deleted order's read reverts, so only the orders that returned are live.
        let mut batch = Batch::default();
        let reads: Vec<_> = orders
            .iter()
            .map(|&id| batch.push(None, dex, &IStablecoinDEX::getOrderCall { orderId: id }))
            .collect();
        let answers = batch.run(views)?;
        let mut live = Vec::new();
        for read in &reads {
            if !answers
                .outcome(read)
                .is_some_and(|outcome| outcome.succeeded())
            {
                continue;
            }
            let order = answers.decode(read)?;
            if !order.maker.is_zero() {
                live.push(order);
            }
        }
        let mut keys: Vec<B256> = live.iter().map(|o| o.bookKey).collect();
        keys.sort();
        keys.dedup();
        let mut batch = Batch::default();
        let reads: Vec<_> = keys
            .iter()
            .map(|&pair_key| {
                batch.push(None, dex, &IStablecoinDEX::booksCall { pairKey: pair_key })
            })
            .collect();
        let answers = batch.run(views)?;
        let mut book = BTreeMap::new();
        for (&key, read) in keys.iter().zip(&reads) {
            book.insert(key, answers.decode(read)?);
        }

        let mut all: Vec<Address> = tokens.to_vec();
        all.extend(book.values().flat_map(|b| [b.base, b.quote]));
        all.sort();
        all.dedup();
        let mut batch = Batch::default();
        let held: Vec<_> = all
            .iter()
            .map(|&token| batch.push(None, token, &ITIP20::balanceOfCall { account: dex }))
            .collect();
        let owed: Vec<_> = users
            .iter()
            .flat_map(|&user| all.iter().map(move |&token| (user, token)))
            .map(|(user, token)| {
                let read = batch.push(None, dex, &IStablecoinDEX::balanceOfCall { user, token });
                ((user, token), read)
            })
            .collect();
        let answers = batch.run(views)?;
        let mut holdings = BTreeMap::new();
        for (&token, read) in all.iter().zip(&held) {
            holdings.insert(token, answers.decode(read)?);
        }
        let mut internal = BTreeMap::new();
        for (key, read) in &owed {
            internal.insert(*key, U256::from(answers.decode(read)?));
        }
        let escrow = live
            .iter()
            .map(|o| {
                let b = &book[&o.bookKey];
                if o.isBid {
                    Escrow {
                        order: o.orderId,
                        token: b.quote,
                        amount: Escrow::bid(o.remaining, o.tick),
                    }
                } else {
                    Escrow {
                        order: o.orderId,
                        token: b.base,
                        amount: U256::from(o.remaining),
                    }
                }
            })
            .collect();
        Ok(Self {
            holdings,
            internal,
            escrow,
        })
    }
}

/// The DEX and the tokens, users and orders to read of it.
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    pub dex: Address,
    pub tokens: &'a [Address],
    pub users: &'a [Address],
    pub orders: &'a [u128],
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{borrow::Cow, cell::RefCell, collections::BTreeSet, convert::Infallible};

    use alloy_primitives::address;
    use invariants_core::{Call, Effects, FnViews, Outcome, Probe, SlotChange};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_precompiles::{
        error::Result as StorageResult,
        stablecoin_dex::{
            Order, StablecoinDEX,
            orderbook::{TickLevelLinks, compute_book_key},
            slots,
        },
        storage::{
            LayoutCtx, Slot, Storable, StorageCtx, StorageKey, StorageOps,
            hashmap::HashMapStorageProvider, slot_keys,
        },
        tip20::TIP20Token,
    };
    use tempo_primitives::TempoAddressExt;

    use crate::{
        Check, Checked, Ran, StepChecked, TempoHardfork,
        configurable_account::LeafChange,
        storage::{Change, Diff},
    };

    type NoViews = FnViews<fn(&[Call]) -> Result<Vec<Option<Outcome>>, Infallible>>;
    type State = BTreeMap<(Address, U256), U256>;

    const BASE: Address = address!("0x20C0000000000000000000000000000000000001");
    const MAKER: Address = Address::repeat_byte(0x11);
    const AMOUNT: u128 = 100_000_000;

    /// One contract's storage in a [`State`], zero where unset.
    struct Account<'a>(&'a mut State, Address);

    impl StorageOps for Account<'_> {
        fn store(&mut self, slot: U256, value: U256) -> StorageResult<()> {
            self.0.insert((self.1, slot), value);
            Ok(())
        }

        fn load(&self, slot: U256) -> StorageResult<U256> {
            Ok(self.0.get(&(self.1, slot)).copied().unwrap_or_default())
        }
    }

    /// A state after a step, lacking at most one slot.
    struct After {
        state: State,
        lacks: Option<(Address, U256)>,
        views: NoViews,
    }

    impl Reader for After {
        type Views = NoViews;

        fn spec(&self) -> TempoHardfork {
            TempoHardfork::latest()
        }

        fn is_precompile(&self, address: &Address) -> bool {
            address.is_precompile(self.spec())
        }

        fn after(&mut self) -> &mut NoViews {
            &mut self.views
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
        }

        fn sload(&self, address: Address, slot: U256) -> Option<U256> {
            (self.lacks != Some((address, slot))).then(|| {
                self.state
                    .get(&(address, slot))
                    .copied()
                    .unwrap_or_default()
            })
        }

        fn leaf(&mut self, _: Address) -> Option<LeafChange> {
            None
        }

        fn run<C>(&mut self, _: &[Check<C>], _: &C) {}

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Probe + Checked<TempoHardfork>,
        {
        }
    }

    fn put<T: Storable>(state: &mut State, slot: &Slot<T>, value: T) {
        value
            .store(&mut Account(state, slot.address()), slot.slot(), slot.ctx())
            .unwrap();
    }

    /// Stores `order` as a legacy record.
    fn put_order(state: &mut State, order: Order) {
        let slot = order.order_id.mapping_slot(slots::ORDERS);
        let mut dex = Account(state, STABLECOIN_DEX_ADDRESS);
        // A struct's store asks the hardfork whether to keep its slots' unowned bits.
        StorageCtx::enter(&mut HashMapStorageProvider::new(1), || {
            order.store(&mut dex, slot, LayoutCtx::FULL)
        })
        .unwrap();
    }

    fn key() -> B256 {
        compute_book_key(BASE, PATH_USD_ADDRESS)
    }

    /// Ask `id` of `count` asks queued at tick 10 of the pair of [`BASE`] and pathUSD.
    fn ask(id: u128, count: u128) -> Order {
        let mut order = Order::new_ask(id, MAKER, key(), AMOUNT, 10);
        order.set_prev(id - 1);
        order.set_next(if id < count { id + 1 } else { 0 });
        order
    }

    /// `count` asks queued at tick 10 of the pair of [`BASE`] and pathUSD, and the DEX holding
    /// their escrow.
    fn put_asks(state: &mut State, count: u128) {
        let dex = StablecoinDEX::new();
        let book = &dex.books[key()];
        put(state, &book.base, BASE);
        put(state, &book.quote, PATH_USD_ADDRESS);
        put(state, &book.best_bid_tick, i16::MIN);
        put(state, &book.best_ask_tick, 10);
        put(state, &book.ask_bitmap[0], U256::ONE << 10);
        let level = book.tick_level_handler(10, false);
        put(state, &level.links.head, 1);
        put(state, &level.links.tail, count);
        put(state, &level.total_liquidity, count * AMOUNT);
        for id in 1..=count {
            put_order(state, ask(id, count));
        }
        put(state, &dex.next_order_id, count + 1);
        let held = &TIP20Token::from_address_unchecked(BASE).balances[STABLECOIN_DEX_ADDRESS];
        put(state, held, U256::from(count * AMOUNT));
    }

    /// Sets the first word of order 3's record to `word`.
    fn put_third_order_word(state: &mut State, word: U256) {
        state.insert(
            (STABLECOIN_DEX_ADDRESS, 3u128.mapping_slot(slots::ORDERS)),
            word,
        );
    }

    /// The state after `step` runs on the state `pre` sets, and the step's diff.
    fn step(pre: impl FnOnce(&mut State), step: impl FnOnce(&mut State)) -> (After, Diff) {
        let keys = RefCell::default();
        let (before, after) = slot_keys::record(&keys, || {
            let mut before = State::new();
            pre(&mut before);
            let mut after = before.clone();
            step(&mut after);
            (before, after)
        });
        let slots: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
        let word = |state: &State, at| state.get(at).copied().unwrap_or_default();
        let changes = slots
            .iter()
            .filter(|at| word(&before, at) != word(&after, at))
            .map(|at @ &(address, slot)| SlotChange {
                address,
                slot,
                before: word(&before, at),
                after: word(&after, at),
            })
            .collect();
        let effects = Effects {
            changes,
            logs: Vec::new(),
            calls: None,
            ran: Ran::PostBlock,
        };
        let diff = Diff::new(effects, &keys.borrow(), |_| true);
        let views: NoViews = FnViews {
            call: |_| unreachable!("flows read storage, not views"),
            partial: false,
        };
        let after = After {
            state: after,
            lacks: None,
            views,
        };
        (after, diff)
    }

    /// The flow checks `flows` breaks, at every hardfork.
    fn fired(flows: &Flows) -> Vec<Cow<'static, str>> {
        let mut report = crate::Report::default();
        report.run(FLOW_CHECKS, flows, None::<&TempoHardfork>);
        report.violations.into_iter().map(|v| v.id).collect()
    }

    #[test]
    fn flows_read_what_a_step_wrote_and_the_orders_it_links_to() {
        let (after, diff) = step(|state| put_asks(state, 1), |state| put_asks(state, 2));
        let flows = Flows::read(&after, &diff);
        assert_eq!(
            flows.orders,
            BTreeMap::from([
                (
                    1,
                    Change {
                        before: Some(ask(1, 1)),
                        after: Some(ask(1, 2))
                    }
                ),
                (
                    2,
                    Change {
                        before: None,
                        after: Some(ask(2, 2))
                    }
                ),
            ])
        );
        assert_eq!(flows.linked, BTreeMap::new());
        assert_eq!(
            flows.next_order_id,
            Some(Change {
                before: 2,
                after: 3
            })
        );
        assert_eq!(
            flows.held,
            BTreeMap::from([(
                BASE,
                Change {
                    before: U256::from(AMOUNT),
                    after: U256::from(2 * AMOUNT)
                }
            )])
        );
        let book = &flows.books[&key()];
        assert_eq!(
            book.levels,
            BTreeMap::from([(
                (false, 10),
                Change {
                    before: TickLevelLinks { head: 1, tail: 1 },
                    after: TickLevelLinks { head: 1, tail: 2 }
                }
            )])
        );
        assert_eq!(
            book.totals,
            BTreeMap::from([(
                (false, 10),
                Change {
                    before: AMOUNT,
                    after: 2 * AMOUNT
                }
            )])
        );
        assert_eq!(
            (book.best_bid_tick, book.best_ask_tick),
            (Some(i16::MIN), Some(10))
        );
        assert_eq!(book.marked_best(false), Some(Some(10)));
        assert_eq!(fired(&flows), [] as [&str; 0]);

        // Filling order 2 alone leaves order 1, which links to it, unwritten.
        let (after, diff) = step(
            |state| put_asks(state, 2),
            |state| {
                let mut filled = ask(2, 2);
                filled.fill(1).unwrap();
                put_order(state, filled);
                let dex = StablecoinDEX::new();
                let level = dex.books[key()].tick_level_handler(10, false);
                put(state, &level.total_liquidity, 2 * AMOUNT - 1);
            },
        );
        let flows = Flows::read(&after, &diff);
        assert_eq!(flows.linked, BTreeMap::from([(1, Some(ask(1, 2)))]));
        assert_eq!(fired(&flows), [] as [&str; 0]);
    }

    #[test]
    fn flows_are_unread_where_the_state_lacks_a_slot_and_an_unknown_record_is_undecodable() {
        let (mut after, diff) = step(|state| put_asks(state, 1), |state| put_asks(state, 2));
        let bitmap = StablecoinDEX::new().books[key()].bid_bitmap[0].slot();
        after.lacks = Some((STABLECOIN_DEX_ADDRESS, bitmap));
        let flows = Flows::read(&after, &diff);
        assert_eq!(flows.books[&key()].marks(true, 0), None);
        assert_eq!(fired(&flows), [] as [&str; 0]);

        // Version 3 in the byte V1 and V2 records keep their version in.
        let unknown = U256::from(3) << 248;
        let (after, diff) = step(
            |state| put_asks(state, 1),
            |state| put_third_order_word(state, unknown),
        );
        let flows = Flows::read(&after, &diff);
        assert_eq!(flows.undecodable.keys().collect::<Vec<_>>(), [&3]);
        assert_eq!(fired(&flows), [ORDER_RECORD]);

        // An unknown record the step clears is undecodable before it.
        let (after, diff) = step(
            |state| {
                put_asks(state, 1);
                put_third_order_word(state, unknown);
            },
            |state| put_third_order_word(state, U256::ZERO),
        );
        let flows = Flows::read(&after, &diff);
        assert_eq!(fired(&flows), [ORDER_RECORD]);
    }

    #[test]
    fn each_flow_check_breaks_on_the_books_it_guards() {
        let key = key();
        let (after, diff) = step(|state| put_asks(state, 1), |state| put_asks(state, 2));
        let flows = Flows::read(&after, &diff);
        let broken = |edit: &dyn Fn(&mut Flows)| {
            let mut flows = flows.clone();
            edit(&mut flows);
            fired(&flows)
        };
        fn second(f: &mut Flows) -> &mut Order {
            f.orders.get_mut(&2).unwrap().after.as_mut().unwrap()
        }
        fn level(f: &mut Flows) -> &mut TickLevelLinks {
            let book = f.books.values_mut().next().unwrap();
            &mut book.levels.get_mut(&(false, 10)).unwrap().after
        }

        assert_eq!(broken(&|f| f.held.clear()), [CUSTODY_STEP]);
        // An order in a book with no pair leaves the token it escrows unknown.
        assert_eq!(
            broken(&|f| {
                f.held.clear();
                f.books.get_mut(&key).unwrap().base = Address::ZERO;
            }),
            [] as [&str; 0]
        );
        assert_eq!(broken(&|f| f.next_order_id = None), [ORDER_ID]);
        // An unread written order may be a creation, so it disarms a pass but not a rollback.
        assert_eq!(broken(&|f| _ = f.missing.insert(1)), [] as [&str; 0]);
        assert_eq!(
            broken(&|f| {
                f.missing.insert(1);
                f.next_order_id = Some(Change {
                    before: 3,
                    after: 2,
                });
            }),
            [ORDER_ID]
        );
        // An order placed and cancelled within the step leaves only its event, and must still take
        // a fresh ID.
        let placing = |ids: &[u128]| {
            let events = ids
                .iter()
                .map(|&id| {
                    IStablecoinDEX::IStablecoinDEXEvents::OrderPlaced(OrderPlaced {
                        orderId: id,
                        maker: MAKER,
                        token: BASE,
                        amount: AMOUNT,
                        isBid: false,
                        tick: 10,
                        isFlipOrder: false,
                        flipTick: 0,
                    })
                })
                .collect();
            Some(vec![DexCall {
                caller: MAKER,
                called: Called::Cancel {
                    id: ids[0],
                    stale: false,
                },
                events,
                logs: Vec::new(),
                alone: false,
            }])
        };
        let breaks_order_id =
            |edit: &dyn Fn(&mut Flows)| broken(edit).contains(&Cow::Borrowed(ORDER_ID));
        assert!(!breaks_order_id(&|f| f.calls = placing(&[2])));
        assert!(breaks_order_id(&|f| f.calls = placing(&[2, 2])));
        assert!(breaks_order_id(&|f| f.calls = placing(&[1])));
        assert!(breaks_order_id(&|f| {
            f.orders.remove(&2);
            f.next_order_id = None;
            f.calls = placing(&[2]);
        }));
        for next in [
            Change {
                before: 3,
                after: 4,
            },
            Change {
                before: 3,
                after: 2,
            },
        ] {
            assert_eq!(broken(&|f| f.next_order_id = Some(next)), [ORDER_ID]);
        }
        assert_eq!(
            broken(&|f| {
                let book = f.books.get_mut(&key).unwrap();
                book.totals.get_mut(&(false, 10)).unwrap().after = AMOUNT;
            }),
            [LEVEL_LIQUIDITY]
        );
        // Order 1 links to an order not linking back, and order 2 has no previous order without
        // heading its level.
        assert_eq!(broken(&|f| second(f).prev = 0), [ORDER_LINKS, ORDER_LINKS]);
        // Order 1 links to a next order though it ends the level, and order 2 has none though it
        // doesn't.
        assert_eq!(
            broken(&|f| level(f).tail = 1),
            [ORDER_LINKS, ORDER_LINKS, LEVEL_ENDS]
        );
        assert_eq!(
            broken(&|f| {
                f.books
                    .get_mut(&key)
                    .unwrap()
                    .bitmap
                    .insert((false, 0), U256::ZERO);
            }),
            [BITMAP, BEST_TICK]
        );
        assert_eq!(
            broken(&|f| f.books.get_mut(&key).unwrap().best_ask_tick = Some(20)),
            [BEST_TICK]
        );
        assert_eq!(
            broken(&|f| {
                second(f).is_flip = true;
                second(f).flip_tick = 20;
            }),
            [FLIP_TICK]
        );
        assert_eq!(
            broken(&|f| {
                second(f).is_flip = true;
                second(f).flip_tick = 10;
            }),
            [FLIP_TICK_STRICT]
        );
    }
}
