//! What a step changed of the DEX's books, from its storage diff and the storage around it.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};

use alloy_primitives::{Address, B256, U256, U512};
use evm2::DatabaseError;
use tempo_precompiles::{
    error::{Result as StorageResult, TempoPrecompileError},
    stablecoin_dex::{
        MAX_TICK, MIN_TICK, Order, StablecoinDEX,
        orderbook::{TickLevelLinks, compute_book_key},
        slots,
    },
    storage::{LayoutCtx, Mapping, Storable, StorableType, StorageKey, StorageOps},
};

use super::{
    Escrow,
    IStablecoinDEX::IStablecoinDEXEvents,
    STABLECOIN_DEX_ADDRESS,
    calls::{self, DexCall},
};
use crate::{
    model::{self, Reader},
    storage::{Change, Changed, Diff},
};

/// What a step changed of the DEX's books, and, after it, the parts of them its checks read
/// around the changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Its balance of each token the step moved.
    pub held: BTreeMap<Address, Change<U256>>,
    /// The internal balances the step changed, keyed `(user, token)`.
    pub internal: BTreeMap<(Address, Address), Change<u128>>,
    /// The next order ID's change, `None` if unchanged.
    pub next_order_id: Option<Change<u128>>,
    /// The orders the step wrote, `None` on a side where the ID holds no order.
    pub orders: BTreeMap<u128, Change<Option<Order>>>,
    /// The orders the step wrote or links to whose record decodes as no order, with why.
    pub undecodable: BTreeMap<u128, String>,
    /// After the step, the other orders the written orders and levels link to, before or after it.
    pub linked: BTreeMap<u128, Option<Order>>,
    /// The other orders they link to whose record the state lacks.
    pub unread: BTreeSet<u128>,
    /// The orders the step wrote whose record, or V2 book, the state lacks.
    pub missing: BTreeSet<u128>,
    /// The books the step wrote or its written orders lie in, after it.
    pub books: BTreeMap<B256, Book>,
    /// The committed calls into it that place, cancel or swap, in order, `None` when calls were
    /// not traced. A system step's logs are dropped, so only a transaction's are judged.
    pub calls: Option<Vec<DexCall>>,
    /// What TIP-20 transfers outside its calls paid it, `None` when calls were not traced.
    pub direct_transfers: Option<U512>,
}

impl Flows {
    /// What `diff` changed of the DEX's books, reading the storage around the changes through
    /// `reader`. Execution reads only part of the books, which is all an exact pre-state holds,
    /// so what the state lacks is left unread and the checks needing it unarmed.
    pub fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Self {
        let dex = StablecoinDEX::new();
        let address = STABLECOIN_DEX_ADDRESS;
        let held = model::held(diff, address);
        let internal: BTreeMap<_, _> = dex
            .balances
            .changed(diff)
            .into_iter()
            .flat_map(|(user, balances)| {
                balances
                    .changed(diff)
                    .into_iter()
                    .filter_map(move |(token, balance)| {
                        Some(((user, token), balance.changed(diff)?))
                    })
            })
            .collect();

        // The book of each `book_keys` index, over the books the step wrote and the pairs of the
        // tokens it moved. A V2 order resolves its book from these as execution does, from the
        // book it read, since a swap never reads `book_keys`.
        let tokens: BTreeSet<Address> = held
            .keys()
            .chain(internal.keys().map(|(_, token)| token))
            .copied()
            .collect();
        let pairs = tokens.iter().flat_map(|&base| {
            tokens
                .iter()
                .filter(move |&&quote| quote != base)
                .map(move |&quote| compute_book_key(base, quote))
        });
        let indexes: BTreeMap<u32, B256> = dex
            .books
            .changed(diff)
            .into_iter()
            .map(|(key, _)| key)
            .chain(pairs)
            .filter_map(|key| {
                let id = reader.read(&dex.books[key].book_id)?;
                Some((id.checked_sub(1)?, key))
            })
            .collect();
        let load = |words: &Words<'_, '_, R>, id| {
            Order::load_stored(words, id, |index| indexes.get(&index).copied())
        };

        let reader = RefCell::new(reader);
        let before = Words {
            reader: &reader,
            undo: Some(diff),
        };
        let after = Words {
            reader: &reader,
            undo: None,
        };
        let mut orders = BTreeMap::new();
        let mut undecodable = BTreeMap::new();
        let mut missing = BTreeSet::new();
        // Linking an order into or out of a level rewrites only its neighbours' links, without
        // reading the rest of their records. Such a neighbour is neither created nor deleted and
        // escrows as before, so the checks needing written orders' records hold without it.
        let relinked = |id: u128| {
            let base = id.mapping_slot(slots::ORDERS);
            let slot0 = match after.load(base) {
                Ok(slot0) if slot0.is_zero() => return false,
                Ok(slot0) => Some(slot0),
                Err(_) => None,
            };
            Order::links_words(id, slot0).is_ok_and(|links| {
                (0..Order::SLOTS)
                    .map(|offset| base + U256::from(offset))
                    .all(|slot| {
                        let Some(before) = diff.word_before(address, slot) else {
                            return true;
                        };
                        let held = links
                            .iter()
                            .filter(|(at, _)| *at == slot)
                            .fold(U256::ZERO, |held, (_, bits)| held | bits);
                        reader
                            .borrow_mut()
                            .sload(address, slot)
                            .is_some_and(|after| ((before ^ after) & !held).is_zero())
                    })
            })
        };
        // Only the keys: `Order::load_stored` reads a record's versioned layout.
        for (id, _) in Mapping::<u128, Order>::new(slots::ORDERS, address).changed(diff) {
            let before = match load(&before, id) {
                Ok(before) => before,
                Err(TempoPrecompileError::Database(_)) => {
                    if !relinked(id) {
                        missing.insert(id);
                    }
                    continue;
                }
                Err(err) => {
                    undecodable.insert(id, format!("before the step: {err}"));
                    continue;
                }
            };
            match load(&after, id) {
                Ok(after) => _ = orders.insert(id, Change { before, after }),
                Err(TempoPrecompileError::Database(_)) if !relinked(id) => _ = missing.insert(id),
                Err(TempoPrecompileError::Database(_)) => {}
                Err(err) => _ = undecodable.insert(id, err.to_string()),
            }
        }

        // The levels the step wrote, flipped the bitmap bit of, or moved a written order into or
        // out of.
        let mut levels = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (key, book) in dex.books.changed(diff) {
            keys.insert(key);
            for is_bid in [true, false] {
                let (written, bitmap) = if is_bid {
                    (&book.bids, &book.bid_bitmap)
                } else {
                    (&book.asks, &book.ask_bitmap)
                };
                let level = |tick| Level {
                    book: key,
                    is_bid,
                    tick,
                };
                levels.extend(
                    written
                        .changed(diff)
                        .into_iter()
                        .map(|(tick, _)| level(tick)),
                );
                for (word, slot) in bitmap.changed(diff) {
                    if let Some(bits) = slot.changed(diff) {
                        levels.extend(ticks(word, bits.before ^ bits.after).map(level));
                    }
                }
            }
        }
        for order in sides(&orders) {
            keys.insert(order.book_key);
            levels.insert(Level::of(&order));
        }

        let mut books = BTreeMap::new();
        for key in keys {
            let book = &dex.books[key];
            // Without its pair's tokens, no check can tell what its orders escrow.
            let base = reader.borrow_mut().read(&book.base);
            let quote = reader.borrow_mut().read(&book.quote);
            let (Some(base), Some(quote)) = (base, quote) else {
                continue;
            };
            let bitmap = [true, false]
                .into_iter()
                .flat_map(|is_bid| {
                    let bitmap = if is_bid {
                        &book.bid_bitmap
                    } else {
                        &book.ask_bitmap
                    };
                    let reader = &reader;
                    (MIN_TICK >> 8..=MAX_TICK >> 8).filter_map(move |word| {
                        Some(((is_bid, word), reader.borrow_mut().read(&bitmap[word])?))
                    })
                })
                .collect();
            let (mut ends, mut totals) = (BTreeMap::new(), BTreeMap::new());
            for level in levels.iter().filter(|level| level.book == key) {
                let handler = book.tick_level_handler(level.tick, level.is_bid);
                let at = (level.is_bid, level.tick);
                // From T12 the DEX reads and writes only a level's links, leaving its total stale.
                let read = |words: &Words<'_, '_, R>| {
                    TickLevelLinks::load(words, handler.base_slot(), LayoutCtx::FULL).ok()
                };
                if let (Some(before), Some(after)) = (read(&before), read(&after)) {
                    ends.insert(at, Change { before, after });
                }
                let total = &handler.total_liquidity;
                let read =
                    |words: &Words<'_, '_, R>| u128::load(words, total.slot(), total.ctx()).ok();
                if let (Some(before), Some(after)) = (read(&before), read(&after)) {
                    totals.insert(at, Change { before, after });
                }
            }
            let best_bid_tick = reader.borrow_mut().read(&book.best_bid_tick);
            let best_ask_tick = reader.borrow_mut().read(&book.best_ask_tick);
            books.insert(
                key,
                Book {
                    base,
                    quote,
                    best_bid_tick,
                    best_ask_tick,
                    bitmap,
                    levels: ends,
                    totals,
                },
            );
        }

        let links: BTreeSet<u128> = sides(&orders)
            .flat_map(|order| [order.prev, order.next])
            .chain(books.values().flat_map(|book| {
                book.levels
                    .values()
                    .flat_map(|c| [c.before, c.after])
                    .flat_map(|ends| [ends.head, ends.tail])
            }))
            .collect();
        let (mut linked, mut unread) = (BTreeMap::new(), BTreeSet::new());
        for id in links {
            if id == 0
                || orders.contains_key(&id)
                || undecodable.contains_key(&id)
                || missing.contains(&id)
            {
                continue;
            }
            match load(&after, id) {
                Ok(order) => _ = linked.insert(id, order),
                Err(TempoPrecompileError::Database(_)) => _ = unread.insert(id),
                Err(err) => _ = undecodable.insert(id, err.to_string()),
            }
        }

        Self {
            held,
            internal,
            next_order_id: dex.next_order_id.changed(diff),
            orders,
            undecodable,
            linked,
            unread,
            missing,
            books,
            calls: diff.ran.tx().and_then(|_| calls::read(diff)),
            direct_transfers: diff.ran.tx().and_then(|_| calls::direct_transfers(diff)),
        }
    }

    /// Whether a call filled a ghost order: a level's link to an order whose record is empty,
    /// which Moderato's books still hold from before T1A. Execution fills it as an empty order
    /// with no maker and walks on into the other side's book, so the step's books never balance.
    pub fn ghost_fill(&self) -> bool {
        self.calls
            .iter()
            .flatten()
            .flat_map(|call| &call.events)
            .any(|event| matches!(event, IStablecoinDEXEvents::OrderFilled(e) if e.maker.is_zero()))
    }

    /// Whether the record of order `id`, which a written order or level links to, was not read.
    pub(super) fn unread(&self, id: u128) -> bool {
        self.unread.contains(&id) || self.missing.contains(&id)
    }

    /// The order stored under `id` after the step, `None` if none is or it was not read.
    pub(super) fn after(&self, id: u128) -> Option<&Order> {
        match self.orders.get(&id) {
            Some(change) => change.after.as_ref(),
            None => self.linked.get(&id)?.as_ref(),
        }
    }

    /// The links of the level `level` names before and after the step, `None` if not read.
    pub(super) fn level(&self, level: &Level) -> Option<&Change<TickLevelLinks>> {
        self.books
            .get(&level.book)?
            .levels
            .get(&(level.is_bid, level.tick))
    }

    /// The levels whose links were read, in order.
    pub(super) fn levels(&self) -> impl Iterator<Item = Level> {
        self.books.iter().flat_map(|(&book, b)| {
            b.levels
                .keys()
                .map(move |&(is_bid, tick)| Level { book, is_bid, tick })
        })
    }

    /// The levels whose total liquidity was read, in order.
    pub(super) fn totals(&self) -> impl Iterator<Item = Level> {
        self.books.iter().flat_map(|(&book, b)| {
            b.totals
                .keys()
                .map(move |&(is_bid, tick)| Level { book, is_bid, tick })
        })
    }

    /// The tokens whose holdings or claims the step changed.
    pub(super) fn tokens(&self) -> BTreeSet<Address> {
        self.held
            .keys()
            .copied()
            .chain(self.internal.keys().map(|(_, token)| *token))
            .chain(sides(&self.orders).filter_map(|order| Some(self.escrow(&order)?.0)))
            .collect()
    }

    /// What the DEX owes in `token` before and after the step, over the internal balances and the
    /// escrow of the orders it wrote. `None` when a written order was not read or lies in a book
    /// with no pair, so nobody can tell the token it escrows.
    pub(super) fn owed(&self, token: Address) -> Option<Change<U512>> {
        if !self.missing.is_empty() {
            return None;
        }
        let mut owed = Change::<U512>::default();
        for (_, balance) in self.internal.iter().filter(|((_, t), _)| *t == token) {
            owed.before += U512::from(balance.before);
            owed.after += U512::from(balance.after);
        }
        for change in self.orders.values() {
            for (side, order) in [
                (&mut owed.before, change.before),
                (&mut owed.after, change.after),
            ] {
                if let Some(order) = order {
                    let (escrowed, amount) = self.escrow(&order)?;
                    if escrowed == token {
                        *side += U512::from(amount);
                    }
                }
            }
        }
        Some(owed)
    }

    /// The token `order` escrows and how much of it, `None` when its book holds no pair.
    pub(super) fn escrow(&self, order: &Order) -> Option<(Address, U256)> {
        let book = self
            .books
            .get(&order.book_key)
            .filter(|book| !book.base.is_zero())?;
        Some(if order.is_bid {
            (book.quote, Escrow::bid(order.remaining, order.tick))
        } else {
            (book.base, U256::from(order.remaining))
        })
    }
}

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stablecoin DEX")
    }
}

/// A book after a step, with the levels a step's checks read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Book {
    /// The base token, zero while the pair doesn't exist.
    pub base: Address,
    /// The quote token.
    pub quote: Address,
    /// The tick of the best bid, `i16::MIN` without bids, `None` if the state lacks it.
    pub best_bid_tick: Option<i16>,
    /// The tick of the best ask, `i16::MAX` without asks, `None` if the state lacks it.
    pub best_ask_tick: Option<i16>,
    /// The words of its bid and ask bitmaps the state holds, keyed `(is_bid, word index)`.
    pub bitmap: BTreeMap<(bool, i16), U256>,
    /// The links of the levels the step wrote, flipped the bitmap bit of, or moved a written order
    /// into or out of, before and after it, keyed `(is_bid, tick)`, but for those the state lacks.
    pub levels: BTreeMap<(bool, i16), Change<TickLevelLinks>>,
    /// The total liquidity of those levels, but for those the state lacks, as it does from T12.
    pub totals: BTreeMap<(bool, i16), Change<u128>>,
}

impl Book {
    /// Whether the bitmap marks the level at `tick` on the side `is_bid` names as having orders,
    /// `None` if it was not read.
    pub(super) fn marks(&self, is_bid: bool, tick: i16) -> Option<bool> {
        let word = self.bitmap.get(&(is_bid, tick >> 8))?;
        Some(word.bit((tick & 0xFF) as usize))
    }

    /// The best tick the bitmap marks on the side `is_bid` names, the highest bid or the lowest
    /// ask, `Some(None)` if it marks none and `None` if a word of it was not read.
    pub(super) fn marked_best(&self, is_bid: bool) -> Option<Option<i16>> {
        if !(MIN_TICK >> 8..=MAX_TICK >> 8).all(|word| self.bitmap.contains_key(&(is_bid, word))) {
            return None;
        }
        let marked = self
            .bitmap
            .iter()
            .filter(|((side, _), _)| *side == is_bid)
            .flat_map(|(&(_, word), &bits)| ticks(word, bits));
        Some(if is_bid { marked.max() } else { marked.min() })
    }
}

/// A level of a book: one side's orders at one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Level {
    pub book: B256,
    pub is_bid: bool,
    pub tick: i16,
}

impl Level {
    /// The level `order` rests at.
    pub(super) fn of(order: &Order) -> Self {
        Self {
            book: order.book_key,
            is_bid: order.is_bid,
            tick: order.tick,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = if self.is_bid { "bids" } else { "asks" };
        write!(f, "book {} {side} at tick {}", self.book, self.tick)
    }
}

/// The DEX's storage after a step, or before it when it undoes the step's writes, read through a
/// [`Reader`] as the storage types load it. A slot the state lacks fails to load with a
/// [`TempoPrecompileError::Database`] error. It stores nothing.
struct Words<'a, 'b, R> {
    reader: &'a RefCell<&'b mut R>,
    undo: Option<&'a Diff>,
}

impl<R: Reader> StorageOps for Words<'_, '_, R> {
    fn store(&mut self, _: U256, _: U256) -> StorageResult<()> {
        Err(TempoPrecompileError::StaticCallNotAllowed)
    }

    fn load(&self, slot: U256) -> StorageResult<U256> {
        let address = STABLECOIN_DEX_ADDRESS;
        self.undo
            .and_then(|diff| diff.word_before(address, slot))
            .or_else(|| self.reader.borrow_mut().sload(address, slot))
            .ok_or_else(|| {
                let lacks = io::Error::other(format!("the state lacks slot {slot:#x}"));
                DatabaseError::new(lacks, false).into()
            })
    }
}

/// The orders of `orders` on either side of the step.
fn sides(orders: &BTreeMap<u128, Change<Option<Order>>>) -> impl Iterator<Item = Order> + '_ {
    orders.values().flat_map(|c| [c.before, c.after]).flatten()
}

/// The ticks whose bits `bits`, bitmap word `word`, sets.
fn ticks(word: i16, bits: U256) -> impl Iterator<Item = i16> {
    (0..256)
        .filter(move |&bit| bits.bit(bit))
        .map(move |bit| (word << 8) | bit as i16)
}
