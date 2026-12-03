//! What a step changed of the DEX's books, from its storage diff and the storage around it.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};

use alloy_primitives::{Address, B256, U256, U512};
use evm2::DatabaseError;
use tempo_precompiles::{
    error::{Result as StorageResult, TempoPrecompileError},
    stablecoin_dex::{MAX_TICK, MIN_TICK, Order, StablecoinDEX, TickLevel, slots},
    storage::{LayoutCtx, Mapping, Storable, StorageOps},
};

use super::{Escrow, STABLECOIN_DEX_ADDRESS};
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
    /// The books the step wrote or its written orders lie in, after it.
    pub books: BTreeMap<B256, Book>,
}

impl Flows {
    /// What `diff` changed of the DEX's books, reading the storage around the changes through
    /// `reader`. `None` when the state lacks a slot of an order the step wrote; the parts of the
    /// books around them the state lacks are left unread.
    pub fn read<R: Reader>(reader: &R, diff: &Diff) -> Option<Self> {
        let dex = StablecoinDEX::new();
        let address = STABLECOIN_DEX_ADDRESS;
        let internal = dex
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

        let before = Words {
            reader,
            undo: Some(diff),
        };
        let after = Words { reader, undo: None };
        let mut orders = BTreeMap::new();
        let mut undecodable = BTreeMap::new();
        // Only the keys: an order's record has a versioned layout, which `Order::load_stored` reads.
        for (id, _) in Mapping::<u128, Order>::new(slots::ORDERS, address).changed(diff) {
            let before = match Order::load_stored(&before, id) {
                Ok(before) => before,
                Err(TempoPrecompileError::Database(_)) => return None,
                Err(err) => {
                    undecodable.insert(id, format!("before the step: {err}"));
                    continue;
                }
            };
            match Order::load_stored(&after, id) {
                Ok(after) => _ = orders.insert(id, Change { before, after }),
                Err(TempoPrecompileError::Database(_)) => return None,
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
            let (Some(base), Some(quote)) = (reader.read(&book.base), reader.read(&book.quote))
            else {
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
                    (MIN_TICK >> 8..=MAX_TICK >> 8)
                        .map(move |word| Some(((is_bid, word), reader.read(&bitmap[word])?)))
                })
                .collect();
            let levels = levels
                .iter()
                .filter(|level| level.book == key)
                .filter_map(|level| {
                    let slot = book
                        .tick_level_handler(level.tick, level.is_bid)
                        .base_slot();
                    // A level's layout is fixed, so only a slot the state lacks fails its load.
                    let load = |words| TickLevel::load(words, slot, LayoutCtx::FULL).ok();
                    let change = Change {
                        before: load(&before)?,
                        after: load(&after)?,
                    };
                    Some(((level.is_bid, level.tick), change))
                })
                .collect();
            books.insert(
                key,
                Book {
                    base,
                    quote,
                    best_bid_tick: reader.read(&book.best_bid_tick),
                    best_ask_tick: reader.read(&book.best_ask_tick),
                    bitmap,
                    levels,
                },
            );
        }

        let links: BTreeSet<u128> = sides(&orders)
            .flat_map(|order| [order.prev, order.next])
            .chain(books.values().flat_map(|book| {
                book.levels
                    .values()
                    .flat_map(|c| [c.before, c.after])
                    .flat_map(|level| [level.links.head, level.links.tail])
            }))
            .collect();
        let (mut linked, mut unread) = (BTreeMap::new(), BTreeSet::new());
        for id in links {
            if id == 0 || orders.contains_key(&id) || undecodable.contains_key(&id) {
                continue;
            }
            match Order::load_stored(&after, id) {
                Ok(order) => _ = linked.insert(id, order),
                Err(TempoPrecompileError::Database(_)) => _ = unread.insert(id),
                Err(err) => _ = undecodable.insert(id, err.to_string()),
            }
        }

        Some(Self {
            held: model::held(diff, address),
            internal,
            next_order_id: dex.next_order_id.changed(diff),
            orders,
            undecodable,
            linked,
            unread,
            books,
        })
    }

    /// The order stored under `id` after the step, `None` if none is or it was not read.
    pub(super) fn after(&self, id: u128) -> Option<&Order> {
        match self.orders.get(&id) {
            Some(change) => change.after.as_ref(),
            None => self.linked.get(&id)?.as_ref(),
        }
    }

    /// The level `level` names before and after the step, `None` if it was not read.
    pub(super) fn level(&self, level: &Level) -> Option<&Change<TickLevel>> {
        self.books
            .get(&level.book)?
            .levels
            .get(&(level.is_bid, level.tick))
    }

    /// The levels read, in order.
    pub(super) fn levels(&self) -> impl Iterator<Item = Level> {
        self.books.iter().flat_map(|(&book, b)| {
            b.levels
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
    /// escrow of the orders it wrote. `None` when a written order lies in a book with no pair, so
    /// nobody can tell the token it escrows.
    pub(super) fn owed(&self, token: Address) -> Option<Change<U512>> {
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
    fn escrow(&self, order: &Order) -> Option<(Address, U256)> {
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
    /// Every word of its bid and ask bitmaps, keyed `(is_bid, word index)`, `None` if the state
    /// lacks one.
    pub bitmap: Option<BTreeMap<(bool, i16), U256>>,
    /// The levels the step wrote, flipped the bitmap bit of, or moved a written order into or
    /// out of, before and after it, keyed `(is_bid, tick)`, but for those the state lacks.
    pub levels: BTreeMap<(bool, i16), Change<TickLevel>>,
}

impl Book {
    /// Whether the bitmap marks the level at `tick` on the side `is_bid` names as having orders,
    /// `None` if it was not read.
    pub(super) fn marks(&self, is_bid: bool, tick: i16) -> Option<bool> {
        let word = self.bitmap.as_ref()?.get(&(is_bid, tick >> 8));
        Some(word.is_some_and(|word| word.bit((tick & 0xFF) as usize)))
    }

    /// The best tick the bitmap marks on the side `is_bid` names, the highest bid or the lowest
    /// ask, `Some(None)` if it marks none and `None` if it was not read.
    pub(super) fn marked_best(&self, is_bid: bool) -> Option<Option<i16>> {
        let marked = self
            .bitmap
            .as_ref()?
            .iter()
            .filter(|((side, _), _)| *side == is_bid)
            .flat_map(|(&(_, word), &bits)| ticks(word, bits));
        Some(if is_bid { marked.max() } else { marked.min() })
    }
}

/// A level of a book: one side's orders at one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Level {
    /// The book's key.
    pub book: B256,
    /// Whether it holds bids, rather than asks.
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

/// The DEX's storage after a step, or before it with the step's writes undone, read through a
/// [`Reader`] as the storage types load it. A slot the state lacks fails to load with a
/// [`TempoPrecompileError::Database`] error. It stores nothing.
struct Words<'a, R> {
    reader: &'a R,
    /// The step's writes to undo, `None` for the storage after it.
    undo: Option<&'a Diff>,
}

impl<R: Reader> StorageOps for Words<'_, R> {
    fn store(&mut self, _: U256, _: U256) -> StorageResult<()> {
        Err(TempoPrecompileError::StaticCallNotAllowed)
    }

    fn load(&self, slot: U256) -> StorageResult<U256> {
        let address = STABLECOIN_DEX_ADDRESS;
        self.undo
            .and_then(|diff| diff.word_before(address, slot))
            .or_else(|| self.reader.sload(address, slot))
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
