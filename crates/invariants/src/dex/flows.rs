//! What a step changed of the DEX's books, from its storage diff and the storage around it.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use evm2::DatabaseError;
use tempo_precompiles::{
    error::{Result as StorageResult, TempoPrecompileError},
    stablecoin_dex::{
        MAX_TICK, MIN_TICK, Order, StablecoinDEX, TickLevel, orderbook::TickLevelLinks, slots,
    },
    storage::{Mapping, Slot, Storable, StorageOps},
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
    /// The orders the step wrote whose record decodes as no order after it, with why.
    pub undecodable: BTreeMap<u128, String>,
    /// After the step, the other orders the written orders and levels link to, before or after it.
    pub linked: BTreeMap<u128, Option<Order>>,
    /// The books the step wrote or its written orders lie in, after it.
    pub books: BTreeMap<B256, Book>,
}

impl Flows {
    /// What `diff` changed of the DEX's books, reading the storage around the changes through
    /// `reader`. `None` when the state lacks a slot they read, or a record they read decodes as no
    /// order, but for one the step wrote, after it.
    pub fn read<R: Reader>(reader: &R, diff: &Diff) -> Option<Self> {
        let dex = StablecoinDEX::new();
        let address = STABLECOIN_DEX_ADDRESS;
        let held = model::held(diff, address);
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

        let (before, after) = (
            Words {
                reader,
                undo: Some(diff),
            },
            Words { reader, undo: None },
        );
        let mut orders = BTreeMap::new();
        let mut undecodable = BTreeMap::new();
        // Only the keys: an order's record has a versioned layout, which `Order::load_stored` reads.
        for (id, _) in Mapping::<u128, Order>::new(slots::ORDERS, address).changed(diff) {
            let before = Order::load_stored(&before, id).ok()?;
            match Order::load_stored(&after, id) {
                Ok(after) => _ = orders.insert(id, Change { before, after }),
                Err(TempoPrecompileError::Database(_)) => return None,
                Err(err) => _ = undecodable.insert(id, err.to_string()),
            }
        }

        // The levels the step wrote, flipped the bitmap bit of, or moved a written order into or
        // out of.
        let mut levels: BTreeSet<Level> = BTreeSet::new();
        let mut keys: BTreeSet<B256> = BTreeSet::new();
        for (key, book) in dex.books.changed(diff) {
            keys.insert(key);
            for is_bid in [true, false] {
                let (written, bitmap) = if is_bid {
                    (&book.bids, &book.bid_bitmap)
                } else {
                    (&book.asks, &book.ask_bitmap)
                };
                levels.extend(written.changed(diff).into_iter().map(|(tick, _)| Level {
                    book: key,
                    is_bid,
                    tick,
                }));
                for (word, slot) in bitmap.changed(diff) {
                    let Some(bits) = slot.changed(diff) else {
                        continue;
                    };
                    let flipped = bits.before ^ bits.after;
                    levels.extend((0..256).filter(|&bit| flipped.bit(bit)).map(|bit| Level {
                        book: key,
                        is_bid,
                        tick: (word << 8) | bit as i16,
                    }));
                }
            }
        }
        for order in orders.values().flat_map(|c| [c.before, c.after]).flatten() {
            keys.insert(order.book_key);
            levels.insert(Level::of(&order));
        }

        let mut books = BTreeMap::new();
        for key in keys {
            let book = &dex.books[key];
            let mut read = Book {
                base: reader.read(&book.base)?,
                quote: reader.read(&book.quote)?,
                best_bid_tick: reader.read(&book.best_bid_tick)?,
                best_ask_tick: reader.read(&book.best_ask_tick)?,
                bitmap: BTreeMap::new(),
                levels: BTreeMap::new(),
            };
            for is_bid in [true, false] {
                let bitmap = if is_bid {
                    &book.bid_bitmap
                } else {
                    &book.ask_bitmap
                };
                for word in MIN_TICK >> 8..=MAX_TICK >> 8 {
                    read.bitmap
                        .insert((is_bid, word), reader.read(&bitmap[word])?);
                }
            }
            for level in levels.iter().filter(|level| level.book == key) {
                let handler = book.tick_level_handler(level.tick, level.is_bid);
                let (head, tail, total_liquidity) = (
                    around(reader, diff, &handler.links.head)?,
                    around(reader, diff, &handler.links.tail)?,
                    around(reader, diff, &handler.total_liquidity)?,
                );
                let at = |side: fn(&Change<u128>) -> u128| TickLevel {
                    links: TickLevelLinks {
                        head: side(&head),
                        tail: side(&tail),
                    },
                    total_liquidity: side(&total_liquidity),
                };
                read.levels.insert(
                    (level.is_bid, level.tick),
                    Change {
                        before: at(|c| c.before),
                        after: at(|c| c.after),
                    },
                );
            }
            books.insert(key, read);
        }

        let mut linked = BTreeMap::new();
        let links = orders
            .values()
            .flat_map(|c| [c.before, c.after])
            .flatten()
            .flat_map(|order| [order.prev, order.next])
            .chain(books.values().flat_map(|book| {
                book.levels
                    .values()
                    .flat_map(|c| [c.before, c.after])
                    .flat_map(|level| [level.links.head, level.links.tail])
            }))
            .collect::<BTreeSet<u128>>();
        for id in links {
            if id == 0 || orders.contains_key(&id) || undecodable.contains_key(&id) {
                continue;
            }
            linked.insert(id, Order::load_stored(&after, id).ok()?);
        }

        Some(Self {
            held,
            internal,
            next_order_id: dex.next_order_id.changed(diff),
            orders,
            undecodable,
            linked,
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
            .chain(
                self.orders
                    .values()
                    .flat_map(|c| [c.before, c.after])
                    .flatten()
                    .filter_map(|order| Some(self.escrow(&order)?.0)),
            )
            .collect()
    }

    /// The changes to what the DEX owes in `token`: internal balances and the escrow of the orders
    /// the step wrote, zero on a side where an order holds none of it.
    pub(super) fn owed(&self, token: Address) -> impl Iterator<Item = Change<U256>> + '_ {
        let internal = self
            .internal
            .iter()
            .filter(move |((_, t), _)| *t == token)
            .map(|(_, balance)| Change {
                before: U256::from(balance.before),
                after: U256::from(balance.after),
            });
        let escrow = move |order: &Option<Order>| {
            order
                .as_ref()
                .and_then(|order| self.escrow(order))
                .filter(|(t, _)| *t == token)
                .map_or(U256::ZERO, |(_, amount)| amount)
        };
        internal.chain(self.orders.values().map(move |order| Change {
            before: escrow(&order.before),
            after: escrow(&order.after),
        }))
    }

    /// Whether a written order lies, before or after the step, in a book that holds no pair.
    pub(super) fn unattributed(&self) -> bool {
        self.orders
            .values()
            .flat_map(|c| [c.before, c.after])
            .flatten()
            .any(|order| self.escrow(&order).is_none())
    }

    /// The token `order` escrows and how much of it, `None` when its book holds no pair.
    fn escrow(&self, order: &Order) -> Option<(Address, U256)> {
        let book = self.books.get(&order.book_key)?;
        if book.base.is_zero() {
            return None;
        }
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
    /// The tick of the best bid, `i16::MIN` without bids.
    pub best_bid_tick: i16,
    /// The tick of the best ask, `i16::MAX` without asks.
    pub best_ask_tick: i16,
    /// Every word of its bid and ask bitmaps, keyed `(is_bid, word index)`.
    pub bitmap: BTreeMap<(bool, i16), U256>,
    /// The levels the step wrote, flipped the bitmap bit of, or moved a written order into or
    /// out of, before and after it, keyed `(is_bid, tick)`.
    pub levels: BTreeMap<(bool, i16), Change<TickLevel>>,
}

impl Book {
    /// Whether the bitmap marks the level at `tick` on the side `is_bid` names as having orders.
    pub(super) fn marks(&self, is_bid: bool, tick: i16) -> bool {
        self.bitmap
            .get(&(is_bid, tick >> 8))
            .is_some_and(|word| word.bit((tick & 0xFF) as usize))
    }

    /// The best tick the bitmap marks on the side `is_bid` names, the highest bid or the lowest
    /// ask, `None` if it marks none.
    pub(super) fn marked_best(&self, is_bid: bool) -> Option<i16> {
        let marked = self
            .bitmap
            .iter()
            .filter(|((side, _), _)| *side == is_bid)
            .flat_map(|(&(_, word), bits)| {
                (0..256)
                    .filter(|&bit| bits.bit(bit))
                    .map(move |bit| (word << 8) | bit as i16)
            });
        if is_bid { marked.max() } else { marked.min() }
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
        if let Some(word) = self.undo.and_then(|diff| diff.word(address, slot)) {
            return Ok(word.before);
        }
        self.reader
            .sload(address, slot)
            .ok_or_else(|| DatabaseError::new(Unanswered(slot), false).into())
    }
}

/// A slot the state lacks.
#[derive(Debug)]
struct Unanswered(U256);

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the state lacks slot {:#x}", self.0)
    }
}

impl std::error::Error for Unanswered {}

/// `slot`'s value before and after the step, `None` when the state lacks it.
fn around<R: Reader, T: Storable + Copy>(
    reader: &R,
    diff: &Diff,
    slot: &Slot<T>,
) -> Option<Change<T>> {
    slot.changed(diff).or_else(|| {
        let value = reader.read(slot)?;
        Some(Change {
            before: value,
            after: value,
        })
    })
}
