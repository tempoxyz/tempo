//! A step's writes to protocol contracts' storage, each traced to the field of the contract's
//! layout that holds it, so a check iterates exactly what the step changed.
//!
//! A hashed slot is traced through the derivations the storage types recorded while the step ran
//! ([`SlotKeys`]): a mapping value to its key and the mapping's slot, dynamic data to the slot it
//! hangs off, and a later word of a struct or array to the recorded slot it starts at.

use std::{collections::BTreeSet, fmt};

use alloy_primitives::{Address, U256};
use invariants_core::{SlotChange, check, ensure};
use tempo_precompiles::storage::{
    FieldLayout, FromWord, Layout, LayoutCtx, Mapping, Slot, Storable, StorableType, StorageKey,
    packing::{PackedSlot, create_element_mask, create_packed_element_mask},
    slot_keys::{Derivation, SlotKeys},
};

use crate::{Check, Checked, TempoHardfork, Verdict};

pub const LAYOUT: &str = "TEMPO-STORAGE-LAYOUT";

/// How far below a word its value may start, while stray slots lie far beyond any derived one.
const MAX_WORDS: U256 = U256::from_limbs([u32::MAX as u64, 0, 0, 0]);
/// How many derivations and word offsets a slot may be from its field's slot.
const MAX_HOPS: usize = 8;

pub const CHECKS: &[Check<Diff>] = &[check! {
    id: LAYOUT,
    doc: "Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and a field's own slot or a mapping's value holds nothing outside its fields.",
    over: |diff: &Diff| diff.writes.iter(),
    judge: |_, write| match write.unheld {
        None => Some(Verdict::Broken(format!(
            "{} -> {}: no field of the layout holds it",
            write.change.before, write.change.after
        ))),
        Some(unheld) => ensure!(
            (write.change.after & unheld).is_zero(),
            "{:#x} holds bits {:#x} outside its fields",
            write.change.after,
            write.change.after & unheld
        ),
    },
}];

/// A step's changed slots of protocol contracts, each with where its contract's layout holds it.
#[derive(Debug)]
pub struct Diff {
    /// Sorted by contract and slot, one per slot.
    writes: Vec<Write>,
    /// The mapping entries the writes lie under, at any depth.
    entries: BTreeSet<MappingEntry>,
}

impl Diff {
    /// The protocol contracts' slots among `changes` (each slot once), traced through `keys`.
    pub fn new(changes: &[SlotChange], keys: &SlotKeys) -> Self {
        let mut entries = BTreeSet::new();
        let mut writes: Vec<Write> = changes
            .iter()
            .filter_map(|change| {
                let fields = tempo_precompiles::storage_layout(change.address)?;
                Some(Write::new(*change, keys, fields, &mut entries))
            })
            .collect();
        writes.sort_unstable_by_key(Write::key);
        Self { writes, entries }
    }

    /// The contracts with a changed slot, in order.
    pub fn contracts(&self) -> impl Iterator<Item = Address> + '_ {
        self.writes
            .chunk_by(|a, b| a.change.address == b.change.address)
            .map(|writes| writes[0].change.address)
    }
}

impl Checked<TempoHardfork> for Diff {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// A storage handler, such as a contract's field, whose change a [`Diff`] tells: a value's own
/// change, or the handlers of a mapping's changed entries to walk further. A struct's handler has
/// a handler per field, so its change is its fields' changes.
pub trait Changed {
    type Change;

    /// What the step changed of it.
    fn changed(&self, diff: &Diff) -> Self::Change;
}

/// The value's change, `None` if the step left its bits as they were. The value fits in one slot.
impl<T: Storable> Changed for Slot<T> {
    type Change = Option<Change<T>>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        let held = create_packed_element_mask(self.offset().unwrap_or(0), T::BYTES);
        diff.writes
            .binary_search_by_key(&(self.address(), self.slot()), Write::key)
            .ok()
            .map(|index| &diff.writes[index])
            .filter(|write| !((write.change.before ^ write.change.after) & held).is_zero())
            .map(|write| Change {
                before: value(write.change.before, self.ctx()),
                after: value(write.change.after, self.ctx()),
            })
    }
}

/// The handler of each entry the step wrote under, by key, in key order, to walk further.
impl<K: StorageKey + FromWord, V: StorableType> Changed for Mapping<K, V> {
    type Change = Vec<(K, V::Handler)>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        let bound = |key, value_slot| MappingEntry {
            address: self.address(),
            base_slot: self.slot(),
            key,
            value_slot,
        };
        diff.entries
            .range(bound(U256::ZERO, U256::ZERO)..=bound(U256::MAX, U256::MAX))
            .map(|entry| {
                (
                    K::from_word(entry.key).expect("a hashed key decodes as its type"),
                    V::handle(entry.value_slot, LayoutCtx::FULL, entry.address),
                )
            })
            .collect()
    }
}

/// A value before and after a step.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change<V> {
    pub before: V,
    pub after: V,
}

/// A changed slot of a protocol contract, and where its layout holds it.
#[derive(Debug)]
struct Write {
    /// The slot and its words before and after the step.
    change: SlotChange,
    /// The bits of the slot no field holds, `None` when no field holds it.
    unheld: Option<U256>,
}

impl Write {
    /// The contract and slot it writes, which a [`Diff`] sorts its writes by.
    fn key(&self) -> (Address, U256) {
        (self.change.address, self.change.slot)
    }

    /// `change` traced through `keys` to its field, recording the mapping entries it lies under.
    fn new(
        change: SlotChange,
        keys: &SlotKeys,
        fields: &[FieldLayout],
        entries: &mut BTreeSet<MappingEntry>,
    ) -> Self {
        // Whether the hop last taken was a mapping's.
        let (mut at, mut mapped) = (change.slot, false);
        for hops in 0..=MAX_HOPS {
            if let Some(derivation) = keys.get(&at) {
                (at, mapped) = match derivation {
                    Derivation::Mapping { base, key } => {
                        entries.insert(MappingEntry {
                            address: change.address,
                            base_slot: base,
                            key,
                            value_slot: at,
                        });
                        (base, true)
                    }
                    Derivation::Dynamic { base } => (base, false),
                };
                continue;
            }
            if fields.iter().any(|field| {
                at.checked_sub(field.slot)
                    .is_some_and(|word| word < U256::from(field.layout.slots()))
            }) {
                let held = match (hops, mapped) {
                    // A field's own slot.
                    (0, _) => fields.iter().filter(|field| field.slot == at).try_fold(
                        U256::ZERO,
                        |held, field| match field.layout {
                            Layout::Bytes(n) => {
                                Some(held | create_packed_element_mask(field.offset, n))
                            }
                            Layout::Slots(_) => None,
                        },
                    ),
                    // A mapping's value.
                    (1, true) => fields.iter().find_map(|field| match field.values {
                        Some(Layout::Bytes(n)) if field.slot == at => {
                            Some(create_packed_element_mask(0, n))
                        }
                        _ => None,
                    }),
                    _ => None,
                };
                // No field starting at the slot means it's a later word of a multi-slot field.
                let unheld = held
                    .filter(|held| !held.is_zero())
                    .map_or(U256::ZERO, |held| !held);
                return Self {
                    change,
                    unheld: Some(unheld),
                };
            }
            let Some(base) = keys.last_below(&at).filter(|base| at - base <= MAX_WORDS) else {
                break;
            };
            (at, mapped) = (base, false);
        }
        Self {
            change,
            unheld: None,
        }
    }
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} slot {:#x}", self.change.address, self.change.slot)
    }
}

/// A key of the mapping at `base_slot` that a step wrote under, whose value starts at `value_slot`.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MappingEntry {
    address: Address,
    base_slot: U256,
    key: U256,
    value_slot: U256,
}

/// The single-slot value `word` holds at `ctx`, ignoring the bits outside it.
fn value<V: Storable>(word: U256, ctx: LayoutCtx) -> V {
    const {
        assert!(
            V::SLOTS == 1,
            "only a single-slot value decodes from one word"
        )
    };
    let word = match ctx.packed_offset() {
        None => word & create_element_mask(V::BYTES),
        Some(_) => word,
    };
    // Every primitive decodes from any bits of its width, and loading keeps only those.
    V::load(&PackedSlot(word), U256::ZERO, ctx).expect("a value decodes from any bits of its width")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use tempo_precompiles::{
        stablecoin_dex::StablecoinDEX, storage::slot_keys, tip_fee_manager::TipFeeManager,
        tip20::TIP20Token,
    };
    use tempo_primitives::test_utils::{actors, salts, tokens};

    fn change(address: Address, slot: U256, before: u64, after: u64) -> SlotChange {
        SlotChange {
            address,
            slot,
            before: U256::from(before),
            after: U256::from(after),
        }
    }

    /// The changes of the values `entries` hold, by key.
    fn values<K, V: Storable>(entries: Vec<(K, Slot<V>)>, diff: &Diff) -> Vec<(K, Change<V>)> {
        entries
            .into_iter()
            .map(|(key, value)| (key, value.changed(diff).expect("an entry's value changed")))
            .collect()
    }

    #[test]
    fn writes_are_traced_to_their_fields_and_stray_ones_or_bits_break_the_layout() {
        let ([token_address], [holder, spender, outsider], [book_key]) =
            (tokens(), actors(), salts());
        let (token, manager, dex) = (
            TIP20Token::from_address_unchecked(token_address),
            TipFeeManager::new(),
            StablecoinDEX::new(),
        );
        let tick = -5i16;
        let keys = RefCell::default();
        let (balance, allowance, validator, liquidity, dex_balance, book_key_slot) =
            slot_keys::record(&keys, || {
                (
                    token.balances[holder].slot(),
                    token.allowances[holder][spender].slot(),
                    manager.validator_tokens[holder].slot(),
                    dex.books[book_key].bids[tick].total_liquidity.slot(),
                    dex.balances[holder][token_address].slot(),
                    dex.book_keys[300].slot(),
                )
            });
        let keys = keys.into_inner();
        let beyond = change(dex.address(), book_key_slot + MAX_WORDS, 0, 1);
        let book = &dex.books[book_key];
        let (tail, best_bid) = (&book.bids[tick].links.tail, &book.best_bid_tick);
        let packed = |offset: Option<usize>, word: u64| {
            U256::from(word) << (8 * offset.expect("a packed field"))
        };
        let stray = change(token_address, U256::from(u64::MAX), 0, 1);
        // `paused` is the only field of its slot, and a validator's token an address.
        let paused = change(token_address, token.paused.slot(), 0, 0x101);
        let validator = SlotChange {
            after: U256::ONE << 160 | U256::from_be_bytes(holder.into_word().0),
            ..change(manager.validator_tokens.address(), validator, 0, 0)
        };
        let diff = Diff::new(
            &[
                change(token_address, token.total_supply.slot(), 10, 15),
                SlotChange {
                    after: U256::MAX,
                    ..change(token_address, balance, 1, 0)
                },
                change(token_address, allowance, 0, 3),
                change(token_address, balance + U256::from(2), 0, 1),
                paused,
                stray,
                validator,
                SlotChange {
                    address: outsider,
                    ..stray
                },
                change(dex.address(), liquidity, 0, 7),
                SlotChange {
                    after: U256::ONE | packed(tail.offset(), 2),
                    ..change(dex.address(), tail.slot(), 1, 0)
                },
                SlotChange {
                    before: packed(best_bid.offset(), u64::from(i16::MIN as u16)),
                    after: packed(best_bid.offset(), u64::from(tick as u16)),
                    ..change(dex.address(), best_bid.slot(), 0, 0)
                },
                change(dex.address(), dex_balance, 4, 0),
                change(dex.address(), book_key_slot, 0, 1),
                beyond,
            ],
            &keys,
        );
        assert_eq!(
            diff.contracts().collect::<Vec<_>>(),
            [
                token_address,
                dex.address(),
                manager.validator_tokens.address()
            ]
        );
        let violations: Vec<_> = diff
            .check()
            .into_iter()
            .map(|v| (v.id, v.subject))
            .collect();
        assert_eq!(
            violations,
            [paused, stray, beyond, validator]
                .map(|c| (LAYOUT.into(), format!("{} slot {:#x}", c.address, c.slot)))
        );

        assert_eq!(
            token.total_supply.changed(&diff),
            Some(Change {
                before: U256::from(10),
                after: U256::from(15)
            })
        );
        assert_eq!(
            values(token.balances.changed(&diff), &diff),
            [(
                holder,
                Change {
                    before: U256::from(1),
                    after: U256::MAX
                }
            )]
        );
        assert_eq!(token.supply_cap.changed(&diff), None);
        assert_eq!(
            token.paused.changed(&diff),
            Some(Change {
                before: false,
                after: true
            })
        );
        assert_eq!(
            values(manager.validator_tokens.changed(&diff), &diff),
            [(
                holder,
                Change {
                    before: Address::ZERO,
                    after: holder
                }
            )]
        );
        let [(owner, spenders)]: [_; 1] = token.allowances.changed(&diff).try_into().unwrap();
        assert_eq!(owner, holder);
        assert_eq!(
            values(spenders.changed(&diff), &diff),
            [(
                spender,
                Change {
                    before: U256::ZERO,
                    after: U256::from(3)
                }
            )]
        );

        let [(key, book)]: [_; 1] = dex.books.changed(&diff).try_into().unwrap();
        assert_eq!(key, book_key);
        assert_eq!(
            book.best_bid_tick.changed(&diff),
            Some(Change {
                before: i16::MIN,
                after: tick
            })
        );
        assert_eq!(book.base.changed(&diff), None);
        assert!(book.asks.changed(&diff).is_empty());
        let [(key, level)]: [_; 1] = book.bids.changed(&diff).try_into().unwrap();
        assert_eq!(key, tick);
        assert_eq!(
            level.total_liquidity.changed(&diff),
            Some(Change {
                before: 0,
                after: 7
            })
        );
        assert_eq!(
            level.links.tail.changed(&diff),
            Some(Change {
                before: 0,
                after: 2
            })
        );
        // Its slot changed, but not its bits.
        assert_eq!(level.links.head.changed(&diff), None);
        let [(owner, balances)]: [_; 1] = dex.balances.changed(&diff).try_into().unwrap();
        assert_eq!(owner, holder);
        assert_eq!(
            values(balances.changed(&diff), &diff),
            [(
                token_address,
                Change {
                    before: 4,
                    after: 0
                }
            )]
        );
    }
}
