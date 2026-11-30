//! A step's writes to protocol contracts' storage, each traced to the field of the contract's
//! layout that holds it, so a check iterates exactly what the step changed.
//!
//! A hashed slot is traced through the derivations the storage types recorded while the step ran
//! ([`SlotKeys`]): a mapping value to its key and the mapping's slot, dynamic data to the slot it
//! hangs off, and a later word of a struct or array to the recorded slot it starts at.

use std::fmt;

use alloy_primitives::{Address, U256};
use invariants_core::{SlotChange, check, ensure};
use tempo_contracts::precompiles::{STABLECOIN_DEX_ADDRESS, TIP_FEE_MANAGER_ADDRESS};
use tempo_precompiles::{
    stablecoin_dex,
    storage::{
        FieldLayout, FromWord, Layout, Mapping, Slot, StorableType,
        packing::{create_element_mask, extract_from_word},
        slot_keys::{Derivation, SlotKeys},
    },
    tip_fee_manager, tip20,
};
use tempo_primitives::is_tip20_prefix;

use crate::{Check, Checked, TempoHardfork, Verdict};

pub const LAYOUT: &str = "TEMPO-STORAGE-LAYOUT";

/// How many words below a slot the struct or array holding it may start.
const MAX_WORDS: u64 = 256;
/// How many hops a slot may be from a field's own slot, such as a word of a struct in a mapping
/// inside a struct in a mapping.
const MAX_HOPS: usize = 8;

pub const CHECKS: &[Check<Diff>] = &[check! {
    id: LAYOUT,
    doc: "Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and holds nothing outside its fields.",
    over: |diff: &Diff| diff.writes.iter(),
    judge: |_, write| match write.location {
        None => Some(Verdict::Broken(format!(
            "{} -> {}: no field of the layout holds it",
            write.change.before, write.change.after
        ))),
        Some(_) => ensure!(
            (write.change.after & write.unheld).is_zero(),
            "{:#x} holds bits {:#x} outside its fields",
            write.change.after,
            write.change.after & write.unheld
        ),
    },
}];

/// A step's changed slots of protocol contracts, each with where its contract's layout holds it.
#[derive(Debug)]
pub struct Diff {
    /// Sorted by contract.
    writes: Vec<Write>,
}

impl Diff {
    /// The protocol contracts' slots among `changes`, traced through `keys`, the derivations
    /// recorded while they were made. Slots of other contracts are left out.
    pub fn new(changes: &[SlotChange], keys: &SlotKeys) -> Self {
        let mut writes: Vec<Write> = changes
            .iter()
            .filter_map(|change| {
                let fields = layout(change.address)?;
                let location = locate(change.slot, keys, fields);
                Some(Write {
                    change: *change,
                    location,
                    unheld: location.map_or(U256::ZERO, |location| unheld(location, fields)),
                })
            })
            .collect();
        writes.sort_by_key(|write| write.change.address);
        Self { writes }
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

/// A storage handler, such as a contract's field, whose change a [`Diff`] tells. Bits outside a
/// value's field are left out; [`LAYOUT`] flags them.
pub trait Changed {
    type Change;

    /// What the step changed of it.
    fn changed(&self, diff: &Diff) -> Self::Change;
}

/// The value's change, `None` if the step left its slot as it was.
impl<T: StorableType + FromWord> Changed for Slot<T> {
    type Change = Option<Change<T>>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        diff.writes
            .iter()
            .find(|write| {
                write.change.address == self.address()
                    && write.location == Some(Location::Field(self.slot()))
            })
            .map(|write| write.decode(self.ctx().packed_offset().unwrap_or(0)))
    }
}

/// The values' changes, by key, for every key whose value the step changed.
impl<K: StorableType + FromWord, V: StorableType + FromWord> Changed for Mapping<K, V> {
    type Change = Vec<(K, Change<V>)>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        diff.writes
            .iter()
            .filter_map(|write| match write.location? {
                Location::Value { root, key }
                    if write.change.address == self.address() && root == self.slot() =>
                {
                    Some((primitive_at(key, 0), write.decode(0)))
                }
                _ => None,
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
    /// `None` when no field of the layout holds it.
    location: Option<Location>,
    /// The bits of the slot no field holds.
    unheld: U256,
}

impl Write {
    /// The change to the field at byte `offset` of the slot.
    fn decode<V: StorableType + FromWord>(&self, offset: usize) -> Change<V> {
        Change {
            before: primitive_at(self.change.before, offset),
            after: primitive_at(self.change.after, offset),
        }
    }
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} slot {:#x}", self.change.address, self.change.slot)
    }
}

/// Where a field holds a slot, as far as [`Changed`] addresses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    /// A field's own slot.
    Field(U256),
    /// The value a mapping at `root` holds for `key`, the word it was hashed as.
    Value { root: U256, key: U256 },
    /// Any slot further from its field, such as a nested mapping's value or a struct's word.
    Nested,
}

/// The storage layout of the protocol contract at `address`, `None` for any other contract.
fn layout(address: Address) -> Option<&'static [FieldLayout]> {
    if is_tip20_prefix(address) {
        Some(tip20::slots::FIELDS)
    } else if address == TIP_FEE_MANAGER_ADDRESS {
        Some(tip_fee_manager::slots::FIELDS)
    } else if address == STABLECOIN_DEX_ADDRESS {
        Some(stablecoin_dex::slots::FIELDS)
    } else {
        None
    }
}

/// Where `fields` hold `slot`, traced back through `keys`. `None` when no field holds it.
fn locate(slot: U256, keys: &SlotKeys, fields: &[FieldLayout]) -> Option<Location> {
    // The key of the hop last taken, when it was a mapping's.
    let (mut at, mut key) = (slot, None);
    for hops in 0..=MAX_HOPS {
        if let Some(derivation) = keys.get(&at) {
            (at, key) = match derivation {
                Derivation::Mapping { base, key } => (base, Some(key)),
                Derivation::Dynamic { base } => (base, None),
            };
            continue;
        }
        if fields.iter().any(|field| {
            at.checked_sub(field.slot)
                .is_some_and(|word| word < U256::from(field.layout.slots()))
        }) {
            return Some(match (hops, key) {
                (0, _) => Location::Field(at),
                (1, Some(key)) => Location::Value { root: at, key },
                _ => Location::Nested,
            });
        }
        (at, key) = (1..=MAX_WORDS).find_map(|word| {
            let base = at.checked_sub(U256::from(word))?;
            keys.get(&base).map(|_| (base, None))
        })?;
    }
    None
}

/// The bits of a slot at `location` that no field holds: those outside the primitives packed
/// into a field's own slot, or outside a mapping's primitive value. None elsewhere, such as in
/// a struct's or an array's words.
fn unheld(location: Location, fields: &[FieldLayout]) -> U256 {
    let bytes = |offset: usize, n: usize| create_element_mask(n) << (offset * 8);
    let held =
        match location {
            Location::Field(root) => fields.iter().filter(|field| field.slot == root).try_fold(
                U256::ZERO,
                |held, field| match field.layout {
                    Layout::Bytes(n) => Some(held | bytes(field.offset, n)),
                    Layout::Slots(_) => None,
                },
            ),
            Location::Value { root, .. } => fields.iter().find_map(|field| match field.values {
                Some(Layout::Bytes(n)) if field.slot == root => Some(bytes(0, n)),
                _ => None,
            }),
            Location::Nested => None,
        };
    // No field starting at a field's slot leaves it to a multi-slot field's later words.
    held.filter(|held| !held.is_zero())
        .map_or(U256::ZERO, |held| !held)
}

/// The primitive at byte `offset` of `word`, ignoring the bits outside it.
fn primitive_at<V: StorableType + FromWord>(word: U256, offset: usize) -> V {
    extract_from_word(word, offset, V::BYTES).expect("a field's bytes decode as its type")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use tempo_precompiles::{
        storage::{StorageKey, slot_keys},
        tip_fee_manager::TipFeeManager,
        tip20::TIP20Token,
    };

    const TOKEN: Address = Address::new([
        0x20, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]);
    const HOLDER: Address = Address::repeat_byte(0x11);

    fn change(slot: U256, before: u64, after: u64) -> SlotChange {
        SlotChange {
            address: TOKEN,
            slot,
            before: U256::from(before),
            after: U256::from(after),
        }
    }

    #[test]
    fn writes_are_traced_to_their_fields_and_stray_ones_or_stray_bits_break_the_layout() {
        let (token, fees) = (
            TIP20Token::from_address_unchecked(TOKEN),
            TipFeeManager::new(),
        );
        let keys = RefCell::default();
        let (balance, allowance, validator) = slot_keys::record(&keys, || {
            (
                HOLDER.mapping_slot(token.balances.slot()),
                Address::ZERO.mapping_slot(HOLDER.mapping_slot(token.allowances.slot())),
                HOLDER.mapping_slot(fees.validator_tokens.slot()),
            )
        });
        let keys = keys.into_inner();
        let stray = change(U256::from(u64::MAX), 0, 1);
        // `paused` is the only field of its slot, and a validator's token an address.
        let paused = change(token.paused.slot(), 0, 0x101);
        let validator = SlotChange {
            address: fees.validator_tokens.address(),
            after: U256::ONE << 160 | U256::from_be_bytes(HOLDER.into_word().0),
            ..change(validator, 0, 0)
        };
        let diff = Diff::new(
            &[
                change(token.total_supply.slot(), 10, 15),
                SlotChange {
                    after: U256::MAX,
                    ..change(balance, 1, 0)
                },
                change(allowance, 0, 3),
                change(balance + U256::from(2), 0, 1),
                paused,
                stray,
                validator,
                SlotChange {
                    address: Address::repeat_byte(0x33),
                    ..stray
                },
            ],
            &keys,
        );
        assert_eq!(
            locate(balance + U256::from(2), &keys, tip20::slots::FIELDS),
            Some(Location::Nested)
        );
        assert_eq!(
            diff.contracts().collect::<Vec<_>>(),
            [TOKEN, fees.validator_tokens.address()]
        );
        let violations: Vec<_> = diff
            .check()
            .into_iter()
            .map(|v| (v.id, v.subject))
            .collect();
        assert_eq!(
            violations,
            [paused, stray, validator]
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
            token.balances.changed(&diff),
            [(
                HOLDER,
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
            fees.validator_tokens.changed(&diff),
            [(
                HOLDER,
                Change {
                    before: Address::ZERO,
                    after: HOLDER
                }
            )]
        );
    }
}
