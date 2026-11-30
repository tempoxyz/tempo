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

use crate::{Check, Checked, TempoHardfork};

pub const LAYOUT: &str = "TEMPO-STORAGE-LAYOUT";

/// How many words below a slot the struct or array holding it may start.
const MAX_WORDS: u64 = 256;
/// How many hops a slot may be from a field's own slot, such as a word of a struct in a mapping
/// inside a struct in a mapping.
const MAX_HOPS: usize = 8;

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
            .find(|w| {
                w.change.address == self.address()
                    && w.location == Some(Location::Field(self.slot()))
            })
            .map(|w| w.decode(self.ctx().packed_offset().unwrap_or(0)))
    }
}

/// The values' changes, by key, for every key whose value the step changed.
impl<K: StorableType + FromWord, V: StorableType + FromWord> Changed for Mapping<K, V> {
    type Change = Vec<(K, Change<V>)>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        diff.writes
            .iter()
            .filter_map(|w| match w.location? {
                Location::Value { root, key }
                    if w.change.address == self.address() && root == self.slot() =>
                {
                    Some((field(key, 0), w.decode(0)))
                }
                _ => None,
            })
            .collect()
    }
}

/// A value before and after a step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Change<V> {
    pub before: V,
    pub after: V,
}

/// A changed slot of a protocol contract, and where its layout holds it.
#[derive(Debug)]
struct Write {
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
            before: field(self.change.before, offset),
            after: field(self.change.after, offset),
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

pub const CHECKS: &[Check<Diff>] = &[check! {
    id: LAYOUT,
    doc: "Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and holds nothing outside its fields.",
    over: |diff: &Diff| diff.writes.iter(),
    judge: |_, write| match write.location {
        None => ensure!(false, "{} -> {}: no field of the layout holds it", write.change.before, write.change.after),
        Some(_) => ensure!(
            (write.change.after & write.unheld).is_zero(),
            "{:#x} holds bits {:#x} outside its fields",
            write.change.after,
            write.change.after & write.unheld
        ),
    },
}];

impl Checked<TempoHardfork> for Diff {
    const CHECKS: &'static [Check<Self>] = CHECKS;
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
            Location::Value { root, .. } => match fields.iter().find(|field| field.slot == root) {
                Some(FieldLayout {
                    values: Some(Layout::Bytes(n)),
                    ..
                }) => Some(bytes(0, *n)),
                _ => None,
            },
            Location::Nested => None,
        };
    held.filter(|held| !held.is_zero())
        .map_or(U256::ZERO, |held| !held)
}

/// The primitive at byte `offset` of `word`, ignoring the bits outside it.
fn field<V: StorableType + FromWord>(word: U256, offset: usize) -> V {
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
    fn writes_are_traced_to_their_fields_and_a_stray_one_is_unmapped() {
        let token = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let (balance, allowance) = slot_keys::record(&keys, || {
            (
                HOLDER.mapping_slot(token.balances.slot()),
                Address::ZERO.mapping_slot(HOLDER.mapping_slot(token.allowances.slot())),
            )
        });
        let keys = keys.into_inner();
        let stray = change(U256::from(u64::MAX), 0, 1);
        let other = SlotChange {
            address: Address::repeat_byte(0x33),
            ..stray
        };
        let diff = Diff::new(
            &[
                change(token.total_supply.slot(), 10, 15),
                change(balance, 1, 6),
                change(allowance, 0, 3),
                change(balance + U256::from(2), 0, 1),
                stray,
                other,
            ],
            &keys,
        );
        assert_eq!(
            locate(balance + U256::from(2), &keys, tip20::slots::FIELDS),
            Some(Location::Nested)
        );
        assert_eq!(diff.contracts().collect::<Vec<_>>(), [TOKEN]);
        let violations = diff.check();
        assert_eq!(violations.len(), 1);
        assert_eq!(
            (violations[0].id.as_ref(), violations[0].subject.clone()),
            (LAYOUT, format!("{TOKEN} slot {:#x}", u64::MAX))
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
                    after: U256::from(6)
                }
            )]
        );
        assert_eq!(token.supply_cap.changed(&diff), None);
    }

    #[test]
    fn bits_outside_a_slots_fields_break_the_layout_and_are_left_out_of_its_values() {
        let (token, fees) = (
            TIP20Token::from_address_unchecked(TOKEN),
            TipFeeManager::new(),
        );
        let keys = RefCell::default();
        let (balance, validator) = slot_keys::record(&keys, || {
            (
                HOLDER.mapping_slot(token.balances.slot()),
                HOLDER.mapping_slot(fees.validator_tokens.slot()),
            )
        });
        // `paused` is the only field of its slot, and a validator's token an address.
        let wide = U256::ONE << 160 | U256::from_be_bytes(HOLDER.into_word().0);
        let changes = [
            change(token.paused.slot(), 0, 0x101),
            SlotChange {
                address: fees.validator_tokens.address(),
                after: wide,
                ..change(validator, 0, 0)
            },
            SlotChange {
                after: U256::MAX,
                ..change(balance, 0, 0)
            },
        ];
        let diff = Diff::new(&changes, &keys.into_inner());
        let broken: Vec<_> = diff.check().into_iter().map(|v| v.subject).collect();
        assert_eq!(
            broken,
            [&changes[0], &changes[1]].map(|c| format!("{} slot {:#x}", c.address, c.slot))
        );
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
