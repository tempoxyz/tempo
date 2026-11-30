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
        FieldLayout, FromWord, Mapping, Slot, Storable, StorableType,
        packing::PackedSlot,
        slot_keys::{Derivation, SlotKeys},
    },
    tip_fee_manager, tip20,
};
use tempo_primitives::is_tip20_prefix;

use crate::{Check, Checked, TempoHardfork};

pub const UNMAPPED: &str = "TEMPO-STORAGE-UNMAPPED";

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
                Some(Write {
                    change: *change,
                    location: locate(change.slot, keys, layout(change.address)?),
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

    /// The change to the value `slot` holds, `None` if the step left its slot as it was.
    pub fn scalar<T: Storable + FromWord>(
        &self,
        slot: &Slot<T>,
    ) -> Result<Option<Change<T>>, Undecodable> {
        self.writes
            .iter()
            .find(|w| {
                w.change.address == slot.address()
                    && w.location == Some(Location::Field(slot.slot()))
            })
            .map(|w| w.decode(|word| T::load(&PackedSlot(word), slot.slot(), slot.ctx())))
            .transpose()
    }

    /// The changes to `mapping`'s values, by key, for every key whose value the step changed.
    pub fn mapping<K: FromWord, V: StorableType + FromWord>(
        &self,
        mapping: &Mapping<K, V>,
    ) -> Result<Vec<(K, Change<V>)>, Undecodable> {
        self.writes
            .iter()
            .filter_map(|w| match w.location? {
                Location::Value { root, key }
                    if w.change.address == mapping.address() && root == mapping.slot() =>
                {
                    Some((w, key))
                }
                _ => None,
            })
            .map(|(w, key)| {
                Ok((
                    K::from_word(key).map_err(|_| w.undecodable())?,
                    w.decode(V::from_word)?,
                ))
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

/// A changed slot whose words do not decode as the type its field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undecodable {
    pub address: Address,
    pub slot: U256,
}

impl fmt::Display for Undecodable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} slot {:#x} does not decode as its field's type",
            self.address, self.slot
        )
    }
}

/// A changed slot of a protocol contract, and where its layout holds it.
#[derive(Debug)]
struct Write {
    change: SlotChange,
    /// `None` when no field of the layout holds it.
    location: Option<Location>,
}

impl Write {
    fn undecodable(&self) -> Undecodable {
        Undecodable {
            address: self.change.address,
            slot: self.change.slot,
        }
    }

    /// The change, each word decoded by `decode`.
    fn decode<V, E>(
        &self,
        decode: impl Fn(U256) -> Result<V, E>,
    ) -> Result<Change<V>, Undecodable> {
        Ok(Change {
            before: decode(self.change.before).map_err(|_| self.undecodable())?,
            after: decode(self.change.after).map_err(|_| self.undecodable())?,
        })
    }
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} slot {:#x}", self.change.address, self.change.slot)
    }
}

/// Where a field holds a slot, as far as the [`Diff`] accessors address it.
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
    id: UNMAPPED,
    doc: "Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout.",
    over: |diff: &Diff| diff.writes.iter(),
    judge: |_, write| ensure!(
        write.location.is_some(),
        "{} -> {}: no field of the layout holds it",
        write.change.before,
        write.change.after
    ),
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use tempo_precompiles::{
        storage::{StorageKey, slot_keys},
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
            (UNMAPPED, format!("{TOKEN} slot {:#x}", u64::MAX))
        );
        assert_eq!(
            diff.scalar(&token.total_supply).unwrap(),
            Some(Change {
                before: U256::from(10),
                after: U256::from(15)
            })
        );
        assert_eq!(
            diff.mapping(&token.balances).unwrap(),
            [(
                HOLDER,
                Change {
                    before: U256::from(1),
                    after: U256::from(6)
                }
            )]
        );
        assert_eq!(diff.scalar(&token.supply_cap).unwrap(), None);
    }

    #[test]
    fn a_value_too_wide_for_its_type_is_undecodable() {
        let reservations = Mapping::<Address, u128>::new(U256::from(3), TOKEN);
        let keys = RefCell::default();
        let slot = slot_keys::record(&keys, || HOLDER.mapping_slot(reservations.slot()));
        let wide = SlotChange {
            after: U256::MAX,
            ..change(slot, 0, 0)
        };
        assert_eq!(
            Diff::new(&[wide], &keys.into_inner()).mapping(&reservations),
            Err(Undecodable {
                address: TOKEN,
                slot
            })
        );
    }
}
