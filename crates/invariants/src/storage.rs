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
    error::{self, TempoPrecompileError},
    stablecoin_dex,
    storage::{
        FieldLayout, FromWord, Mapping, Slot, Storable, StorableType, StorageKey, StorageOps,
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    writes: Vec<Write>,
}

impl Diff {
    /// The protocol contracts' slots among `changes`, traced through `keys`, the derivations
    /// recorded while they were made. Slots of other contracts are left out.
    pub fn new(changes: &[SlotChange], keys: &SlotKeys) -> Self {
        let writes = changes
            .iter()
            .filter_map(|change| {
                let fields = layout(change.address)?;
                Some(Write {
                    change: *change,
                    location: locate(change.slot, keys, fields),
                })
            })
            .collect();
        Self { writes }
    }

    /// The contracts with a changed slot, in order.
    pub fn contracts(&self) -> impl Iterator<Item = Address> + '_ {
        let mut contracts: Vec<Address> = self.writes.iter().map(|w| w.change.address).collect();
        contracts.sort_unstable();
        contracts.dedup();
        contracts.into_iter()
    }

    /// The change to the value `slot` holds, `None` if the step left its slot as it was.
    pub fn scalar<T: Storable>(&self, slot: &Slot<T>) -> Result<Option<Change<T>>, Undecodable> {
        let Some(write) = self.writes.iter().find(|write| {
            write.change.address == slot.address()
                && write
                    .location
                    .as_ref()
                    .is_some_and(|l| l.root == slot.slot() && l.hops.is_empty())
        }) else {
            return Ok(None);
        };
        let decode = |word| {
            T::load(&Word(slot.slot(), word), slot.slot(), slot.ctx())
                .map_err(|_| write.undecodable())
        };
        Ok(Some(Change {
            before: decode(write.change.before)?,
            after: decode(write.change.after)?,
        }))
    }

    /// The changes to `mapping`'s values, by key, for every key whose value the step changed.
    pub fn mapping<K, V>(&self, mapping: &Mapping<K, V>) -> Result<Vec<(K, Change<V>)>, Undecodable>
    where
        K: StorageKey + FromWord,
        V: StorableType + FromWord,
    {
        self.writes
            .iter()
            .filter(|write| write.change.address == mapping.address())
            .filter_map(|write| match write.location.as_ref()? {
                Location { root, hops } if *root == mapping.slot() => match hops[..] {
                    [Hop::Key(key)] => Some((write, key)),
                    _ => None,
                },
                _ => None,
            })
            .map(|(write, key)| {
                let decoded = (
                    K::from_word(key),
                    V::from_word(write.change.before),
                    V::from_word(write.change.after),
                );
                match decoded {
                    (Ok(key), Ok(before), Ok(after)) => Ok((key, Change { before, after })),
                    _ => Err(write.undecodable()),
                }
            })
            .collect()
    }
}

/// A value before and after a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} slot {:#x}", self.change.address, self.change.slot)
    }
}

/// Where a slot sits: a slot of a field, and the hops from it to the slot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Location {
    root: U256,
    hops: Vec<Hop>,
}

/// One step from a slot to a slot derived from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    /// The value of a mapping for this key, as the word it was hashed as.
    Key(U256),
    /// The start of dynamic data.
    Data,
    /// This many words further, inside a struct or array.
    Word(u64),
}

/// One word of storage, answering loads of its own slot only.
struct Word(U256, U256);

impl StorageOps for Word {
    fn store(&mut self, _: U256, _: U256) -> error::Result<()> {
        Err(TempoPrecompileError::Fatal(
            "a recorded word is read-only".into(),
        ))
    }

    fn load(&self, slot: U256) -> error::Result<U256> {
        if slot == self.0 {
            Ok(self.1)
        } else {
            Err(TempoPrecompileError::Fatal(
                "only one word is recorded".into(),
            ))
        }
    }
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
    let mut hops = Vec::new();
    let mut at = slot;
    for _ in 0..=MAX_HOPS {
        if let Some(derivation) = keys.get(&at) {
            let (hop, base) = match derivation {
                Derivation::Mapping { base, key } => (Hop::Key(key), base),
                Derivation::Dynamic { base } => (Hop::Data, base),
            };
            hops.push(hop);
            at = base;
            continue;
        }
        let in_field = |field: &FieldLayout| {
            at.checked_sub(field.slot)
                .is_some_and(|word| word < U256::from(field.layout.slots()))
        };
        if fields.iter().any(in_field) {
            hops.reverse();
            return Some(Location { root: at, hops });
        }
        let (word, base) = (1..=MAX_WORDS).find_map(|word| {
            let base = at.checked_sub(U256::from(word))?;
            keys.get(&base).map(|_| (word, base))
        })?;
        hops.push(Hop::Word(word));
        at = base;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use tempo_precompiles::{storage::slot_keys, tip20::TIP20Token};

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

    /// The slots of `HOLDER`'s balance and allowance to `spender`, and their derivations.
    fn derived(spender: Address) -> (U256, U256, SlotKeys) {
        let token = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let (balance, allowance) = slot_keys::record(&keys, || {
            (
                HOLDER.mapping_slot(token.balances.slot()),
                spender.mapping_slot(HOLDER.mapping_slot(token.allowances.slot())),
            )
        });
        (balance, allowance, keys.into_inner())
    }

    #[test]
    fn a_mapping_value_is_traced_to_its_key_and_a_scalar_to_its_field() {
        let token = TIP20Token::from_address_unchecked(TOKEN);
        let (balance, allowance, keys) = derived(Address::repeat_byte(0x22));
        let diff = Diff::new(
            &[
                change(token.total_supply.slot(), 10, 15),
                change(balance, 1, 6),
                change(allowance, 0, 3),
            ],
            &keys,
        );
        assert_eq!(diff.check(), []);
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

    #[test]
    fn a_struct_word_is_traced_to_the_recorded_slot_it_starts_at() {
        let fields = tip20::slots::FIELDS;
        let (balance, _, keys) = derived(Address::ZERO);
        let location = locate(balance + U256::from(2), &keys, fields).unwrap();
        assert_eq!(location.hops.last(), Some(&Hop::Word(2)));
    }

    #[test]
    fn a_slot_no_field_holds_is_unmapped() {
        let diff = Diff::new(&[change(U256::from(u64::MAX), 0, 1)], &SlotKeys::default());
        let violations = diff.check();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].id, UNMAPPED);
    }

    #[test]
    fn other_contracts_are_left_out() {
        let other = SlotChange {
            address: Address::repeat_byte(0x33),
            ..change(U256::from(u64::MAX), 0, 1)
        };
        assert_eq!(Diff::new(&[other], &SlotKeys::default()), Diff::default());
    }
}
