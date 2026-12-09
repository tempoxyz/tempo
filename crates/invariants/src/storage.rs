//! A step's writes to protocol contracts' storage, each traced to the field of the contract's
//! layout that holds it, so a check iterates exactly what the step changed.
//!
//! A hashed slot is traced through the derivations the storage types recorded while the step ran
//! ([`SlotKeys`]): a mapping value to its key and the mapping's slot, dynamic data to the slot it
//! hangs off, and a later word of a value to the recorded slot it starts at.

use std::{collections::BTreeSet, fmt, ops::Deref, sync::Arc};

use alloy_primitives::{Address, B256, U256};
use invariants_core::{Effects, SlotChange, check, ensure};
use tempo_precompiles::{
    StorageLayout,
    storage::{
        FieldLayout, FromWord, Layout, LayoutCtx, Mapping, Slot, Storable, StorableType,
        StorageKey,
        bytes_like::BytesLikeHandler,
        packing::{PackedSlot, create_element_mask, create_packed_element_mask},
        slot_keys::{Derivation, SlotKeys},
        vec::VecHandler,
    },
};

pub use crate::Change;
use crate::{Check, Checked, Ran, TempoHardfork, Verdict};

pub const LAYOUT: &str = "TEMPO-STORAGE-LAYOUT";

/// How far below a word its value may start, while stray slots lie far beyond any derived one.
const MAX_WORDS: U256 = U256::from_limbs([u64::MAX, 0, 0, 0]);
/// How many derivations and word offsets a slot may be from its field's slot.
const MAX_HOPS: usize = 8;

pub const CHECKS: &[Check<Diff>] = &[check! {
    id: LAYOUT,
    doc: "Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and a step sets no bits of a field's own slot or a mapping's value outside its fields.",
    over: |diff: &Diff| diff.writes.iter(),
    judge: |_, write| match write.unheld {
        None => Some(Verdict::Broken(format!(
            "{} -> {}: no field of the layout holds it",
            write.change.before, write.change.after
        ))),
        // A pre-state's bits outside fields are kept by a packed field's write and cleared by a
        // full-slot one.
        Some(unheld) => ensure!(
            (write.change.after & !write.change.before & unheld).is_zero(),
            "{:#x} -> {:#x} sets bits outside its fields",
            write.change.before,
            write.change.after
        ),
    },
}];

/// A step's changed slots of protocol contracts, each with where its contract's layout holds it.
/// Derefs to the step's [`Effects`].
#[derive(Debug)]
pub struct Diff {
    /// Sorted by contract and slot, one per slot.
    writes: Vec<Write>,
    /// The mapping entries and dynamic data words the writes lie under, at any depth.
    entries: BTreeSet<Entry>,
    /// What the step did.
    effects: Arc<Effects<Ran>>,
}

impl Diff {
    /// The slots among the step's changes (each slot once) of the protocol contracts for which
    /// `runs` holds, such as the precompiles the step's chain runs, traced through `keys`.
    pub fn new(
        effects: impl Into<Arc<Effects<Ran>>>,
        keys: &SlotKeys,
        runs: impl Fn(&Address) -> bool,
    ) -> Self {
        let effects = effects.into();
        let mut entries = BTreeSet::new();
        let mut writes: Vec<Write> = effects
            .changes
            .iter()
            .filter(|change| runs(&change.address))
            .filter_map(|change| {
                let layout = tempo_precompiles::storage_layout(change.address)?;
                Some(match layout {
                    StorageLayout::Fields(fields) => {
                        Write::from_fields(*change, keys, fields, &mut entries)
                    }
                    StorageLayout::AddressKeyed { value_bytes } => {
                        Write::from_address_keyed(*change, value_bytes)
                    }
                })
            })
            .collect();
        writes.sort_unstable_by_key(Write::key);
        Self {
            writes,
            entries,
            effects,
        }
    }

    /// The contracts with a changed slot, in order.
    pub fn contracts(&self) -> impl Iterator<Item = Address> + '_ {
        self.writes
            .chunk_by(|a, b| a.change.address == b.change.address)
            .map(|writes| writes[0].change.address)
    }

    /// Changed entries of an address-keyed precompile such as `STORAGE_CREDITS_ADDRESS`, in
    /// account order. Stray slots with non-zero upper 12 bytes are omitted.
    pub fn address_keyed<V: Storable>(
        &self,
        contract: Address,
    ) -> impl Iterator<Item = (Address, Change<V>)> + '_ {
        let start = self
            .writes
            .partition_point(|write| write.change.address < contract);
        self.writes[start..]
            .iter()
            .take_while(move |write| write.change.address == contract)
            .filter(|write| is_address_slot(write.change.slot))
            .map(|write| {
                (
                    Address::from_word(B256::from(write.change.slot)),
                    Change {
                        before: value(write.change.before, LayoutCtx::FULL),
                        after: value(write.change.after, LayoutCtx::FULL),
                    },
                )
            })
    }

    /// The write to `address`'s `slot`, `None` if the step left it as it was.
    fn write(&self, address: Address, slot: U256) -> Option<&Write> {
        self.writes
            .binary_search_by_key(&(address, slot), Write::key)
            .ok()
            .map(|index| &self.writes[index])
    }

    /// The word `address`'s `slot` held before the step, `None` if the step left it as it was.
    pub(crate) fn word_before(&self, address: Address, slot: U256) -> Option<U256> {
        self.write(address, slot).map(|write| write.change.before)
    }

    /// Storage writes on `contract` when it is running as a precompile.
    pub(crate) fn contract_writes(
        &self,
        contract: Address,
    ) -> impl Iterator<Item = &SlotChange> + '_ {
        let start = self
            .writes
            .partition_point(|write| write.change.address < contract);
        self.writes[start..]
            .iter()
            .take_while(move |write| write.change.address == contract)
            .map(|write| &write.change)
    }

    /// Storage write on `contract` at `slot` when `contract` is running as a precompile.
    pub(crate) fn contract_write(&self, contract: Address, slot: U256) -> Option<&SlotChange> {
        self.write(contract, slot).map(|write| &write.change)
    }

    /// The entries the step wrote under `address`'s mapping or data at `base_slot`, in order.
    fn entries(&self, address: Address, base_slot: U256) -> impl Iterator<Item = &Entry> {
        let bound = |key| Entry {
            address,
            base_slot,
            key,
            value_slot: key,
        };
        self.entries.range(bound(U256::ZERO)..=bound(U256::MAX))
    }
}

impl Deref for Diff {
    type Target = Effects<Ran>;

    fn deref(&self) -> &Effects<Ran> {
        &self.effects
    }
}

impl Checked<TempoHardfork> for Diff {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// A storage handler, such as a contract's field, whose change a [`Diff`] tells: a value's own
/// change, or the entries of a mapping or vec the step wrote under, to walk further. A struct's
/// handler has a handler per field, so its change is its fields' changes.
pub trait Changed {
    type Change;

    /// What the step changed of it.
    fn changed(&self, diff: &Diff) -> Self::Change;
}

/// The value's change, `None` if the step left the bits its contract loads it from as they were:
/// the whole word for a full-slot value, its own bytes for a packed one. The value fits in one
/// slot.
impl<T: Storable> Changed for Slot<T> {
    type Change = Option<Change<T>>;

    fn changed(&self, diff: &Diff) -> Self::Change {
        let held = self.offset().map_or(U256::MAX, |offset| {
            create_packed_element_mask(offset, T::BYTES)
        });
        diff.write(self.address(), self.slot())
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
        diff.entries(self.address(), self.slot())
            .map(|entry| {
                (
                    K::from_word(entry.key).expect("a hashed key decodes as its type"),
                    V::handle(entry.value_slot, LayoutCtx::FULL, entry.address),
                )
            })
            .collect()
    }
}

/// The length's change, and the index of each element the step wrote under, in order, to walk
/// further. Packed elements share a slot, so an element listed may have kept its bits.
impl<T: Storable> Changed for VecHandler<T> {
    type Change = (Option<Change<U256>>, Vec<usize>);

    fn changed(&self, diff: &Diff) -> Self::Change {
        let mut indices: Vec<usize> = diff
            .entries(self.address(), self.len_slot())
            // No element of a vec at most `u32::MAX` long lies so far out that `indices_at` overflows.
            .filter(|entry| entry.key <= U256::from(usize::MAX / 32))
            .flat_map(|entry| Self::indices_at(entry.key.to()))
            .collect();
        indices.dedup();
        let len = Slot::<U256>::new(self.len_slot(), self.address()).changed(diff);
        (len, indices)
    }
}

/// Whether the step changed the value: its slot or, when long, its data.
impl<T: Storable> Changed for BytesLikeHandler<T> {
    type Change = bool;

    fn changed(&self, diff: &Diff) -> Self::Change {
        diff.write(self.address(), self.base_slot()).is_some()
            || diff
                .entries(self.address(), self.base_slot())
                .next()
                .is_some()
    }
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

    /// `change` traced through `keys` to its field, recording the entries it lies under.
    fn from_fields(
        change: SlotChange,
        keys: &SlotKeys,
        fields: &[FieldLayout],
        entries: &mut BTreeSet<Entry>,
    ) -> Self {
        // Whether the hop last taken was a mapping's, and how many words it stepped down.
        let (mut at, mut mapped, mut offset) = (change.slot, false, U256::ZERO);
        // The word of the value the last mapping hop left, past its value slot.
        let mut value_word = U256::ZERO;
        for hops in 0..=MAX_HOPS {
            if let Some(derivation) = keys.get(&at) {
                let (base, key, by_key) = match derivation {
                    Derivation::Mapping { base, key } => (base, key, true),
                    Derivation::Dynamic { base } => (base, offset, false),
                };
                if by_key {
                    value_word = offset;
                }
                entries.insert(Entry {
                    address: change.address,
                    base_slot: base,
                    key,
                    value_slot: at,
                });
                (at, mapped, offset) = (base, by_key, U256::ZERO);
                continue;
            }
            if fields.iter().any(|field| {
                at.checked_sub(field.slot)
                    .is_some_and(|offset| offset < U256::from(field.layout.slots()))
            }) {
                // A field's mapping holds only the words its values span. Values of nested
                // mappings are judged only as the outer value they lie in.
                if mapped
                    && fields.iter().any(|field| {
                        field.slot == at
                            && field
                                .values
                                .is_some_and(|values| value_word >= U256::from(values.slots()))
                    })
                {
                    break;
                }
                // `None` when every bit is held, as by a later word of a multi-slot field.
                let held = match (hops, mapped) {
                    // A field's own slot.
                    (0, _) => fields
                        .iter()
                        .filter(|field| field.slot == at)
                        .map(|field| match (field.layout, field.values) {
                            // A mapping's slot only seeds its entries' slots.
                            (_, Some(_)) => Some(U256::ZERO),
                            (Layout::Bytes(n), None) => {
                                Some(create_packed_element_mask(field.offset, n))
                            }
                            (Layout::Slots(_), None) => None,
                        })
                        .reduce(|a, b| Some(a? | b?))
                        .flatten(),
                    // A mapping's value.
                    (1, true) => fields.iter().find_map(|field| match field.values {
                        Some(Layout::Bytes(n)) if field.slot == at => {
                            Some(create_packed_element_mask(0, n))
                        }
                        _ => None,
                    }),
                    _ => None,
                };
                return Self {
                    change,
                    unheld: Some(held.map_or(U256::ZERO, |held| !held)),
                };
            }
            let Some(base) = keys.last_below(&at).filter(|base| at - base <= MAX_WORDS) else {
                break;
            };
            (at, mapped, offset) = (base, false, at - base);
        }
        Self {
            change,
            unheld: None,
        }
    }

    /// `change` in an address-keyed precompile whose slots are left-padded addresses holding
    /// low-order `value_bytes` values.
    fn from_address_keyed(change: SlotChange, value_bytes: usize) -> Self {
        let unheld =
            is_address_slot(change.slot).then(|| !create_packed_element_mask(0, value_bytes));
        Self { change, unheld }
    }
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} slot {:#x}", self.change.address, self.change.slot)
    }
}

/// Whether `slot` is a left-padded 20-byte address (zero in its upper 12 bytes).
pub(crate) fn is_address_slot(slot: U256) -> bool {
    (slot >> (Address::len_bytes() * 8)).is_zero()
}

/// What a step wrote through a slot hashed from `base_slot`, a field or a value within one:
/// - a mapping's entry: `key` is the mapping key, and `value_slot` where its value starts.
/// - a dynamic value's data word: `key` is the word's index, and `value_slot` where data starts.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    address: Address,
    base_slot: U256,
    key: U256,
    value_slot: U256,
}

/// The single-slot value `word` holds at `ctx`, as its contract loads it. A full-slot value its
/// contract fails to load, an integer with bits above its width, keeps only the bits of its width.
pub(crate) fn value<V: Storable>(word: U256, ctx: LayoutCtx) -> V {
    const {
        assert!(
            V::SLOTS == 1,
            "only a single-slot value decodes from one word"
        )
    };
    // Only a full-slot integer with bits above its width fails to load, and the masked word fits.
    V::load(&PackedSlot(word), U256::ZERO, ctx)
        .or_else(|_| {
            V::load(
                &PackedSlot(word & create_element_mask(V::BYTES)),
                U256::ZERO,
                ctx,
            )
        })
        .expect("a value decodes from any bits of its width")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use alloy_primitives::B256;

    use tempo_precompiles::{
        STORAGE_CREDITS_ADDRESS, stablecoin_dex::StablecoinDEX, storage::slot_keys,
        storage_credits::StorageCredits, tip_fee_manager::TipFeeManager, tip20::TIP20Token,
        validator_config_v2::ValidatorConfigV2,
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

    fn post_block(changes: Vec<SlotChange>) -> Effects<Ran> {
        Effects {
            changes,
            logs: Vec::new(),
            calls: None,
            ran: Ran::PostBlock,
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
    fn a_value_decodes_as_its_contract_loads_it() {
        // Any set bit holds a full-slot `bool`, and only its own byte a packed one.
        assert!(value::<bool>(U256::from(0x100), LayoutCtx::FULL));
        assert!(!value::<bool>(U256::from(0x100), LayoutCtx::packed(0)));
        // A full-slot integer too wide to load keeps the bits of its width.
        assert_eq!(value::<u8>(U256::from(0x1ff), LayoutCtx::FULL), 0xff);
    }

    #[test]
    fn a_full_slot_value_changes_with_any_bit_and_a_packed_one_with_its_own() {
        let ([token_address], [holder], [book_key]) = (tokens(), actors(), salts());
        let (token, dex) = (
            TIP20Token::from_address_unchecked(token_address),
            StablecoinDEX::new(),
        );
        let keys = RefCell::default();
        let (role, best_bid) = slot_keys::record(&keys, || {
            (
                token.roles[holder][B256::ZERO].slot(),
                dex.books[book_key].best_bid_tick.clone(),
            )
        });
        let role = Slot::<bool>::new(role, token_address);
        let beside = best_bid.offset().expect("a packed field") + 2;
        let diff = Diff::new(
            post_block(vec![
                // A role the contract loads as held, then cleared.
                change(token_address, role.slot(), 0x100, 0),
                // The best ask's bits beside the best bid's.
                SlotChange {
                    after: U256::ONE << (8 * beside),
                    ..change(dex.address(), best_bid.slot(), 0, 0)
                },
            ]),
            &keys.into_inner(),
            |_| true,
        );
        assert_eq!(
            role.changed(&diff),
            Some(Change {
                before: true,
                after: false
            })
        );
        assert_eq!(best_bid.changed(&diff), None);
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
        let active_indices = ValidatorConfigV2::new().active_indices;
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
        let active_data = slot_keys::record(&keys, || active_indices.data_slot());
        let logo_data = slot_keys::record(&keys, || {
            VecHandler::<u8>::new(token.logo_uri.base_slot(), token_address).data_slot()
        });
        let keys = keys.into_inner();
        let element = &active_indices[6];
        let beyond = change(dex.address(), book_key_slot + MAX_WORDS, 0, 1);
        let book = &dex.books[book_key];
        let (tail, best_bid) = (&book.bids[tick].links.tail, &book.best_bid_tick);
        let packed = |offset: Option<usize>, word: u64| {
            U256::from(word) << (8 * offset.expect("a packed field"))
        };
        let stray = change(token_address, U256::from(u64::MAX), 0, 1);
        // `paused` is the only field of its slot, and a validator's token an address: setting a bit
        // beside them breaks the layout, keeping or clearing one doesn't.
        let paused = change(token_address, token.paused.slot(), 0, 0x101);
        let seed = change(token_address, token.balances.slot(), 0, 1);
        // A balance is one word, while a tick level's liquidity is its second.
        let past_balance = change(token_address, balance + U256::from(2), 0, 1);
        let validator = SlotChange {
            before: U256::from(3) << 160,
            after: U256::ONE << 160 | U256::from_be_bytes(holder.into_word().0),
            ..change(manager.validator_tokens.address(), validator, 0, 0)
        };
        let credit_valid = change(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(holder), 1, 3);
        let credit_stray_slot = change(STORAGE_CREDITS_ADDRESS, U256::ONE << 160, 0, 1);
        let credit_stray_bits = SlotChange {
            after: (U256::ONE << 64) | U256::from(2),
            ..change(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(spender), 0, 0)
        };
        let diff = Diff::new(
            post_block(vec![
                change(token_address, token.total_supply.slot(), 10, 15),
                SlotChange {
                    after: U256::MAX,
                    ..change(token_address, balance, 1, 0)
                },
                change(token_address, allowance, 0, 3),
                past_balance,
                paused,
                seed,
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
                change(active_indices.address(), active_indices.len_slot(), 0, 7),
                SlotChange {
                    after: packed(element.offset(), 9),
                    ..change(active_indices.address(), element.slot(), 0, 0)
                },
                // Past any element, where indices would overflow.
                change(
                    active_indices.address(),
                    active_data + U256::from(usize::MAX / 32 + 1),
                    0,
                    1,
                ),
                change(token_address, token.name.base_slot(), 0, 6),
                change(token_address, logo_data + U256::ONE, 0, 1),
                credit_valid,
                credit_stray_slot,
                credit_stray_bits,
            ]),
            &keys,
            |_| true,
        );
        assert_eq!(
            diff.contracts().collect::<Vec<_>>(),
            [
                STORAGE_CREDITS_ADDRESS,
                token_address,
                active_indices.address(),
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
            [
                credit_stray_bits,
                credit_stray_slot,
                seed,
                paused,
                stray,
                past_balance,
                beyond
            ]
            .map(|c| (LAYOUT.into(), format!("{} slot {:#x}", c.address, c.slot)))
        );
        let mut expected_credits = [
            (
                holder,
                Change {
                    before: 1,
                    after: 3,
                },
            ),
            (
                spender,
                Change {
                    before: 0,
                    after: 2,
                },
            ),
        ];
        expected_credits.sort_by_key(|(account, _)| *account);
        assert_eq!(
            diff.address_keyed::<u64>(STORAGE_CREDITS_ADDRESS)
                .collect::<Vec<_>>(),
            expected_credits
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

        assert_eq!(dex.book_keys.changed(&diff), (None, vec![300]));
        // Index 6 shares its slot with 4, 5 and 7.
        assert_eq!(
            active_indices.changed(&diff),
            (
                Some(Change {
                    before: U256::ZERO,
                    after: U256::from(7)
                }),
                vec![4, 5, 6, 7]
            )
        );
        assert_eq!(
            element.changed(&diff),
            Some(Change {
                before: 0,
                after: 9
            })
        );
        assert_eq!(active_indices[5].changed(&diff), None);
        assert_eq!(
            [&token.name, &token.logo_uri, &token.symbol].map(|text| text.changed(&diff)),
            [true, true, false]
        );
    }
}
