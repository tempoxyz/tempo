//! How the storage types derived hashed slots, recorded while a runner such as a fuzz harness
//! executes, so the slots a step changed can be traced back to the fields that hold them.
//!
//! Only `slot_keys::record` with the `slot-keys` feature enables recording.

use alloy::primitives::{Address, U256};
use std::collections::BTreeMap;

/// How a hashed slot was derived from the slot it lives under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// `keccak256(key ‖ base)`: the value of the mapping at `base` for `key`, as the word hashed.
    Mapping { base: U256, key: U256 },
    /// `keccak256(base)`: where the data of the dynamic array, bytes or string at `base` starts.
    Dynamic { base: U256 },
}

/// Physical derivations and owner-specific layouts for one storage schema.
/// Replace both the recorder and cached handlers when the schema changes.
#[derive(Debug, Default)]
pub struct SlotKeys {
    derivations: BTreeMap<U256, Derivation>,
    #[cfg(feature = "slot-keys")]
    annotations:
        alloy::primitives::map::AddressMap<alloy::primitives::map::U256Map<Option<Annotation>>>,
}

impl SlotKeys {
    /// Returns the layout at this exact slot, or `None` if missing or conflicting.
    #[cfg(feature = "slot-keys")]
    pub fn annotation(&self, address: Address, slot: U256) -> Option<Annotation> {
        *self.annotations.get(&address)?.get(&slot)?
    }

    /// How `slot` was derived, `None` if no recorded derivation produced it.
    pub fn get(&self, slot: &U256) -> Option<Derivation> {
        self.derivations.get(slot).copied()
    }

    /// The highest derived slot below `slot`, `None` if none is.
    pub fn last_below(&self, slot: &U256) -> Option<U256> {
        self.derivations
            .range(..slot)
            .next_back()
            .map(|(derived, _)| *derived)
    }
}

/// Conversion from a physical storage key to an ABI word.
#[cfg(feature = "slot-keys")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEncoding {
    /// The physical word is canonical.
    Word,
    /// Sign extend this many bytes.
    SignedBytes(u8),
    /// Left align this many bytes.
    FixedBytes(u8),
}

/// Layout at derivation time. Only an observed access establishes whether storage was persistent.
#[cfg(feature = "slot-keys")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Annotation {
    /// Key encoding and value layout. Versioned rows have no single layout.
    Mapping(KeyEncoding, Option<super::Layout>),
    /// Layout of one vector element, before packing.
    Vector(super::Layout),
    /// Long bytes or string payload.
    BytesLike,
}

#[cfg(feature = "slot-keys")]
scoped_tls::scoped_thread_local!(static RECORDER: std::cell::RefCell<SlotKeys>);

/// Records slots derived on this thread during `f`. Cached handlers can skip derivation.
/// Do not borrow `keys` while a storage operation is running.
#[cfg(feature = "slot-keys")]
pub fn record<R>(keys: &std::cell::RefCell<SlotKeys>, f: impl FnOnce() -> R) -> R {
    RECORDER.set(keys, f)
}

/// Tracks that `slot` was derived as `derivation`, when recording.
#[inline]
#[cfg_attr(not(feature = "slot-keys"), expect(unused_variables))]
pub(crate) fn track(slot: U256, derivation: Derivation) {
    #[cfg(feature = "slot-keys")]
    if RECORDER.is_set() {
        RECORDER.with(|keys| keys.borrow_mut().derivations.insert(slot, derivation));
    }
}

#[inline]
#[cfg_attr(not(feature = "slot-keys"), expect(unused_variables))]
pub(super) fn owner(storage: &impl super::StorageOps) -> Option<Address> {
    #[cfg(feature = "slot-keys")]
    {
        storage.persistent_address()
    }
    #[cfg(not(feature = "slot-keys"))]
    {
        None
    }
}

#[cfg(feature = "slot-keys")]
#[inline]
pub(super) fn annotate(owner: Option<Address>, slot: U256, annotation: Annotation) {
    if let Some(address) = owner
        && RECORDER.is_set()
    {
        RECORDER.with(|keys| {
            let mut keys = keys.borrow_mut();
            let layouts = keys.annotations.entry(address).or_default();
            let known = layouts.entry(slot).or_insert(Some(annotation));
            if *known != Some(annotation) {
                *known = None;
            }
        });
    }
}

#[cfg(all(test, feature = "slot-keys"))]
mod tests {
    use super::*;

    use std::{cell::RefCell, fmt::Debug, ops::IndexMut};

    use alloy::primitives::{B256, FixedBytes, I256};
    use proptest::prelude::*;

    use crate::{
        STABLECOIN_DEX_ADDRESS,
        stablecoin_dex::{StablecoinDEX, StablecoinDEXError, slots},
        storage::{
            FromWord, Handler, Layout, LayoutCtx, Mapping, Set, SetHandler, Slot, StorableType,
            StorageCtx, StorageKey, types::vec,
        },
        test_util::setup_storage,
    };

    fn mapping(key: KeyEncoding, value: Layout) -> Option<Annotation> {
        Some(Annotation::Mapping(key, Some(value)))
    }

    #[test]
    fn typed_derivations_preserve_physical_words_and_isolate_owners() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let keys = RefCell::default();
        let base = U256::from(8);
        let tick = -1i16;
        let slot = tick.mapping_slot(base);
        let selector = FixedBytes::<4>::from([1, 2, 3, 4]);
        let nested = selector.mapping_slot(slot);
        record(&keys, || {
            let mut rows = Mapping::<i16, Mapping<FixedBytes<4>, bool>>::new(base, a);
            assert_eq!(rows.at_mut(&tick).at_mut(&selector).slot(), nested);
            assert_eq!(rows.at(&tick).at(&selector).slot(), nested);
            let mut other = Mapping::<u16, U256>::new(base, b);
            assert_eq!(other.index_mut(u16::MAX).slot(), slot);
            assert_eq!(other[u16::MAX].slot(), slot);
        });
        let keys = keys.into_inner();
        assert_eq!(
            keys.get(&slot),
            Some(Derivation::Mapping {
                base,
                key: U256::from(u16::MAX)
            })
        );
        assert_eq!(
            keys.annotation(a, slot),
            mapping(KeyEncoding::SignedBytes(2), Layout::Slots(1))
        );
        assert_eq!(
            keys.annotation(b, slot),
            mapping(KeyEncoding::Word, U256::LAYOUT)
        );
        assert_eq!(
            keys.annotation(a, nested),
            mapping(KeyEncoding::FixedBytes(4), bool::LAYOUT)
        );
        assert_eq!(I256::KEY_ENCODING, KeyEncoding::Word);
        assert_eq!(B256::KEY_ENCODING, KeyEncoding::Word);
        assert_eq!(keys.annotation(b, nested), None);
        assert_eq!(keys.annotation(a, nested + U256::ONE), None);
    }

    #[test]
    fn only_fresh_derivations_supply_layouts() {
        let address = Address::ZERO;
        let cached = Mapping::<Address, bool>::new(U256::ONE, address);
        let keys = RefCell::default();
        let slot = record(&keys, || {
            let slot = cached[address].slot();
            assert_eq!(address.mapping_slot(U256::ONE), slot);
            slot
        });
        assert_eq!(
            keys.borrow().annotation(address, slot),
            mapping(KeyEncoding::Word, bool::LAYOUT)
        );

        let fresh = RefCell::default();
        assert_eq!(record(&fresh, || cached[address].slot()), slot);
        assert_eq!(fresh.borrow().get(&slot), None);
        assert_eq!(fresh.borrow().annotation(address, slot), None);
        assert_eq!(record(&fresh, || address.mapping_slot(U256::ONE)), slot);
        assert!(fresh.borrow().get(&slot).is_some());
        assert_eq!(fresh.borrow().annotation(address, slot), None);
    }

    #[test]
    fn versioned_orders_have_a_known_key_and_no_fixed_footprint() {
        let keys = RefCell::default();
        let (mut storage, _) = setup_storage();
        let id = 7u128;
        let result = record(&keys, || {
            StorageCtx::enter(&mut storage, || StablecoinDEX::new().get_order(id))
        });
        assert_eq!(
            result,
            Err(StablecoinDEXError::order_does_not_exist().into())
        );
        let slot = id.mapping_slot(slots::ORDERS);
        assert_eq!(
            keys.borrow().annotation(STABLECOIN_DEX_ADDRESS, slot),
            Some(Annotation::Mapping(KeyEncoding::Word, None))
        );
    }

    #[test]
    fn bulk_set_deletion_records_the_position_type() {
        let (mut storage, address) = setup_storage();
        let keys = RefCell::default();
        let value = -1i16;
        StorageCtx::enter(&mut storage, || {
            assert!(SetHandler::new(U256::ZERO, address).insert(value).unwrap());
            record(&keys, || {
                Slot::<Set<i16>>::new(U256::ZERO, address).delete().unwrap()
            });
        });
        let position = value.mapping_slot(U256::ONE);
        assert_eq!(
            keys.borrow().annotation(address, position),
            mapping(KeyEncoding::SignedBytes(2), u32::LAYOUT)
        );
    }

    #[test]
    fn bulk_operations_distinguish_vector_elements_from_long_bytes() {
        let (mut storage, address) = setup_storage();
        let writes = RefCell::default();
        let reads = RefCell::default();
        let deletes = RefCell::default();
        StorageCtx::enter(&mut storage, || {
            let mut vector = Slot::new(U256::ONE, address);
            let mut bytes = Slot::new(U256::ZERO, address);
            record(&writes, || {
                vector.write(vec![1u16, 2]).unwrap();
                Slot::new(U256::ONE, address)
                    .t_write("x".repeat(32))
                    .unwrap();
                bytes.write("x".repeat(32)).unwrap();
            });
            record(&reads, || {
                assert_eq!(vector.read().unwrap(), [1, 2]);
                assert_eq!(bytes.read().unwrap(), "x".repeat(32));
            });
            record(&deletes, || {
                vector.delete().unwrap();
                bytes.delete().unwrap();
            });
        });

        let data = vec::calc_data_slot(U256::ONE);
        let bytes = vec::calc_data_slot(U256::ZERO);
        for keys in [writes, reads, deletes] {
            let keys = keys.into_inner();
            assert_eq!(
                keys.annotation(address, data),
                Some(Annotation::Vector(u16::LAYOUT))
            );
            assert_eq!(keys.annotation(address, bytes), Some(Annotation::BytesLike));
            assert_eq!(
                keys.get(&bytes),
                Some(Derivation::Dynamic { base: U256::ZERO })
            );
        }
    }

    #[test]
    fn conflicting_layouts_stay_unknown_until_the_recorder_changes() {
        let keys = RefCell::default();
        let address = Address::ZERO;
        let base = U256::ONE;
        let vectors = || Vec::<[U256; 2]>::handle(base, LayoutCtx::FULL, address).data_slot();
        let slot = record(&keys, vectors);
        assert_eq!(record(&keys, vectors), slot);
        let layout = Some(Annotation::Vector(Layout::Slots(2)));
        assert_eq!(keys.borrow().annotation(address, slot), layout);
        record(&keys, || {
            assert_eq!(
                Vec::<u8>::handle(base, LayoutCtx::FULL, address).data_slot(),
                slot
            );
            assert_eq!(vectors(), slot);
        });
        assert_eq!(keys.borrow().annotation(address, slot), None);
        let fresh = RefCell::default();
        assert_eq!(record(&fresh, vectors), slot);
        assert_eq!(fresh.borrow().annotation(address, slot), layout);
    }

    #[test]
    fn derivations_are_recorded_only_inside_record() {
        let holder = Address::repeat_byte(0x11);
        let base = U256::from(7);
        let outside = holder.mapping_slot(base);
        let keys = RefCell::default();
        let (mapped, data) = record(&keys, || {
            (holder.mapping_slot(base), vec::calc_data_slot(base))
        });
        let keys = keys.into_inner();
        assert_eq!(outside, mapped);
        assert_eq!(
            keys.get(&mapped),
            Some(Derivation::Mapping {
                base,
                key: holder.into_word().into()
            })
        );
        assert_eq!(keys.get(&data), Some(Derivation::Dynamic { base }));
        assert_eq!(keys.derivations.len(), 2);
        assert!(keys.annotations.is_empty());
    }

    /// The key a mapping slot records decodes back to `key`.
    fn assert_recorded_key_decodes<K: StorageKey + FromWord + PartialEq + Debug>(key: K) {
        let keys = RefCell::default();
        let slot = record(&keys, || key.mapping_slot(U256::ZERO));
        let Some(Derivation::Mapping { key: word, .. }) = keys.into_inner().get(&slot) else {
            panic!("{key:?}'s mapping slot is recorded");
        };
        assert_eq!(K::from_word(word).ok(), Some(key));
    }

    proptest! {
        #[test]
        fn recorded_keys_decode_as_their_type(
            flag in any::<bool>(),
            address in any::<[u8; 20]>(),
            (unsigned, signed, wide) in (any::<u128>(), any::<i16>(), any::<i128>()),
            word in any::<[u8; 32]>(),
            selector in any::<[u8; 4]>(),
        ) {
            assert_recorded_key_decodes(flag);
            assert_recorded_key_decodes(Address::from(address));
            assert_recorded_key_decodes(unsigned);
            assert_recorded_key_decodes(signed);
            assert_recorded_key_decodes(wide);
            assert_recorded_key_decodes(U256::from_be_bytes(word));
            assert_recorded_key_decodes(I256::from_raw(U256::from_be_bytes(word)));
            assert_recorded_key_decodes(B256::from(word));
            assert_recorded_key_decodes(FixedBytes::<4>::from(selector));
        }
    }
}
