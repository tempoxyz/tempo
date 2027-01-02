//! Physical slot derivations and typed layouts recorded by `record` with the `slot-keys` feature.

use super::Layout;
use alloy::primitives::{
    Address, U256,
    map::{AddressMap, U256Map},
};
use std::collections::BTreeMap;

/// The preimage of a hashed storage slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// `keccak256(key ‖ base)` with the physical key word.
    Mapping { base: U256, key: U256 },
    /// `keccak256(base)` for a vector, long bytes or string.
    Dynamic { base: U256 },
}

/// Physical derivations and owner-specific layouts for one storage schema.
/// Replace both the recorder and cached handlers when the schema changes.
#[derive(Debug, Default)]
pub struct SlotKeys {
    derivations: BTreeMap<U256, Derivation>,
    annotations: AddressMap<U256Map<Option<Annotation>>>,
}

impl SlotKeys {
    /// Returns the layout at this exact slot, or `None` if missing or conflicting.
    pub fn annotation(&self, address: Address, slot: U256) -> Option<Annotation> {
        *self.annotations.get(&address)?.get(&slot)?
    }

    /// The recorded derivation of `slot`, if any.
    pub fn get(&self, slot: &U256) -> Option<Derivation> {
        self.derivations.get(slot).copied()
    }

    /// The greatest recorded slot strictly below `slot`, if any.
    pub fn last_below(&self, slot: &U256) -> Option<U256> {
        self.derivations
            .range(..slot)
            .next_back()
            .map(|(derived, _)| *derived)
    }
}

/// Conversion from a physical storage key to an ABI word.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Annotation {
    /// Key encoding and value layout. Versioned rows have no single layout.
    Mapping(KeyEncoding, Option<Layout>),
    /// Layout of one vector element, before packing.
    Vector(Layout),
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

#[inline]
#[cfg_attr(not(feature = "slot-keys"), expect(unused_variables))]
pub(super) fn track(
    slot: U256,
    derivation: Derivation,
    owner: Option<Address>,
    annotation: Annotation,
) {
    #[cfg(feature = "slot-keys")]
    if RECORDER.is_set() {
        RECORDER.with(|keys| {
            let mut keys = keys.borrow_mut();
            if let Some(address) = owner {
                let layouts = keys.annotations.entry(address).or_default();
                let known = layouts.entry(slot).or_insert(Some(annotation));
                if *known != Some(annotation) {
                    *known = None;
                }
            }
            keys.derivations.insert(slot, derivation);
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
            FromWord, Handler, LayoutCtx, Mapping, Set, SetHandler, Slot, StorableType, StorageCtx,
            StorageKey,
            types::{calc_data_slot, dynamic_slot},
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
    fn bulk_writes_distinguish_vector_elements_from_long_bytes() {
        let (mut storage, address) = setup_storage();
        let keys = RefCell::default();
        let base = U256::ONE;
        let bytes = calc_data_slot(U256::ZERO);
        record(&keys, || {
            StorageCtx::enter(&mut storage, || {
                Slot::new(base, address).write(vec![1u16, 2]).unwrap();
                Slot::new(base, address).t_write("x".repeat(32)).unwrap();
                Slot::new(U256::ZERO, address)
                    .write("x".repeat(32))
                    .unwrap();
            })
        });
        let keys = keys.into_inner();
        assert_eq!(
            keys.annotation(address, calc_data_slot(base)),
            Some(Annotation::Vector(Layout::Bytes(2)))
        );
        assert_eq!(keys.annotation(address, bytes), Some(Annotation::BytesLike));
        assert_eq!(
            keys.get(&bytes),
            Some(Derivation::Dynamic { base: U256::ZERO })
        );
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
            (
                holder.mapping_slot(base),
                dynamic_slot(base, None, Annotation::BytesLike),
            )
        });
        let unrecorded = holder.mapping_slot(U256::ZERO);
        let keys = keys.into_inner();
        assert_eq!(outside, mapped);
        assert_eq!(keys.get(&unrecorded), None);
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

    fn assert_recorded_key_decodes<K: StorageKey + FromWord + PartialEq + Debug>(key: K) {
        let keys = RefCell::default();
        let slot = record(&keys, || key.mapping_slot(U256::ZERO));
        let Some(Derivation::Mapping { key: word, .. }) = keys.into_inner().get(&slot) else {
            panic!("{key:?}'s mapping slot is recorded");
        };
        assert_eq!(K::from_word(word).unwrap(), key);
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
