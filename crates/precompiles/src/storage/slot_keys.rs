//! How the storage types derived hashed slots, recorded while a runner such as a fuzz harness
//! executes, so the slots a step changed can be traced back to the fields that hold them.
//!
//! Recording happens only with the `slot-keys` feature and inside [`record`]; otherwise tracking a
//! derivation does nothing.

use alloy::primitives::U256;
use std::collections::BTreeMap;

/// How a hashed slot was derived from the slot it lives under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// `keccak256(key ‖ base)`: the value of the mapping at `base` for `key`, as the word hashed.
    Mapping { base: U256, key: U256 },
    /// `keccak256(base)`: where the data of the dynamic array, bytes or string at `base` starts.
    Dynamic { base: U256 },
}

/// The derivations of hashed slots, by derived slot.
#[derive(Debug, Default)]
pub struct SlotKeys(BTreeMap<U256, Derivation>);

impl SlotKeys {
    /// How `slot` was derived, `None` if no recorded derivation produced it.
    pub fn get(&self, slot: &U256) -> Option<Derivation> {
        self.0.get(slot).copied()
    }

    /// The highest derived slot below `slot`, `None` if none is.
    pub fn last_below(&self, slot: &U256) -> Option<U256> {
        self.0
            .range(..slot)
            .next_back()
            .map(|(derived, _)| *derived)
    }
}

#[cfg(feature = "slot-keys")]
scoped_tls::scoped_thread_local!(static RECORDER: std::cell::RefCell<SlotKeys>);

/// Runs `f`, recording into `keys` every slot the storage types derive on this thread while it
/// runs. `keys` must not be borrowed while the storage types run inside `f`.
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
        RECORDER.with(|keys| keys.borrow_mut().0.insert(slot, derivation));
    }
}

#[cfg(all(test, feature = "slot-keys"))]
mod tests {
    use super::*;

    use std::{cell::RefCell, fmt::Debug};

    use alloy::primitives::{Address, B256, FixedBytes, I256};
    use proptest::prelude::*;

    use crate::storage::{FromWord, StorageKey, types::vec};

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
        assert_eq!(keys.0.len(), 2);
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
