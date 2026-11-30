//! How the storage types derived hashed slots, recorded while a runner such as a fuzz harness
//! executes, so the slots a step changed can be traced back to the fields that hold them.
//!
//! Recording happens only with the `slot-keys` feature and inside [`record`]; otherwise noting a
//! derivation does nothing.

use alloy::primitives::{U256, map::U256Map};

/// How a hashed slot was derived from the slot it lives under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// `keccak256(key ‖ base)`: the value a mapping at `base` holds for `key`, with `key` as the
    /// left-padded word it was hashed as.
    Mapping { base: U256, key: U256 },
    /// `keccak256(base)`: where the data of the dynamic array, bytes or string at `base` starts.
    Dynamic { base: U256 },
}

/// The derivations of hashed slots, by derived slot.
#[derive(Debug, Default)]
pub struct SlotKeys(U256Map<Derivation>);

impl SlotKeys {
    /// How `slot` was derived, `None` if no recorded derivation produced it.
    pub fn get(&self, slot: &U256) -> Option<Derivation> {
        self.0.get(slot).copied()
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

/// Notes that `slot` was derived as `derivation`, when recording.
#[inline]
pub(crate) fn note(slot: U256, derivation: Derivation) {
    #[cfg(feature = "slot-keys")]
    if RECORDER.is_set() {
        RECORDER.with(|keys| keys.borrow_mut().0.insert(slot, derivation));
    }
    #[cfg(not(feature = "slot-keys"))]
    let _ = (slot, derivation);
}

#[cfg(all(test, feature = "slot-keys"))]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use alloy::primitives::Address;

    use crate::storage::{StorageKey, types::vec};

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
}
