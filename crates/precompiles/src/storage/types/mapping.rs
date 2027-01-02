//! Type-safe wrapper for EVM storage mappings (hash-based key-value storage).

use alloy::primitives::{Address, B256, U256, keccak256};
use std::{
    hash::Hash,
    ops::{Index, IndexMut},
};

use crate::storage::{
    Layout, LayoutCtx, StorableType, StorageKey,
    slot_keys::{self, Annotation, Derivation},
    types::HandlerCache,
};

/// Storage mapping with one cached value handler per key.
/// During recording, only the first lookup of each [`StorageKey`] supplies its layout.
#[derive(Debug, Clone)]
pub struct Mapping<K, V: StorableType> {
    base_slot: U256,
    address: Address,
    cache: HandlerCache<K, V::Handler>,
}

impl<K, V: StorableType> Mapping<K, V> {
    /// A mapping rooted at `base_slot` in `address`'s storage.
    #[inline]
    pub fn new(base_slot: U256, address: Address) -> Self {
        Self {
            base_slot,
            address,
            cache: HandlerCache::new(),
        }
    }

    /// The base slot used to derive each entry.
    #[inline]
    pub const fn slot(&self) -> U256 {
        self.base_slot
    }

    /// The contract that owns the mapping.
    #[inline]
    pub const fn address(&self) -> Address {
        self.address
    }
}

impl<K: StorageKey + Hash + Eq + Clone, V: StorableType> Mapping<K, V> {
    fn handler(key: &K, base: U256, address: Address) -> V::Handler {
        let slot = entry_slot(key, base, Some(address), Some(V::LAYOUT));
        V::handle(slot, LayoutCtx::FULL, address)
    }

    /// Returns the cached handler for `key`, creating it on first access.
    pub fn at(&self, key: &K) -> &V::Handler {
        self.cache
            .get_or_insert(key, || Self::handler(key, self.base_slot, self.address))
    }

    /// Returns the mutable handler for `key`, creating it on first access.
    pub fn at_mut(&mut self, key: &K) -> &mut V::Handler {
        self.cache
            .get_or_insert_mut(key, || Self::handler(key, self.base_slot, self.address))
    }
}

impl<K, V: StorableType> Default for Mapping<K, V> {
    fn default() -> Self {
        Self::new(U256::ZERO, Address::ZERO)
    }
}

impl<K: StorageKey + Hash + Eq + Clone, V: StorableType> Index<K> for Mapping<K, V> {
    type Output = V::Handler;

    fn index(&self, key: K) -> &Self::Output {
        self.at(&key)
    }
}

impl<K: StorageKey + Hash + Eq + Clone, V: StorableType> IndexMut<K> for Mapping<K, V> {
    fn index_mut(&mut self, key: K) -> &mut Self::Output {
        self.at_mut(&key)
    }
}

impl<K, V: StorableType> StorableType for Mapping<K, V> {
    // The base reserves a full slot even though only derived entries hold data.
    const LAYOUT: Layout = Layout::Slots(1);
    type Handler = Self;

    fn handle(slot: U256, _ctx: LayoutCtx, address: Address) -> Self::Handler {
        Self::new(slot, address)
    }
}

/// Derives a mapping entry, including custom mappings whose value layout varies by row.
#[inline]
pub(crate) fn entry_slot<K: StorageKey + ?Sized>(
    key: &K,
    base: U256,
    owner: Option<Address>,
    value: Option<Layout>,
) -> U256 {
    let key = B256::left_padding_from(key.as_storage_bytes().as_ref());
    let slot = keccak256([key.0, base.to_be_bytes()].as_flattened()).into();
    slot_keys::track(
        slot,
        Derivation::Mapping {
            base,
            key: key.into(),
        },
        owner,
        Annotation::Mapping(K::KEY_ENCODING, value),
    );
    slot
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::storage::FromWord;
    use alloy::primitives::FixedBytes;
    use test_case::test_case;

    #[test_case(Address::random())]
    #[test_case(B256::random())]
    #[test_case(U256::random())]
    #[test_case(-1i16)]
    #[test_case(FixedBytes::<4>::from([1, 2, 3, 4]))]
    fn mapping_slot_hashes_the_physical_word(key: impl StorageKey + FromWord) {
        let base = U256::random();
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&key.to_word().to_be_bytes::<32>());
        input[32..].copy_from_slice(&base.to_be_bytes::<32>());
        assert_eq!(B256::from(key.mapping_slot(base)), keccak256(input));
    }

    #[test_case(U256::ZERO)]
    #[test_case(U256::MAX)]
    #[test_case(U256::random())]
    fn mapping_entries_are_derived_from_the_base_slot(base: U256) {
        let mapping = Mapping::<Address, U256>::new(base, Address::random());
        let key = Address::random();
        let slot = mapping[key].slot();
        assert_eq!(mapping.slot(), base);
        assert_eq!(slot, key.mapping_slot(base));
        assert_eq!(slot, mapping[key].slot());
        assert_ne!(slot, mapping[Address::random()].slot());
    }

    #[test]
    fn nested_mapping_uses_both_keys() {
        let base = U256::random();
        let nested = Mapping::<Address, Mapping<B256, U256>>::new(base, Address::random());
        let outer = Address::random();
        let inner = B256::random();
        let prefix = outer.mapping_slot(base);
        let slot = nested[outer][inner].slot();
        assert_eq!(nested[outer].slot(), prefix);
        assert_eq!(slot, inner.mapping_slot(prefix));
        assert_eq!(slot, nested[outer][inner].slot());
        assert_ne!(slot, nested[Address::random()][inner].slot());
        assert_ne!(slot, nested[outer][B256::random()].slot());
    }
}
