//! Helpers shared by this crate's unit tests.

use alloy_primitives::B256;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::storage::{StorageCtx, hashmap::HashMapStorageProvider};

/// Runs `f` in fresh T15 zone storage with TIP-1094 address key version 1 set to `key`.
pub(crate) fn with_address_key<R>(key: B256, f: impl FnOnce() -> R) -> R {
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        zone_precompiles::inbox::ZoneInbox::new()
            .initialize_virtual_address_key_for_test(1, key)
            .unwrap();
        f()
    })
}
