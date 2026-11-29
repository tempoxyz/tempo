//! Key-only state streaming from the payload builder to the state-root task.
//!
//! Streaming a full per-transaction state update makes the builder thread copy every changed
//! account and slot into a new update for each transaction. In key-only mode the builder sends
//! only the changed keys, in batches, so the state-root task can hash them on its own thread and
//! fetch their proofs while the block is still being built. The values follow once, as the
//! block's hashed post state, computed from the bundle at the end of the block.

use alloy_primitives::{Address, B256, keccak256};
use rayon::prelude::*;
use reth_engine_tree::tree::state_root_strategy::{StateRootUpdateHook, TouchedStateKeys};
use reth_primitives_traits::Account;
use reth_trie_common::{
    HashedPostState, HashedStorage,
    bundle_state::{BundleAccount, BundleState},
};

/// Transactions whose keys are batched into one message to the state-root task.
const FLUSH_TRANSACTIONS: usize = 8;

/// Storage maps with at least this many slots are hashed in parallel.
const PARALLEL_STORAGE_MIN_SLOTS: usize = 2048;

/// Builder side of key-only state streaming.
///
/// Owns the state-root task's update hook. Dropping it without [`Self::finish`] ends the update
/// stream without values, which only happens on paths that abandon the build and cancel the
/// task with its handle.
#[derive(Debug)]
pub(crate) struct StateKeyStream {
    hook: StateRootUpdateHook,
    keys: TouchedStateKeys,
    transactions: usize,
}

impl StateKeyStream {
    pub(crate) fn new(hook: StateRootUpdateHook) -> Self {
        Self {
            hook,
            keys: TouchedStateKeys::with_capacity(64, 128),
            transactions: 0,
        }
    }

    /// Records the keys one transaction changed.
    pub(crate) fn record<'a>(
        &mut self,
        changes: impl Iterator<Item = evm2::evm::AccountChanges<'a>>,
    ) {
        for account in changes {
            if account.is_info_changed() {
                self.keys.accounts.push(account.address);
            }
            for (slot, _) in account.storage.changed_slots() {
                self.keys.storage.push((account.address, *slot));
            }
        }
        self.transactions += 1;
        if self.transactions >= FLUSH_TRANSACTIONS {
            self.flush();
        }
    }

    fn flush(&mut self) {
        self.transactions = 0;
        if self.keys.is_empty() {
            return;
        }
        let capacity = (self.keys.accounts.capacity(), self.keys.storage.capacity());
        let keys = std::mem::replace(
            &mut self.keys,
            TouchedStateKeys::with_capacity(capacity.0, capacity.1),
        );
        self.hook.on_touched_keys(keys);
    }

    /// Sends the block's complete hashed post state and ends the update stream.
    pub(crate) fn finish(self, hashed_state: HashedPostState) {
        self.hook.on_hashed_state_update(hashed_state);
        // Dropping the hook sends the end-of-stream marker after the final values.
        drop(self.hook);
    }
}

/// Hashes the bundle's post state in parallel, equal to
/// [`HashedPostState::from_bundle_state`] with the keccak key hasher.
///
/// Returns `None` when an account that existed before the block was destroyed: its storage
/// must be zeroed from the database, which only the state provider can do.
pub(crate) fn hashed_post_state_parallel(bundle: &BundleState) -> Option<HashedPostState> {
    if bundle
        .state()
        .values()
        .any(|account| account.was_destroyed() && account.original_info.is_some())
    {
        return None;
    }

    let accounts: Vec<(&Address, &BundleAccount)> = bundle.state().iter().collect();
    let hashed: Vec<(B256, Option<Account>, Option<HashedStorage>)> = accounts
        .par_iter()
        .with_min_len(64)
        .map(|(address, account)| {
            let hash_slot = |(slot, value): (&alloy_primitives::U256, &_)| {
                let value: &reth_trie_common::bundle_state::StorageSlot = value;
                (keccak256(B256::from(*slot)), value.present_value)
            };
            let storage: Vec<_> = if account.storage.len() >= PARALLEL_STORAGE_MIN_SLOTS {
                let slots: Vec<_> = account.storage.iter().collect();
                slots
                    .par_iter()
                    .with_min_len(256)
                    .map(|&entry| hash_slot(entry))
                    .collect()
            } else {
                account.storage.iter().map(hash_slot).collect()
            };
            (
                keccak256(address),
                account.info.as_ref().map(Into::into),
                (!storage.is_empty()).then(|| HashedStorage::from_iter(storage)),
            )
        })
        .collect();
    Some(hashed.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use evm2::evm::AccountInfo;
    use reth_trie_common::KeccakKeyHasher;

    fn bundle(accounts: usize, slots: usize) -> BundleState {
        let state = (0..accounts).map(|index| {
            let address = Address::with_last_byte(index as u8);
            let info = AccountInfo {
                nonce: index as u64,
                balance: U256::from(index),
                ..Default::default()
            };
            let storage = (0..slots)
                .map(|slot| (U256::from(slot * 7 + index), (U256::ZERO, U256::from(slot))))
                .collect();
            (address, None, Some(info), storage)
        });
        BundleState::new(
            state,
            Vec::<Vec<(Address, Option<Option<AccountInfo>>, Vec<(U256, U256)>)>>::new(),
            Vec::new(),
        )
    }

    #[test]
    fn parallel_hashed_post_state_matches_sequential() {
        for (accounts, slots) in [(0, 0), (3, 0), (5, 10), (2, PARALLEL_STORAGE_MIN_SLOTS + 3)] {
            let bundle = bundle(accounts, slots);
            let expected = HashedPostState::from_bundle_state::<KeccakKeyHasher>(bundle.state());
            assert_eq!(
                hashed_post_state_parallel(&bundle).expect("no destroyed accounts"),
                expected
            );
        }
    }
}
