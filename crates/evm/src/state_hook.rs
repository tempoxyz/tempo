use alloy_primitives::{
    U256,
    map::{AddressMap, Entry, HashMap},
};
use evm2::block::{AccountUpdate, StateUpdate, bundle_state::StorageSlot};
use reth_evm::cached::AccountInfo;

/// Maximum number of per-transaction state updates coalesced before flushing to the
/// underlying sparse-trie state-root hook.
const COALESCE_MAX_TXS: usize = 64;

/// Maximum number of distinct dirty storage slots buffered before flushing so the
/// sparse-trie pipeline stays fed early on heavy transactions.
const COALESCE_MAX_STORAGE_SLOTS: usize = 512;

/// Maximum number of cleared storage maps kept in the reuse pool across flushes.
const MAX_POOLED_STORAGE_MAPS: usize = 16;

struct CoalescedAccount {
    original: Option<AccountInfo>,
    current: Option<AccountInfo>,
    storage: HashMap<U256, StorageSlot>,
}

/// Wraps a sparse-trie state-hook closure and coalesces consecutive per-transaction
/// [`StateUpdate`]s before forwarding them downstream.
///
/// On high-throughput blocks, thousands of transactions mutate the same hot shared
/// accounts and slots (fee manager balances, collected fees, nonce ring pointers).
/// Coalescing updates in small batches avoids redundant channel sends, per-transaction
/// hash-map allocations, and repeated Keccak256 hashing of hot addresses and slots
/// while still streaming updates to the sparse-trie task at sub-millisecond granularity.
///
/// Any remaining buffered updates are flushed on [`Drop`] (unless unwinding from a panic)
/// before the inner hook drops and emits its end-of-block marker.
pub(crate) struct CoalescingStateHook<THook: FnMut(StateUpdate)> {
    pending: AddressMap<CoalescedAccount>,
    storage_pool: Vec<HashMap<U256, StorageSlot>>,
    pending_txs: usize,
    pending_slots: usize,
    // Declared last so `CoalescingStateHook::drop` flushes before `inner` drops.
    inner: THook,
}

impl<THook: FnMut(StateUpdate)> CoalescingStateHook<THook> {
    /// Wraps `inner` in a coalescing batch buffer.
    pub(crate) fn new(inner: THook) -> Self {
        Self {
            pending: AddressMap::default(),
            storage_pool: Vec::with_capacity(4),
            pending_txs: 0,
            pending_slots: 0,
            inner,
        }
    }

    #[inline]
    fn requires_immediate_passthrough(account: &AccountUpdate) -> bool {
        if account.current.is_none() || account.wiped || account.created {
            return true;
        }
        account.original.as_ref().map(|a| a.code_hash)
            != account.current.as_ref().map(|a| a.code_hash)
    }

    /// Flushes any buffered updates to the inner hook.
    pub(crate) fn flush(&mut self) {
        if self.pending.is_empty() {
            self.pending_txs = 0;
            self.pending_slots = 0;
            return;
        }
        let mut accounts = Vec::with_capacity(self.pending.len());
        for (address, mut acc) in self.pending.drain() {
            let storage = acc.storage.drain().collect();
            if self.storage_pool.len() < MAX_POOLED_STORAGE_MAPS {
                self.storage_pool.push(acc.storage);
            }
            accounts.push(AccountUpdate {
                address,
                original: acc.original,
                current: acc.current,
                created: false,
                wiped: false,
                storage,
            });
        }
        self.pending_txs = 0;
        self.pending_slots = 0;
        (self.inner)(StateUpdate { accounts });
    }

    /// Buffers `state` into the current batch, flushing on lifecycle transitions or
    /// once the batch reaches its transaction or dirty-slot limit.
    pub(crate) fn on_state(&mut self, state: StateUpdate) {
        if state.is_empty() {
            return;
        }

        if state
            .accounts
            .iter()
            .any(Self::requires_immediate_passthrough)
        {
            self.flush();
            (self.inner)(state);
            return;
        }

        for account in state.accounts {
            match self.pending.entry(account.address) {
                Entry::Vacant(entry) => {
                    let mut storage = self.storage_pool.pop().unwrap_or_default();
                    storage.reserve(account.storage.len());
                    for (key, slot) in account.storage {
                        storage.insert(key, slot);
                    }
                    self.pending_slots += storage.len();
                    entry.insert(CoalescedAccount {
                        original: account.original,
                        current: account.current,
                        storage,
                    });
                }
                Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    existing.current = account.current;
                    for (key, slot) in account.storage {
                        match existing.storage.entry(key) {
                            Entry::Occupied(mut slot_entry) => {
                                slot_entry.get_mut().present_value = slot.present_value;
                            }
                            Entry::Vacant(slot_entry) => {
                                slot_entry.insert(slot);
                                self.pending_slots += 1;
                            }
                        }
                    }
                }
            }
        }

        self.pending_txs += 1;
        if self.pending_txs >= COALESCE_MAX_TXS || self.pending_slots >= COALESCE_MAX_STORAGE_SLOTS
        {
            self.flush();
        }
    }
}

impl<THook: FnMut(StateUpdate)> Drop for CoalescingStateHook<THook> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256};
    use std::sync::{Arc, Mutex};
    use test_case::test_case;

    struct DropTracker {
        events: Arc<Mutex<Vec<String>>>,
        updates: Arc<Mutex<Vec<StateUpdate>>>,
    }

    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.events.lock().unwrap().push("drop".to_string());
        }
    }

    fn acct(nonce: u64) -> AccountInfo {
        AccountInfo {
            nonce,
            balance: U256::from(nonce * 10),
            ..Default::default()
        }
    }

    #[test]
    fn coalesces_hot_slots_and_flushes_before_inner_drop() {
        let hot_addr = Address::repeat_byte(0x11);
        let mut raw = Vec::new();
        let mut prev_val = U256::ZERO;
        for i in 1u64..=150 {
            let next_val = U256::from(i);
            let sender = Address::with_last_byte((i % 250) as u8);
            raw.push(StateUpdate {
                accounts: vec![
                    AccountUpdate {
                        address: hot_addr,
                        original: Some(acct(i - 1)),
                        current: Some(acct(i)),
                        created: false,
                        wiped: false,
                        storage: vec![(
                            U256::from(1),
                            StorageSlot::new_changed(prev_val, next_val),
                        )],
                    },
                    AccountUpdate {
                        address: sender,
                        original: Some(acct(0)),
                        current: Some(acct(1)),
                        created: false,
                        wiped: false,
                        storage: vec![(
                            U256::from(i),
                            StorageSlot::new_changed(U256::ZERO, next_val),
                        )],
                    },
                ],
            });
            prev_val = next_val;
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let updates = Arc::new(Mutex::new(Vec::new()));
        {
            let tracker = DropTracker {
                events: events.clone(),
                updates: updates.clone(),
            };
            let mut hook = CoalescingStateHook::new(move |u: StateUpdate| {
                tracker
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("update:{}", u.accounts.len()));
                tracker.updates.lock().unwrap().push(u);
            });
            for u in &raw {
                hook.on_state(u.clone());
            }
        }

        let emitted = updates.lock().unwrap().clone();
        // 150 txs with COALESCE_MAX_TXS = 64 -> flushes at 64, 128, and remaining 22 on drop.
        assert_eq!(emitted.len(), 3);
        let last_hot = emitted
            .last()
            .unwrap()
            .account(&hot_addr)
            .expect("hot account in final batch");
        assert_eq!(last_hot.current.as_ref().unwrap().nonce, 150);
        assert_eq!(last_hot.storage[0].1.present_value, U256::from(150));
        let ev = events.lock().unwrap();
        assert_eq!(ev.last().map(String::as_str), Some("drop"));
        assert!(ev[ev.len() - 2].starts_with("update:"));
    }

    #[test_case(true, false, false, false ; "created")]
    #[test_case(false, true, false, false ; "wiped")]
    #[test_case(false, false, true, false ; "destroyed")]
    #[test_case(false, false, false, true ; "code_hash_changed")]
    fn passes_through_special_transitions_immediately(
        created: bool,
        wiped: bool,
        destroyed: bool,
        code_changed: bool,
    ) {
        let addr = Address::repeat_byte(0x22);
        let u1 = StateUpdate {
            accounts: vec![AccountUpdate {
                address: addr,
                original: Some(acct(1)),
                current: Some(acct(2)),
                created: false,
                wiped: false,
                storage: vec![(
                    U256::from(7),
                    StorageSlot::new_changed(U256::from(1), U256::from(2)),
                )],
            }],
        };
        let current = if destroyed {
            None
        } else {
            let mut info = acct(2);
            if code_changed {
                info.code_hash = B256::repeat_byte(0xaa);
            }
            Some(info)
        };
        let u2 = StateUpdate {
            accounts: vec![AccountUpdate {
                address: addr,
                original: if created { None } else { Some(acct(2)) },
                current,
                created,
                wiped,
                storage: vec![],
            }],
        };
        let updates = Arc::new(Mutex::new(Vec::new()));
        let u_clone = updates.clone();
        let mut hook = CoalescingStateHook::new(move |u: StateUpdate| {
            u_clone.lock().unwrap().push(u);
        });
        hook.on_state(u1.clone());
        assert_eq!(updates.lock().unwrap().len(), 0);
        hook.on_state(u2.clone());
        let emitted = updates.lock().unwrap();
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0], u1);
        assert_eq!(emitted[1], u2);
    }

    #[test]
    fn flushes_when_storage_slot_threshold_is_reached() {
        let addr = Address::repeat_byte(0x33);
        let make_update = |offset: u64, count: u64| StateUpdate {
            accounts: vec![AccountUpdate {
                address: addr,
                original: Some(acct(0)),
                current: Some(acct(1)),
                created: false,
                wiped: false,
                storage: (offset..offset + count)
                    .map(|k| {
                        (
                            U256::from(k),
                            StorageSlot::new_changed(U256::ZERO, U256::from(k + 1)),
                        )
                    })
                    .collect(),
            }],
        };
        let updates = Arc::new(Mutex::new(Vec::new()));
        let u_clone = updates.clone();
        let mut hook = CoalescingStateHook::new(move |u: StateUpdate| {
            u_clone.lock().unwrap().push(u);
        });
        hook.on_state(make_update(0, 300));
        assert_eq!(updates.lock().unwrap().len(), 0);
        hook.on_state(make_update(300, 212));
        assert_eq!(updates.lock().unwrap().len(), 1);
        assert_eq!(updates.lock().unwrap()[0].accounts[0].storage.len(), 512);
    }

    #[test]
    fn reuses_pooled_storage_maps_across_flushes_without_leaking_stale_slots() {
        let addr = Address::repeat_byte(0x44);
        let updates = Arc::new(Mutex::new(Vec::new()));
        let u_clone = updates.clone();
        let mut hook = CoalescingStateHook::new(move |u: StateUpdate| {
            u_clone.lock().unwrap().push(u);
        });

        hook.on_state(StateUpdate {
            accounts: vec![AccountUpdate {
                address: addr,
                original: Some(acct(0)),
                current: Some(acct(1)),
                created: false,
                wiped: false,
                storage: vec![(
                    U256::from(1),
                    StorageSlot::new_changed(U256::ZERO, U256::from(10)),
                )],
            }],
        });
        hook.flush();
        assert_eq!(hook.storage_pool.len(), 1);

        hook.on_state(StateUpdate {
            accounts: vec![AccountUpdate {
                address: addr,
                original: Some(acct(1)),
                current: Some(acct(2)),
                created: false,
                wiped: false,
                storage: vec![(
                    U256::from(2),
                    StorageSlot::new_changed(U256::ZERO, U256::from(20)),
                )],
            }],
        });
        hook.flush();

        let emitted = updates.lock().unwrap();
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].accounts[0].storage.len(), 1);
        assert_eq!(emitted[0].accounts[0].storage[0].0, U256::from(1));
        assert_eq!(emitted[1].accounts[0].storage.len(), 1);
        assert_eq!(emitted[1].accounts[0].storage[0].0, U256::from(2));
    }
}
