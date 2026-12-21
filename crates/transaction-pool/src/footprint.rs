//! Tracks the state each pooled transaction read during validation and reports the
//! transactions a state change made stale.

use alloy_primitives::{
    Address, B256, TxHash, U256,
    map::{AddressMap, B256Map, B256Set, HashMap},
};
use reth_evm::{
    Database,
    cached::{AccountInfo, Bytecode},
};
use reth_trie_common::bundle_state::BundleAccount;
use std::{cell::RefCell, marker::PhantomData};
use tempo_transaction_pool_core::{External, Key, MapState, Pool, Read, StateReader, TxId};

/// Interned keys below this count are never swept.
const MIN_KEY_SWEEP_THRESHOLD: usize = 1024;

/// How the pool uses the reads recorded during validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FootprintMode {
    /// Reads are not recorded.
    #[default]
    Off,
    /// Transactions whose reads changed are counted but left in the pool.
    Shadow,
    /// Transactions whose reads changed are removed and validated again.
    Enforce,
}

/// A piece of state read by a validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateKey {
    /// An account's nonce, balance and code hash.
    Account(Address),
    /// A storage slot of an account.
    Storage(Address, U256),
}

/// A [`Database`] adapter that logs the key of every account and storage read.
#[derive(Debug)]
pub(crate) struct RecordingDb<'a, DB> {
    /// Where read keys are logged; `None` records nothing.
    reads: Option<&'a RefCell<Vec<StateKey>>>,
    /// The underlying database.
    db: DB,
}

impl<'a, DB> RecordingDb<'a, DB> {
    pub(crate) const fn new(reads: Option<&'a RefCell<Vec<StateKey>>>, db: DB) -> Self {
        Self { reads, db }
    }
}

impl<DB: Database> Database for RecordingDb<'_, DB> {
    type Error = DB::Error;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(reads) = self.reads {
            reads.borrow_mut().push(StateKey::Account(*address));
        }
        self.db.get_account(address)
    }

    // Code is immutable under its hash; the hash itself is part of the account read.
    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.db.get_code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, index: &U256) -> Result<U256, Self::Error> {
        if let Some(reads) = self.reads {
            reads.borrow_mut().push(StateKey::Storage(*address, *index));
        }
        self.db.get_storage(address, index)
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        self.db.get_block_hash(number)
    }
}

/// Maps recorded reads onto the verified footprint index.
///
/// The index works on integer keys and values. Each [`StateKey`] read by a tracked transaction
/// is interned to a key, and a key's value is the number of the update that last changed it, so
/// a recorded read holds exactly while its key has not changed since.
pub(crate) struct FootprintTracker {
    /// Verified index from key to the transactions that read it.
    index: Pool<External<TxHash>>,
    /// The update that last changed each key; absent keys read as zero.
    versions: MapState,
    /// Keys of the state read by tracked transactions.
    keys: HashMap<StateKey, Key>,
    /// Index ids of tracked transactions.
    ids: B256Map<TxId>,
    /// Tracked transactions by index id.
    hashes: HashMap<TxId, TxHash>,
    /// Last key handed out.
    last_key: Key,
    /// Next index id to hand out.
    next_id: TxId,
    /// Number of state changes applied.
    update: u64,
    /// Interned key count at which keys no transaction reads are dropped.
    sweep_at: usize,
}

impl FootprintTracker {
    pub(crate) fn new() -> Self {
        let versions = MapState::new();
        Self {
            index: Pool::new(External(PhantomData), &versions),
            versions,
            keys: HashMap::default(),
            ids: B256Map::default(),
            hashes: HashMap::default(),
            last_key: 0,
            next_id: 0,
            update: 0,
            sweep_at: MIN_KEY_SWEEP_THRESHOLD,
        }
    }

    /// Number of tracked transactions.
    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether `hash` is tracked.
    pub(crate) fn contains(&self, hash: &TxHash) -> bool {
        self.ids.contains_key(hash)
    }

    /// Brings the tracked set in line with the pool: starts tracking pooled transactions that
    /// carry a footprint and stops tracking transactions that left the pool.
    ///
    /// Must run before [`Self::on_state_change`] for the same update: a newly tracked
    /// transaction is taken to have been validated against the state before that change.
    pub(crate) fn sync<'a>(
        &mut self,
        pooled: impl IntoIterator<Item = (TxHash, Option<&'a [StateKey]>)>,
    ) {
        let mut in_pool = B256Set::default();
        for (hash, footprint) in pooled {
            in_pool.insert(hash);
            if let Some(footprint) = footprint
                && !self.ids.contains_key(&hash)
            {
                self.track(hash, footprint);
            }
        }
        let gone: Vec<TxHash> = self
            .ids
            .keys()
            .filter(|hash| !in_pool.contains(*hash))
            .copied()
            .collect();
        for hash in gone {
            if let Some(id) = self.ids.remove(&hash) {
                self.hashes.remove(&id);
                self.index.remove(id);
            }
        }
    }

    fn track(&mut self, hash: TxHash, footprint: &[StateKey]) {
        let reads = footprint
            .iter()
            .map(|state_key| {
                let key = *self.keys.entry(*state_key).or_insert_with(|| {
                    self.last_key += 1;
                    self.last_key
                });
                Read::Eq {
                    key,
                    val: self.versions.get(key),
                }
            })
            .collect();
        let id = self.next_id;
        self.next_id += 1;
        // The reads were just stamped with the current versions, so they hold.
        let added = self.index.add_recorded(id, hash, reads, &self.versions);
        debug_assert!(added);
        self.ids.insert(hash, id);
        self.hashes.insert(id, hash);
    }

    /// Applies a state change and returns the tracked transactions that read any of the
    /// `changed` state. They are no longer tracked.
    pub(crate) fn on_state_change(
        &mut self,
        changed: impl IntoIterator<Item = StateKey>,
    ) -> Vec<TxHash> {
        self.update += 1;
        let mut changed_keys = Vec::new();
        for state_key in changed {
            if let Some(key) = self.keys.get(&state_key) {
                self.versions.set(*key, self.update);
                changed_keys.push(*key);
            }
        }
        if self.keys.len() > self.sweep_at {
            // Dropping a key resets its version, which the index must see as a change.
            self.keys.retain(|_, key| {
                let read = self.index.has_deps(*key);
                if !read {
                    self.versions.unset(*key);
                    changed_keys.push(*key);
                }
                read
            });
            self.sweep_at = (self.keys.len() * 2).max(MIN_KEY_SWEEP_THRESHOLD);
        }
        self.index
            .take_stale(&changed_keys, &self.versions)
            .into_iter()
            .filter_map(|id| {
                let hash = self.hashes.remove(&id)?;
                self.ids.remove(&hash);
                Some(hash)
            })
            .collect()
    }
}

/// The accounts and storage slots whose value differs across `state`.
pub(crate) fn changed_state_keys(
    state: &AddressMap<BundleAccount>,
) -> impl Iterator<Item = StateKey> + '_ {
    state.iter().flat_map(|(address, account)| {
        (account.info != account.original_info)
            .then_some(StateKey::Account(*address))
            .into_iter()
            .chain(
                account
                    .storage
                    .iter()
                    .filter(|(_, slot)| slot.is_changed())
                    .map(|(index, _)| StateKey::Storage(*address, *index)),
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: StateKey = StateKey::Account(Address::with_last_byte(1));
    const B: StateKey = StateKey::Storage(Address::with_last_byte(2), U256::ONE);
    const C: StateKey = StateKey::Storage(Address::with_last_byte(2), U256::ZERO);

    fn hash(n: u8) -> TxHash {
        TxHash::with_last_byte(n)
    }

    #[test]
    fn reports_exactly_the_transactions_that_read_changed_state() {
        let mut tracker = FootprintTracker::new();
        tracker.sync([
            (hash(1), Some(&[A, B][..])),
            (hash(2), Some(&[C][..])),
            (hash(3), None),
        ]);
        assert_eq!(tracker.len(), 2);

        assert_eq!(tracker.on_state_change([B]), vec![hash(1)]);
        assert!(!tracker.contains(&hash(1)));
        assert!(tracker.contains(&hash(2)));

        // Already reported, and nothing else read B.
        assert_eq!(tracker.on_state_change([A, B]), Vec::<TxHash>::new());
        assert_eq!(tracker.on_state_change([C]), vec![hash(2)]);
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn tracks_against_the_state_before_the_change() {
        let mut tracker = FootprintTracker::new();
        tracker.sync([(hash(1), Some(&[A][..]))]);
        assert_eq!(tracker.on_state_change([A]), vec![hash(1)]);

        // Validated again after the change: the same key no longer makes it stale.
        tracker.sync([(hash(1), Some(&[A][..]))]);
        assert_eq!(tracker.on_state_change([B]), Vec::<TxHash>::new());
        assert_eq!(tracker.on_state_change([A]), vec![hash(1)]);
    }

    #[test]
    fn stops_tracking_transactions_that_left_the_pool() {
        let mut tracker = FootprintTracker::new();
        tracker.sync([(hash(1), Some(&[A][..])), (hash(2), Some(&[A][..]))]);
        tracker.sync([(hash(2), Some(&[A][..]))]);
        assert!(!tracker.contains(&hash(1)));
        assert_eq!(tracker.on_state_change([A]), vec![hash(2)]);
    }

    #[test]
    fn sweeps_keys_nothing_reads() {
        let mut tracker = FootprintTracker::new();
        let keys: Vec<StateKey> = (0..=MIN_KEY_SWEEP_THRESHOLD)
            .map(|i| StateKey::Storage(Address::ZERO, U256::from(i)))
            .collect();
        tracker.sync([(hash(1), Some(&keys[..])), (hash(2), Some(&[A][..]))]);
        tracker.sync([(hash(2), Some(&[A][..]))]);
        assert_eq!(tracker.keys.len(), MIN_KEY_SWEEP_THRESHOLD + 2);

        assert_eq!(tracker.on_state_change([]), Vec::<TxHash>::new());
        assert_eq!(tracker.keys.len(), 1);
        assert_eq!(tracker.on_state_change([A]), vec![hash(2)]);
    }
}
