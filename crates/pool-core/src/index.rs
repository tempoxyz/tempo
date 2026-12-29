//! Finds pooled transactions by hash and by the slot of an expiring nonce.

#[cfg(verus_keep_ghost)]
use crate::spec::trusted::*;
use crate::spec::*;
use alloy_primitives::{B256, map::FbBuildHasher};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;

verus! {

broadcast use group_hash_axioms;

spec fn with_stored<T>(txs: Map<TxKey, PooledTx<T>>, stored: &Arc<PooledTx<T>>) -> Map<TxKey, PooledTx<T>> {
    txs.insert(stored.tx.key, **stored)
}

pub struct Index<T> {
    by_hash: HashMap<B256, Arc<PooledTx<T>>, FbBuildHasher<32>>,
    expiring: HashMap<B256, Arc<PooledTx<T>>, FbBuildHasher<32>>,
    txs: Ghost<Map<TxKey, PooledTx<T>>>,
}

impl<T> View for Index<T> {
    type V = Map<TxKey, PooledTx<T>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

pub open spec fn hashes_unique<T>(txs: Map<TxKey, PooledTx<T>>) -> bool {
    forall|a: TxKey, b: TxKey| #[trigger] txs.contains_key(a) && #[trigger] txs.contains_key(b)
        && txs[a].tx.hash == txs[b].tx.hash ==> a == b
}

impl<T> Index<T> {
    pub closed spec fn wf(self) -> bool {
        &&& keys_are_lawful()
        &&& hash_map_inv(&self.by_hash)
        &&& hash_map_inv(&self.expiring)
        &&& forall|hash: B256| #[trigger] self.by_hash@.contains_key(hash) ==> {
            let stored = self.by_hash@[hash];
            self@.contains_key(stored.tx.key) && self@[stored.tx.key] == *stored && stored.tx.hash == hash
        }
        &&& forall|key: TxKey| #[trigger] self@.contains_key(key) ==> {
            let hash = self@[key].tx.hash;
            self.by_hash@.contains_key(hash) && self.by_hash@[hash].tx.key == key
        }
        &&& forall|id: B256| #[trigger] self.expiring@.contains_key(id) ==> {
            let stored = self.expiring@[id];
            stored.tx.key == TxKey::Expiring(id) && self@.contains_key(stored.tx.key) && self@[stored.tx.key] == *stored
        }
        &&& forall|id: B256| #[trigger] self@.contains_key(TxKey::Expiring(id)) ==> self.expiring@.contains_key(id)
    }

    pub fn new() -> (index: Self)
        requires
            keys_are_lawful(),
        ensures
            index.wf(),
            index@ == Map::<TxKey, PooledTx<T>>::empty(),
    {
        Index { by_hash: HashMap::default(), expiring: HashMap::default(), txs: Ghost(Map::empty()) }
    }

    pub proof fn lemma_unique(self)
        requires
            self.wf(),
        ensures
            hashes_unique(self@),
            forall|key: TxKey| #[trigger] self@.contains_key(key) ==> self@[key].tx.key == key,
    {
    }

    pub fn get(&self, hash: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => self@.contains_key(stored.tx.key) && self@[stored.tx.key] == **stored && stored.tx.hash
                    == *hash,
                None => forall|key: TxKey| #[trigger] self@.contains_key(key) ==> self@[key].tx.hash != *hash,
            },
    {
        self.by_hash.get(hash)
    }

    pub fn get_expiring(&self, id: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.key == TxKey::Expiring(*id) && self@.contains_key(stored.tx.key) && self@[stored.tx.key]
                    == **stored,
                None => !self@.contains_key(TxKey::Expiring(*id)),
            },
    {
        self.expiring.get(id)
    }

    pub fn insert(&mut self, stored: &Arc<PooledTx<T>>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored.tx.key),
            forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash
                != stored.tx.hash,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored.tx.key, **stored),
    {
        self.by_hash.insert(stored.tx.hash, stored.clone());
        if let TxKey::Expiring(id) = stored.tx.key {
            self.expiring.insert(id, stored.clone());
        }
        self.txs = Ghost(with_stored(self@, stored));
    }

    /// Adds an expiring nonce transaction, unless there is one with its hash or slot. Looks up each
    /// only once.
    #[inline(always)]
    pub fn try_insert_expiring(&mut self, tx: Tx<T>, slot: B256, id: u64) -> (inserted: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
            tx.key == TxKey::Expiring(slot),
        ensures
            final(self).wf(),
            match inserted {
                Some(stored) => {
                    &&& *stored == (PooledTx { tx, id })
                    &&& !old(self)@.contains_key(tx.key)
                    &&& forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash != tx.hash
                    &&& final(self)@ == old(self)@.insert(tx.key, *stored)
                },
                None => {
                    &&& final(self)@ == old(self)@
                    &&& old(self)@.contains_key(tx.key) || exists|key: TxKey| #[trigger] old(self)@.contains_key(key)
                        && old(self)@[key].tx.hash == tx.hash
                },
            },
    {
        let ghost by_hash = self.by_hash@;
        let ghost expiring = self.expiring@;
        let hash_entry = match self.by_hash.entry(tx.hash) {
            Entry::Occupied(_) => {
                proof {
                    assert(by_hash.contains_key(tx.hash));
                    assert(self@.contains_key(by_hash[tx.hash].tx.key));
                    assert(self.by_hash@ =~= by_hash);
                }
                return None;
            },
            Entry::Vacant(entry) => entry,
        };
        let slot_entry = match self.expiring.entry(slot) {
            Entry::Occupied(_) => {
                proof {
                    assert(expiring.contains_key(slot));
                    assert(self.expiring@ =~= expiring);
                    assert(self.by_hash@ =~= by_hash);
                }
                return None;
            },
            Entry::Vacant(entry) => entry,
        };
        let stored = Arc::new(PooledTx { tx, id });
        hash_entry.insert(stored.clone());
        slot_entry.insert(stored.clone());
        proof {
            assert(self.by_hash@ =~= by_hash.insert(tx.hash, stored));
            assert(self.expiring@ =~= expiring.insert(slot, stored));
        }
        self.txs = Ghost(with_stored(self@, &stored));
        Some(stored)
    }

    pub fn remove(&mut self, stored: &PooledTx<T>)
        requires
            old(self).wf(),
            old(self)@.contains_key(stored.tx.key),
            old(self)@[stored.tx.key] == *stored,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(stored.tx.key),
    {
        self.by_hash.remove(&stored.tx.hash);
        if let TxKey::Expiring(id) = &stored.tx.key {
            self.expiring.remove(id);
        }
        self.txs = Ghost(self@.remove(stored.tx.key));
    }

    pub fn remove_expiring(&mut self, id: &B256) -> (removed: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match removed {
                Some(stored) => {
                    &&& stored.tx.key == TxKey::Expiring(*id)
                    &&& old(self)@.contains_key(stored.tx.key) && old(self)@[stored.tx.key] == *stored
                    &&& final(self)@ == old(self)@.remove(stored.tx.key)
                },
                None => !old(self)@.contains_key(TxKey::Expiring(*id)) && final(self)@ == old(self)@,
            },
    {
        let ghost expiring = self.expiring@;
        let Some(stored) = self.expiring.remove(id) else {
            assert(self.expiring@ =~= expiring);
            return None;
        };
        self.by_hash.remove(&stored.tx.hash);
        self.txs = Ghost(self@.remove(stored.tx.key));
        Some(stored)
    }
}

} // verus!
