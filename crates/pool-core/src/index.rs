//! Finds pooled transactions by hash and by the slot of an expiring nonce.

use crate::spec::*;
#[cfg(verus_keep_ghost)]
use crate::{lemmas::*, trusted::*};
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

spec fn with_stored<T>(txs: Map<TxKey, PooledTx>, stored: &Stored<T>) -> Map<TxKey, PooledTx> {
    txs.insert(stored@.tx.key, stored@)
}

pub struct Index<T> {
    by_hash: HashMap<B256, Stored<T>, FbBuildHasher<32>>,
    expiring: HashMap<B256, Stored<T>, FbBuildHasher<32>>,
    txs: Ghost<Map<TxKey, PooledTx>>,
}

impl<T> Stored<T> {
    pub(crate) fn share(&self) -> (shared: Self)
        ensures
            shared == *self,
    {
        Stored { tx: self.tx.clone(), id: self.id }
    }
}

impl<T> View for Index<T> {
    type V = Map<TxKey, PooledTx>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

pub open spec fn hashes_unique(txs: Map<TxKey, PooledTx>) -> bool {
    forall|a: TxKey, b: TxKey| #[trigger] txs.contains_key(a) && #[trigger] txs.contains_key(b)
        && txs[a].tx.hash == txs[b].tx.hash ==> a == b
}

impl<T> Index<T> {
    pub open spec fn wf(self) -> bool {
        self.is_indexed(Set::empty())
    }

    /// Finds every transaction, except that these slots were taken out already.
    pub closed spec fn is_indexed(self, taken: Set<TxKey>) -> bool {
        &&& keys_are_lawful()
        &&& hash_map_inv(&self.by_hash)
        &&& hash_map_inv(&self.expiring)
        &&& forall|hash: B256| #[trigger] self.by_hash@.contains_key(hash) ==> {
            let stored = self.by_hash@[hash];
            self@.contains_key(stored@.tx.key) && self@[stored@.tx.key] == stored@ && stored@.tx.hash == hash
        }
        &&& forall|key: TxKey| #[trigger] self@.contains_key(key) ==> {
            let hash = self@[key].tx.hash;
            self.by_hash@.contains_key(hash) && self.by_hash@[hash]@.tx.key == key
        }
        &&& forall|id: B256| #[trigger] self.expiring@.contains_key(id) ==> {
            let stored = self.expiring@[id];
            stored@.tx.key == TxKey::Expiring(id) && self@.contains_key(stored@.tx.key) && self@[stored@.tx.key] == stored@
        }
        &&& forall|id: B256| #[trigger] self@.contains_key(TxKey::Expiring(id)) ==> taken.contains(
            TxKey::Expiring(id),
        ) || self.expiring@.contains_key(id)
        &&& forall|id: B256| #[trigger] self.expiring@.contains_key(id) ==> !taken.contains(TxKey::Expiring(id))
    }

    pub fn new() -> (index: Self)
        requires
            keys_are_lawful(),
        ensures
            index.wf(),
            index@ == Map::<TxKey, PooledTx>::empty(),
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

    pub fn get(&self, hash: &B256) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => self@.contains_key(stored@.tx.key) && self@[stored@.tx.key] == stored@ && stored@.tx.hash
                    == *hash,
                None => forall|key: TxKey| #[trigger] self@.contains_key(key) ==> self@[key].tx.hash != *hash,
            },
    {
        self.by_hash.get(hash)
    }

    pub fn get_expiring(&self, id: &B256) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored@.tx.key == TxKey::Expiring(*id) && self@.contains_key(stored@.tx.key) && self@[stored@.tx.key]
                    == stored@,
                None => !self@.contains_key(TxKey::Expiring(*id)),
            },
    {
        self.expiring.get(id)
    }

    pub fn insert(&mut self, stored: &Stored<T>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored@.tx.key),
            forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash
                != stored@.tx.hash,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored@.tx.key, stored@),
    {
        self.by_hash.insert(stored.tx.facts.hash, stored.share());
        if let TxKey::Expiring(id) = stored.tx.facts.key {
            self.expiring.insert(id, stored.share());
        }
        self.txs = Ghost(with_stored(self@, stored));
    }

    /// Adds an expiring nonce transaction, unless there is one with its hash or slot. Looks up each
    /// only once.
    #[inline(always)]
    pub fn try_insert_expiring(&mut self, tx: Arc<PoolTx<T>>, slot: B256, id: u64) -> (inserted: Option<Stored<T>>)
        requires
            old(self).wf(),
            tx@.key == TxKey::Expiring(slot),
        ensures
            final(self).wf(),
            match inserted {
                Some(stored) => {
                    &&& stored@ == (PooledTx { tx: tx@, id })
                    &&& !old(self)@.contains_key(tx@.key)
                    &&& forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash != tx@.hash
                    &&& final(self)@ == old(self)@.insert(tx@.key, stored@)
                },
                None => {
                    &&& final(self)@ == old(self)@
                    &&& old(self)@.contains_key(tx@.key) || exists|key: TxKey| #[trigger] old(self)@.contains_key(key)
                        && old(self)@[key].tx.hash == tx@.hash
                },
            },
    {
        let ghost by_hash = self.by_hash@;
        let ghost expiring = self.expiring@;
        let hash_entry = match self.by_hash.entry(tx.facts.hash) {
            Entry::Occupied(_) => {
                proof {
                    assert(by_hash.contains_key(tx@.hash));
                    assert(self@.contains_key(by_hash[tx@.hash]@.tx.key));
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
        let stored = Stored { tx, id };
        hash_entry.insert(stored.share());
        slot_entry.insert(stored.share());
        proof {
            assert(self.by_hash@ =~= by_hash.insert(tx@.hash, stored));
            assert(self.expiring@ =~= expiring.insert(slot, stored));
        }
        self.txs = Ghost(with_stored(self@, &stored));
        Some(stored)
    }

    pub fn remove(&mut self, stored: &Stored<T>)
        requires
            old(self).wf(),
            old(self)@.contains_key(stored@.tx.key),
            old(self)@[stored@.tx.key] == stored@,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(stored@.tx.key),
    {
        self.by_hash.remove(&stored.tx.facts.hash);
        if let TxKey::Expiring(id) = stored.tx.facts.key {
            self.expiring.remove(&id);
        }
        self.txs = Ghost(self@.remove(stored@.tx.key));
    }

    /// Takes an expiring nonce transaction out by its slot. It is still found by its hash until
    /// forget.
    pub fn take_expiring(&mut self, id: &B256, Ghost(taken): Ghost<Set<TxKey>>) -> (found: Option<Stored<T>>)
        requires
            old(self).is_indexed(taken),
        ensures
            final(self)@ == old(self)@,
            match found {
                Some(stored) => {
                    let key = TxKey::Expiring(*id);
                    &&& final(self).is_indexed(taken.insert(key))
                    &&& stored@.tx.key == key
                    &&& !taken.contains(key)
                    &&& final(self)@.contains_key(key) && final(self)@[key] == stored@
                },
                None => final(self).is_indexed(taken) && (taken.contains(TxKey::Expiring(*id))
                    || !final(self)@.contains_key(TxKey::Expiring(*id))),
            },
    {
        let ghost expiring = self.expiring@;
        let found = self.expiring.remove(id);
        if found.is_none() {
            assert(self.expiring@ =~= expiring);
        }
        found
    }

    /// Forgets the hash of one that take_expiring took out.
    pub fn forget_taken(&mut self, stored: &Stored<T>, Ghost(taken): Ghost<Set<TxKey>>)
        requires
            old(self).is_indexed(taken),
            taken.contains(stored@.tx.key),
            old(self)@.contains_key(stored@.tx.key),
            old(self)@[stored@.tx.key] == stored@,
        ensures
            final(self).is_indexed(taken.remove(stored@.tx.key)),
            final(self)@ == old(self)@.remove(stored@.tx.key),
    {
        self.by_hash.remove(&stored.tx.facts.hash);
        self.txs = Ghost(self@.remove(stored@.tx.key));
    }

    /// Forgets the hashes of those that take_expiring took out.
    pub fn forget(&mut self, all: &Vec<Stored<T>>)
        requires
            old(self).is_indexed(keys_of(all@).to_set()),
            are_some_of(old(self)@, all@),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove_keys(keys_of(all@).to_set()),
    {
        let ghost before = self@;
        let ghost keys = keys_of(all@);
        proof {
            assert(keys.to_set().difference(keys.take(0).to_set()) =~= keys.to_set());
            assert(before.remove_keys(keys.take(0).to_set()) =~= before);
        }
        for i in 0..all.len()
            invariant
                keys == keys_of(all@),
                are_some_of(before, all@),
                self.is_indexed(keys.to_set().difference(keys.take(i as int).to_set())),
                self@ == before.remove_keys(keys.take(i as int).to_set()),
        {
            let ghost key = keys[i as int];
            let ghost done = keys.take(i as int);
            assert(keys.contains(key) && !done.contains(key));
            self.forget_taken(&all[i], Ghost(keys.to_set().difference(done.to_set())));
            proof {
                assert(keys.take(i + 1) =~= done.push(key));
                done.lemma_push_to_set_commute(key);
                assert(keys.to_set().difference(done.to_set()).remove(key) =~= keys.to_set().difference(done.push(key).to_set()));
                assert(self@ =~= before.remove_keys(done.push(key).to_set()));
            }
        }
        proof {
            assert(keys.take(all.len() as int) =~= keys);
            assert(keys.to_set().difference(keys.to_set()) =~= Set::empty());
        }
    }
}

} // verus!
