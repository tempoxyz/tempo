//! Finds pooled transactions by hash and by unordered sequence, and counts them per authority.

use crate::{authorities::*, spec::*};
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash},
    sync::Arc,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;

verus! {

broadcast use group_hash_axioms;

#[verifier::reject_recursive_types(SequenceId)]
#[verifier::reject_recursive_types(S)]
#[verifier::reject_recursive_types(AddressHasher)]
#[verifier::reject_recursive_types(TxHasher)]
pub struct Index<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    by_hash: HashMap<TxHash, Arc<Stored<SequenceId, Address, T>>, TxHasher>,
    unordered: HashMap<SequenceId, Arc<Stored<SequenceId, Address, T>>, S>,
    authorities: Authorities<SequenceId, Address, T, AddressHasher>,
}

impl<SequenceId, Address, T, S, AddressHasher, TxHasher> View for Index<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    type V = Map<TxKey<SequenceId>, PooledTx<Address, T>>;

    closed spec fn view(&self) -> Self::V {
        self.authorities@
    }
}

pub open spec fn hashes_unique<SequenceId, Address, T>(txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>) -> bool {
    forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] txs.contains_key(a) && #[trigger] txs.contains_key(b)
        && txs[a].tx.hash == txs[b].tx.hash ==> a == b
}

impl<
    SequenceId: Copy + Eq + Hash,
    Address: Copy + Eq + Hash,
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> Index<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<SequenceId>()
        &&& is_lawful_key::<TxHash>()
        &&& builds_valid_hashers::<S>()
        &&& builds_valid_hashers::<TxHasher>()
        &&& hash_map_inv(&self.by_hash)
        &&& hash_map_inv(&self.unordered)
        &&& self.authorities.wf()
        &&& forall|hash: TxHash| #[trigger] self.by_hash@.contains_key(hash) ==> {
            let stored = self.by_hash@[hash];
            self@.contains_key(stored.key) && self@[stored.key] == stored.pooled && stored.pooled.tx.hash == hash
        }
        &&& forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) ==> {
            let hash = self@[key].tx.hash;
            self.by_hash@.contains_key(hash) && self.by_hash@[hash].key == key
        }
        &&& forall|id: SequenceId| #[trigger] self.unordered@.contains_key(id) ==> {
            let stored = self.unordered@[id];
            stored.key == TxKey::Unordered(id) && self@.contains_key(stored.key) && self@[stored.key] == stored.pooled
        }
        &&& forall|id: SequenceId| #[trigger] self@.contains_key(TxKey::Unordered(id)) ==> self.unordered@.contains_key(id)
    }

    pub fn new() -> (index: Self)
        requires
            is_lawful_key::<SequenceId>(),
            is_lawful_key::<Address>(),
            is_lawful_key::<TxHash>(),
            builds_valid_hashers::<S>(),
            builds_valid_hashers::<AddressHasher>(),
            builds_valid_hashers::<TxHasher>(),
        ensures
            index.wf(),
            index@ == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
    {
        Index { by_hash: HashMap::default(), unordered: HashMap::default(), authorities: Authorities::new() }
    }

    pub proof fn lemma_unique(self)
        requires
            self.wf(),
        ensures
            hashes_unique(self@),
    {
    }

    pub fn get(&self, hash: &TxHash) -> (stored: Option<&Arc<Stored<SequenceId, Address, T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => self@.contains_key(stored.key) && self@[stored.key] == stored.pooled && stored.pooled.tx.hash
                    == *hash,
                None => forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) ==> self@[key].tx.hash != *hash,
            },
    {
        self.by_hash.get(hash)
    }

    pub fn get_unordered(&self, id: &SequenceId) -> (stored: Option<&Arc<Stored<SequenceId, Address, T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.key == TxKey::Unordered(*id) && self@.contains_key(stored.key) && self@[stored.key]
                    == stored.pooled,
                None => !self@.contains_key(TxKey::Unordered(*id)),
            },
    {
        self.unordered.get(id)
    }

    pub fn count(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == named_by(self@, *authority).len(),
    {
        self.authorities.count(authority)
    }

    pub fn first_blocking(&self, tx: &Tx<Address, T>, freed: Option<&Tx<Address, T>>, max: usize) -> (index: Option<usize>)
        requires
            self.wf(),
            freed matches Some(freed) ==> forall|a: Address| #[trigger] names(*freed, a) ==> named_by(self@, a).len() > 0,
        ensures
            match index {
                Some(i) => i < 4 && blocks_without(self@, *tx, freed, max, i as int) && forall|j: int|
                    0 <= j < i ==> !blocks_without(self@, *tx, freed, max, j),
                None => forall|j: int| 0 <= j < 4 ==> !blocks_without(self@, *tx, freed, max, j),
            },
    {
        self.authorities.first_blocking(tx, freed, max)
    }

    pub fn insert(&mut self, stored: &Arc<Stored<SequenceId, Address, T>>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored.key),
            forall|key: TxKey<SequenceId>| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash
                != stored.pooled.tx.hash,
            forall|a: Address| #[trigger] names(stored.pooled.tx, a) ==> named_by(old(self)@, a).len() < usize::MAX,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored.key, stored.pooled),
    {
        self.authorities.insert(Ghost(stored.key), &stored.pooled.tx, Ghost(stored.pooled.id));
        self.by_hash.insert(stored.pooled.tx.hash, stored.clone());
        if let TxKey::Unordered(id) = stored.key {
            self.unordered.insert(id, stored.clone());
        }
    }

    pub fn remove(&mut self, stored: &Stored<SequenceId, Address, T>)
        requires
            old(self).wf(),
            old(self)@.contains_key(stored.key),
            old(self)@[stored.key] == stored.pooled,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(stored.key),
    {
        self.authorities.remove(Ghost(stored.key), &stored.pooled.tx);
        self.by_hash.remove(&stored.pooled.tx.hash);
        if let TxKey::Unordered(id) = &stored.key {
            self.unordered.remove(id);
        }
    }

    pub fn remove_unordered(&mut self, id: &SequenceId) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match removed {
                Some(stored) => {
                    &&& stored.key == TxKey::Unordered(*id)
                    &&& old(self)@.contains_key(stored.key) && old(self)@[stored.key] == stored.pooled
                    &&& final(self)@ == old(self)@.remove(stored.key)
                },
                None => !old(self)@.contains_key(TxKey::Unordered(*id)) && final(self)@ == old(self)@,
            },
    {
        let ghost unordered = self.unordered@;
        let Some(stored) = self.unordered.remove(id) else {
            assert(self.unordered@ =~= unordered);
            return None;
        };
        self.authorities.remove(Ghost(stored.key), &stored.pooled.tx);
        self.by_hash.remove(&stored.pooled.tx.hash);
        Some(stored)
    }
}

} // verus!
