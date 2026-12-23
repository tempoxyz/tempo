//! Finds pooled transactions by hash and by the slot of an expiring nonce, and counts them per authority.

use crate::{authorities::*, spec::*};
use alloy_primitives::{Address, B256};
use std::{collections::HashMap, hash::BuildHasher, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;

verus! {

broadcast use group_hash_axioms;

#[verifier::reject_recursive_types(AddressHasher)]
#[verifier::reject_recursive_types(TxHasher)]
pub struct Index<T, AddressHasher, TxHasher> {
    by_hash: HashMap<B256, Arc<Stored<T>>, TxHasher>,
    expiring: HashMap<B256, Arc<Stored<T>>, TxHasher>,
    authorities: Authorities<T, AddressHasher>,
}

impl<T, AddressHasher, TxHasher> View for Index<T, AddressHasher, TxHasher> {
    type V = Map<TxKey, PooledTx<T>>;

    closed spec fn view(&self) -> Self::V {
        self.authorities@
    }
}

pub open spec fn hashes_unique<T>(txs: Map<TxKey, PooledTx<T>>) -> bool {
    forall|a: TxKey, b: TxKey| #[trigger] txs.contains_key(a) && #[trigger] txs.contains_key(b)
        && txs[a].tx.hash == txs[b].tx.hash ==> a == b
}

impl<
    T,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> Index<T, AddressHasher, TxHasher> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<B256>()
        &&& builds_valid_hashers::<TxHasher>()
        &&& hash_map_inv(&self.by_hash)
        &&& hash_map_inv(&self.expiring)
        &&& self.authorities.wf()
        &&& forall|hash: B256| #[trigger] self.by_hash@.contains_key(hash) ==> {
            let stored = self.by_hash@[hash];
            self@.contains_key(stored.key) && self@[stored.key] == stored.pooled && stored.pooled.tx.hash == hash
        }
        &&& forall|key: TxKey| #[trigger] self@.contains_key(key) ==> {
            let hash = self@[key].tx.hash;
            self.by_hash@.contains_key(hash) && self.by_hash@[hash].key == key
        }
        &&& forall|id: B256| #[trigger] self.expiring@.contains_key(id) ==> {
            let stored = self.expiring@[id];
            stored.key == TxKey::Expiring(id) && self@.contains_key(stored.key) && self@[stored.key] == stored.pooled
        }
        &&& forall|id: B256| #[trigger] self@.contains_key(TxKey::Expiring(id)) ==> self.expiring@.contains_key(id)
    }

    pub fn new() -> (index: Self)
        requires
            is_lawful_key::<Address>(),
            is_lawful_key::<B256>(),
            builds_valid_hashers::<AddressHasher>(),
            builds_valid_hashers::<TxHasher>(),
        ensures
            index.wf(),
            index@ == Map::<TxKey, PooledTx<T>>::empty(),
    {
        Index { by_hash: HashMap::default(), expiring: HashMap::default(), authorities: Authorities::new() }
    }

    pub proof fn lemma_unique(self)
        requires
            self.wf(),
        ensures
            hashes_unique(self@),
    {
    }

    pub fn get(&self, hash: &B256) -> (stored: Option<&Arc<Stored<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => self@.contains_key(stored.key) && self@[stored.key] == stored.pooled && stored.pooled.tx.hash
                    == *hash,
                None => forall|key: TxKey| #[trigger] self@.contains_key(key) ==> self@[key].tx.hash != *hash,
            },
    {
        self.by_hash.get(hash)
    }

    pub fn get_expiring(&self, id: &B256) -> (stored: Option<&Arc<Stored<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.key == TxKey::Expiring(*id) && self@.contains_key(stored.key) && self@[stored.key]
                    == stored.pooled,
                None => !self@.contains_key(TxKey::Expiring(*id)),
            },
    {
        self.expiring.get(id)
    }

    pub fn count(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == named_by(self@, *authority).len(),
    {
        self.authorities.count(authority)
    }

    pub fn first_blocking(&self, tx: &Tx<T>, freed: Option<&Tx<T>>, max: usize) -> (index: Option<usize>)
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

    pub fn insert(&mut self, stored: &Arc<Stored<T>>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored.key),
            forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash
                != stored.pooled.tx.hash,
            forall|a: Address| #[trigger] names(stored.pooled.tx, a) ==> named_by(old(self)@, a).len() < usize::MAX,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored.key, stored.pooled),
    {
        self.authorities.insert(Ghost(stored.key), &stored.pooled.tx, Ghost(stored.pooled.id));
        self.by_hash.insert(stored.pooled.tx.hash, stored.clone());
        if let TxKey::Expiring(id) = stored.key {
            self.expiring.insert(id, stored.clone());
        }
    }

    pub fn remove(&mut self, stored: &Stored<T>)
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
        if let TxKey::Expiring(id) = &stored.key {
            self.expiring.remove(id);
        }
    }

    pub fn remove_expiring(&mut self, id: &B256) -> (removed: Option<Arc<Stored<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match removed {
                Some(stored) => {
                    &&& stored.key == TxKey::Expiring(*id)
                    &&& old(self)@.contains_key(stored.key) && old(self)@[stored.key] == stored.pooled
                    &&& final(self)@ == old(self)@.remove(stored.key)
                },
                None => !old(self)@.contains_key(TxKey::Expiring(*id)) && final(self)@ == old(self)@,
            },
    {
        let ghost expiring = self.expiring@;
        let Some(stored) = self.expiring.remove(id) else {
            assert(self.expiring@ =~= expiring);
            return None;
        };
        self.authorities.remove(Ghost(stored.key), &stored.pooled.tx);
        self.by_hash.remove(&stored.pooled.tx.hash);
        Some(stored)
    }
}

} // verus!
