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
    by_hash: HashMap<B256, Arc<PooledTx<T>>, TxHasher>,
    expiring: HashMap<B256, Arc<PooledTx<T>>, TxHasher>,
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

    pub fn insert(&mut self, stored: &Arc<PooledTx<T>>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored.tx.key),
            forall|key: TxKey| #[trigger] old(self)@.contains_key(key) ==> old(self)@[key].tx.hash
                != stored.tx.hash,
            forall|a: Address| #[trigger] names(stored.tx, a) ==> named_by(old(self)@, a).len() < usize::MAX,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored.tx.key, **stored),
    {
        self.authorities.insert(Ghost(stored.tx.key), &stored.tx, Ghost(stored.id));
        self.by_hash.insert(stored.tx.hash, stored.clone());
        if let TxKey::Expiring(id) = stored.tx.key {
            self.expiring.insert(id, stored.clone());
        }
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
        self.authorities.remove(Ghost(stored.tx.key), &stored.tx);
        self.by_hash.remove(&stored.tx.hash);
        if let TxKey::Expiring(id) = &stored.tx.key {
            self.expiring.remove(id);
        }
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
        self.authorities.remove(Ghost(stored.tx.key), &stored.tx);
        self.by_hash.remove(&stored.tx.hash);
        Some(stored)
    }
}

} // verus!
