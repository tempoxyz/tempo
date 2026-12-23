//! The pool and what a block builder takes from it, with the contract of each operation.
//!
//! pool@ is the [Pool] that a [PoolCore] stands for, best@ the [Candidates] of a [Best]. Each
//! operation changes it as the rule of the same name says. The bodies only call the indexed
//! implementation, which Verus proves to meet the same contract.

#[cfg(verus_keep_ghost)]
use crate::spec::trusted::is_lawful_key;
use crate::{
    best::IndexedBest,
    pool::IndexedPool,
    spec::{reports::*, rules::*},
};
use alloy_primitives::{Address, B256};
use std::{hash::BuildHasher, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::builds_valid_hashers;

verus! {

#[verifier::reject_recursive_types(S)]
#[verifier::reject_recursive_types(AddressHasher)]
#[verifier::reject_recursive_types(TxHasher)]
pub struct PoolCore<T, S, AddressHasher, TxHasher> {
    inner: IndexedPool<T, S, AddressHasher, TxHasher>,
}

impl<T, S, AddressHasher, TxHasher> View for PoolCore<T, S, AddressHasher, TxHasher> {
    type V = Pool<T>;

    closed spec fn view(&self) -> Pool<T> {
        self.inner@
    }
}

impl<
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> PoolCore<T, S, AddressHasher, TxHasher> {
    /// Every operation can rely on this and has to keep it.
    pub open spec fn wf(self) -> bool {
        self.is_indexed() && is_valid(self@)
    }

    /// The indexes agree with pool@.
    pub closed spec fn is_indexed(self) -> bool {
        self.inner.wf()
    }

    pub fn new(limits: Limits) -> (pool: Self)
        requires
            is_lawful_key::<NonceId>(),
            is_lawful_key::<Address>(),
            is_lawful_key::<B256>(),
            builds_valid_hashers::<S>(),
            builds_valid_hashers::<AddressHasher>(),
            builds_valid_hashers::<TxHasher>(),
        ensures
            pool.wf(),
            pool@ == Pool::<T>::empty(limits),
    {
        PoolCore { inner: IndexedPool::new(limits) }
    }

    pub fn add(&mut self, tx: Tx<T>, state_nonce: u64) -> (result: Result<Added<T>, Reject>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match result {
                Ok(added) => {
                    &&& old(self)@.add(tx, state_nonce) == Ok::<_, Reject>(final(self)@)
                    &&& added.reports(tx.key, old(self)@, old(self)@.admit(tx, state_nonce)->Ok_0, final(self)@)
                },
                Err(reject) => {
                    &&& old(self)@.add(tx, state_nonce) == Err::<Pool<T>, _>(reject)
                    &&& final(self)@ == old(self)@
                },
            },
    {
        self.inner.add(tx, state_nonce)
    }

    /// The report needs distinct changes. The pool is right without.
    pub fn update(&mut self, changes: Vec<Change>) -> (updated: Updated<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.update(changes@),
            are_distinct(changes@) ==> updated.reports(old(self)@, old(self)@.apply_all(changes@), final(self)@),
    {
        self.inner.update(changes)
    }

    pub fn remove(&mut self, hashes: &[B256]) -> (removed: Removed<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(hashes@.to_set()),
            removed.reports(old(self)@, old(self)@.without(old(self)@.keys_of_hashes(hashes@.to_set())), final(self)@),
    {
        self.inner.remove(hashes)
    }

    pub fn set_base_fee(&mut self, base_fee: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_base_fee(base_fee),
    {
        self.inner.set_base_fee(base_fee)
    }

    /// The pending transactions for a block at this base fee.
    pub fn best(&self, base_fee: u64) -> (best: Best<T, S>)
        requires
            self.wf(),
        ensures
            best.wf(),
            best@ == self@.candidates(base_fee),
    {
        Best { inner: self.inner.best(base_fee) }
    }

    /// It is in the pool, and pending.
    pub fn is_pending(&self, key: &TxKey) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending == self@.subpool(true).contains(*key),
    {
        self.inner.is_pending(key)
    }

    /// The pending transactions, or the queued ones, in no particular order.
    pub fn list(&self, pending: bool) -> (txs: Vec<&PooledTx<T>>)
        requires
            self.wf(),
        ensures
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).no_duplicates(),
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).to_set() == self@.subpool(pending),
            forall|i: int| 0 <= i < txs@.len() ==> self@.has(*#[trigger] txs@[i]),
    {
        self.inner.list(pending)
    }

    pub fn get_by_hash(&self, hash: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.hash == *hash && self@.has(**stored),
                None => !self@.has_hash(*hash),
            },
    {
        self.inner.get_by_hash(hash)
    }

    pub fn get_expiring(&self, slot: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.key == TxKey::Expiring(*slot) && self@.has(**stored),
                None => !self@.txs.contains_key(TxKey::Expiring(*slot)),
            },
    {
        self.inner.get_expiring(slot)
    }

    pub fn get(&self, lane: NonceId, nonce: u64) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.key == TxKey::Lane(lane, nonce) && self@.has(**stored),
                None => !self@.txs.contains_key(TxKey::Lane(lane, nonce)),
            },
    {
        self.inner.get(lane, nonce)
    }

    pub fn next_nonce(&self, lane: &NonceId) -> (nonce: Option<u64>)
        requires
            self.wf(),
        ensures
            nonce == self@.nonces.get(*lane),
    {
        self.inner.next_nonce(lane)
    }

    /// The lane's transactions from this nonce on.
    pub fn lane_from(&self, lane: &NonceId, nonce: u64) -> (txs: &[LaneTx<T>])
        requires
            self.wf(),
        ensures
            lists(
                txs@.map_values(|tx: LaneTx<T>| tx.stored),
                self@,
                self@.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(l, n) && l == *lane && n >= nonce),
            ),
            is_in_nonce_order(txs@.map_values(|tx: LaneTx<T>| tx.stored)),
    {
        self.inner.lane_from(lane, nonce)
    }

    pub fn base_fee(&self) -> (base_fee: u64)
        requires
            self.wf(),
        ensures
            base_fee == self@.base_fee,
    {
        self.inner.base_fee()
    }

    /// How many transactions are pending, or queued.
    pub fn len(&self, pending: bool) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.subpool(pending).len(),
    {
        self.inner.len(pending)
    }

    pub fn size(&self, pending: bool) -> (size: u128)
        requires
            self.wf(),
        ensures
            size == self@.subpool_size(pending),
    {
        self.inner.size(pending)
    }

    /// How many transactions name the authority.
    pub fn named_by(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == self@.named_by(*authority).len(),
    {
        self.inner.named_by(authority)
    }
}

/// Hands out the pending transactions, best first.
#[verifier::reject_recursive_types(S)]
pub struct Best<T, S> {
    inner: IndexedBest<T, S>,
}

impl<T, S> View for Best<T, S> {
    type V = Candidates<T>;

    closed spec fn view(&self) -> Candidates<T> {
        self.inner@
    }
}

impl<T, S: BuildHasher + Default> Best<T, S> {
    pub closed spec fn wf(self) -> bool {
        self.inner.wf()
    }

    /// Takes the best one that is ready.
    pub fn next(&mut self) -> (best: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match best {
                Some(stored) => {
                    &&& old(self)@.is_best(stored.tx.key)
                    &&& old(self)@.has(*stored)
                    &&& final(self)@ == old(self)@.take(stored.tx.key)
                },
                None => {
                    &&& forall|key: TxKey| !#[trigger] old(self)@.is_ready(key)
                    &&& final(self)@ == old(self)@
                },
            },
    {
        self.inner.next()
    }

    pub fn skip(&mut self, lane: NonceId)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.skip(lane),
    {
        self.inner.skip(lane)
    }

    pub fn add(&mut self, stored: Arc<PooledTx<T>>, pool_nonce: u64)
        requires
            old(self).wf(),
            forall|key: TxKey| #[trigger] old(self)@.txs.contains_key(key) && key != stored.tx.key
                ==> old(self)@.txs[key].id != stored.id,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.add(*stored, pool_nonce),
    {
        self.inner.add(stored, pool_nonce)
    }
}

} // verus!
