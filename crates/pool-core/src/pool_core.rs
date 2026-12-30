//! The types to use. They only call the indexed implementation.

use crate::{best::IndexedBest, pool::IndexedPool, spec::*};
use alloy_primitives::B256;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

/// The pool.
pub struct PoolCore<T> {
    inner: IndexedPool<T>,
}

impl<T> View for PoolCore<T> {
    type V = Pool;

    closed spec fn view(&self) -> Pool {
        self.inner@
    }
}

impl<T> PoolOperations<T> for PoolCore<T> {
    type Best = Best<T>;

    closed spec fn wf(self) -> bool {
        self.inner.wf() && is_valid(self@)
    }

    proof fn wf_is_valid(self) {
    }

    fn new(limits: Limits) -> Self {
        PoolCore { inner: IndexedPool::new(limits) }
    }

    fn add(&mut self, tx: Arc<PoolTx<T>>, state_nonce: u64) -> Result<Added<T>, Reject> {
        self.inner.add(tx, state_nonce)
    }

    fn update(&mut self, changes: Vec<Change>) -> Updated<T> {
        self.inner.update(changes)
    }

    fn remove(&mut self, hashes: &[B256]) -> Removed<T> {
        self.inner.remove(hashes)
    }

    fn set_base_fee(&mut self, base_fee: u64) {
        self.inner.set_base_fee(base_fee)
    }

    fn best(&self, base_fee: u64) -> Best<T> {
        Best { inner: self.inner.best(base_fee) }
    }

    fn is_pending(&self, key: &TxKey) -> bool {
        self.inner.is_pending(key)
    }

    fn list(&self, pending: bool) -> Vec<&Stored<T>> {
        self.inner.list(pending)
    }

    fn get_by_hash(&self, hash: &B256) -> Option<&Stored<T>> {
        self.inner.get_by_hash(hash)
    }

    fn get(&self, lane: NonceId, nonce: u64) -> Option<&Stored<T>> {
        self.inner.get(lane, nonce)
    }

    fn next_nonce(&self, lane: &NonceId) -> Option<u64> {
        self.inner.next_nonce(lane)
    }

    fn lane_from(&self, lane: &NonceId, nonce: u64) -> Vec<&Stored<T>> {
        self.inner.lane_from(lane, nonce)
    }

    fn base_fee(&self) -> u64 {
        self.inner.base_fee()
    }

    fn subpool_len(&self, pending: bool) -> usize {
        self.inner.subpool_len(pending)
    }

    fn subpool_size(&self, pending: bool) -> u128 {
        self.inner.subpool_size(pending)
    }
}

/// Hands out the pending transactions of a pool, best first.
pub struct Best<T> {
    inner: IndexedBest<T>,
}

impl<T> View for Best<T> {
    type V = Candidates;

    closed spec fn view(&self) -> Candidates {
        self.inner@
    }
}

impl<T> BestOperations<T> for Best<T> {
    closed spec fn wf(self) -> bool {
        self.inner.wf()
    }

    fn next(&mut self) -> Option<Stored<T>> {
        self.inner.next()
    }

    fn skip(&mut self, lane: NonceId) {
        self.inner.skip(lane)
    }

    fn add(&mut self, stored: Stored<T>, pool_nonce: u64) {
        self.inner.add(stored, pool_nonce)
    }
}

} // verus!
