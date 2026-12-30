//! The pool and what a block builder takes from it, with the contract of each operation.
//!
//! pool@ is the [Pool] that a pool stands for, best@ the [Candidates] of an iterator. Every contract
//! says the same: the operation keeps wf() and does what the rule of its name says, which
//! check_contracts.py checks. [PoolCore](crate::PoolCore) and [Best](crate::Best) implement these.

use crate::spec::{results::*, rules::*};
use alloy_primitives::B256;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub trait PoolOperations<T>: Sized + View<V = Pool> {
    type Best: BestOperations<T>;

    /// Every operation can rely on this and has to keep it.
    spec fn wf(self) -> bool;

    proof fn wf_is_valid(self)
        requires
            self.wf(),
        ensures
            is_valid(self@),
    ;

    fn new(limits: Limits) -> (pool: Self)
        ensures
            pool.wf(),
            pool@ == Pool::new(limits),
    ;

    fn add(&mut self, tx: Arc<PoolTx<T>>, state_nonce: u64) -> (result: Result<Added<T>, Reject>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, result.deep_view()) == old(self)@.add(tx@, state_nonce),
    ;

    fn update(&mut self, changes: Vec<Change>) -> (updated: Updated<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, updated.deep_view()) == old(self)@.update(changes@),
    ;

    fn remove(&mut self, hashes: &[B256]) -> (removed: Removed<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, removed.deep_view()) == old(self)@.remove(hashes@),
    ;

    fn set_base_fee(&mut self, base_fee: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_base_fee(base_fee),
    ;

    /// The pending transactions for a block at this base fee.
    fn best(&self, base_fee: u64) -> (best: Self::Best)
        requires
            self.wf(),
        ensures
            best.wf(),
            best@ == self@.best(base_fee),
    ;

    /// It is in the pool, and pending.
    fn is_pending(&self, key: &TxKey) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending == self@.is_pending(*key),
    ;

    /// The pending transactions, or the queued ones, lowest ranked first.
    fn list(&self, pending: bool) -> (txs: Vec<&Stored<T>>)
        requires
            self.wf(),
        ensures
            txs.deep_view() == self@.list(pending),
    ;

    fn get_by_hash(&self, hash: &B256) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            stored.deep_view() == self@.get_by_hash(*hash),
    ;

    fn get(&self, lane: NonceId, nonce: u64) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            stored.deep_view() == self@.get(lane, nonce),
    ;

    fn next_nonce(&self, lane: &NonceId) -> (nonce: Option<u64>)
        requires
            self.wf(),
        ensures
            nonce == self@.next_nonce(*lane),
    ;

    /// The lane's transactions from this nonce on.
    fn lane_from(&self, lane: &NonceId, nonce: u64) -> (txs: Vec<&Stored<T>>)
        requires
            self.wf(),
        ensures
            txs.deep_view() == self@.lane_from(*lane, nonce),
    ;

    fn base_fee(&self) -> (base_fee: u64)
        requires
            self.wf(),
        ensures
            base_fee == self@.base_fee,
    ;

    /// How many transactions are pending, or queued.
    fn subpool_len(&self, pending: bool) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.subpool_len(pending),
    ;

    fn subpool_size(&self, pending: bool) -> (size: u128)
        requires
            self.wf(),
        ensures
            size == self@.subpool_size(pending),
    ;
}

/// Hands out the pending transactions, best first.
pub trait BestOperations<T>: Sized + View<V = Candidates> {
    spec fn wf(self) -> bool;

    /// Takes the best one that is ready.
    fn next(&mut self) -> (best: Option<Stored<T>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, best.deep_view()) == old(self)@.next(),
    ;

    fn skip(&mut self, lane: NonceId)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.skip(lane),
    ;

    fn add(&mut self, stored: Stored<T>, pool_nonce: u64)
        requires
            old(self).wf(),
            forall|key: TxKey| #[trigger] old(self)@.txs.contains_key(key) && key != stored@.tx.key
                ==> old(self)@.txs[key].id != stored.id,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.add(stored@, pool_nonce),
    ;
}

} // verus!
