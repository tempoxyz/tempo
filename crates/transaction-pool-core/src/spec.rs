//! The specification: the naive tracker the index is proved equal to.
//!
//! This is the file to review. Everything else in the crate is implementation and proof,
//! checked by Verus against the definitions here.
//!
//! The theorems are the contracts of the functions in footprints.rs:
//!
//! - FootprintIndex::add: the tracked set afterwards equals naive_add.
//! - FootprintIndex::remove: the tracked set afterwards equals naive_remove.
//! - FootprintIndex::take_stale: the tracked set afterwards equals naive_take_stale, and the
//!   returned ids are exactly the removed transactions.
//!
//! What they assume of callers: nothing beyond the index's own invariant, which new
//! establishes and every operation keeps.

use vstd::prelude::*;

verus! {

/// A piece of state, as numbered by the caller.
pub type Key = u64;

/// A transaction, as numbered by the caller.
pub type TxId = u64;

/// What is tracked: each transaction and the keys its validation read.
pub type Footprints = Map<TxId, Seq<Key>>;

/// Start tracking a transaction, unless its id is already tracked.
pub open spec fn naive_add(txs: Footprints, id: TxId, reads: Seq<Key>) -> Footprints {
    if txs.contains_key(id) { txs } else { txs.insert(id, reads) }
}

/// Stop tracking a transaction.
pub open spec fn naive_remove(txs: Footprints, id: TxId) -> Footprints {
    txs.remove(id)
}

/// The transaction read at least one of the changed keys.
pub open spec fn reads_any(reads: Seq<Key>, changed: Set<Key>) -> bool {
    exists|i: int| 0 <= i < reads.len() && changed.contains(#[trigger] reads[i])
}

/// Stop tracking every transaction that read a changed key; keep the rest untouched.
pub open spec fn naive_take_stale(txs: Footprints, changed: Set<Key>) -> Footprints {
    txs.filter_keys(|id: TxId| !reads_any(txs[id], changed))
}

} // verus!
