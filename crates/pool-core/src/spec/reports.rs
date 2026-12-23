//! What the operations return.

use crate::spec::rules::*;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub struct Added<T> {
    pub stored: Arc<PooledTx<T>>,
    pub pending: bool,
    /// The one that had its lane and nonce.
    pub replaced: Option<Arc<PooledTx<T>>>,
    /// The lane's transactions that went from queued to pending before the eviction, in nonce
    /// order.
    pub promoted: Vec<Arc<PooledTx<T>>>,
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

/// What a removal did.
#[derive(Debug)]
pub struct Removed<T> {
    /// Those with the given hashes.
    pub removed: Vec<Arc<PooledTx<T>>>,
    /// Those that no longer fit in the pool.
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

pub struct Updated<T> {
    pub mined: Vec<Arc<PooledTx<T>>>,
    /// The transactions that went from queued to pending, before the eviction. Those of a lane
    /// are in nonce order.
    pub promoted: Vec<Arc<PooledTx<T>>>,
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

pub struct LaneTx<T> {
    pub nonce: u64,
    pub stored: Arc<PooledTx<T>>,
}

impl<T> Added<T> {
    /// What adding the transaction with this key did. The limits are enforced on admitted, which
    /// gives after.
    pub open spec fn reports(self, key: TxKey, before: Pool<T>, admitted: Pool<T>, after: Pool<T>) -> bool {
        &&& self.stored.tx.key == key && after.has(*self.stored)
        &&& self.pending == admitted.is_pending(key)
        &&& match self.replaced {
            Some(replaced) => replaced.tx.key == key && before.has(*replaced),
            None => !before.txs.contains_key(key),
        }
        &&& lists(self.promoted@, admitted, promoted(before, admitted).remove(key))
        &&& is_in_nonce_order(self.promoted@)
        &&& lists(self.evicted@, admitted, gone(admitted, after))
    }
}

impl<T> Removed<T> {
    /// The limits are enforced on kept, which gives after.
    pub open spec fn reports(self, before: Pool<T>, kept: Pool<T>, after: Pool<T>) -> bool {
        &&& lists(self.removed@, before, gone(before, kept))
        &&& lists(self.evicted@, kept, gone(kept, after))
    }
}

impl<T> Updated<T> {
    /// The limits are enforced on applied, which gives after.
    pub open spec fn reports(self, before: Pool<T>, applied: Pool<T>, after: Pool<T>) -> bool {
        &&& lists(self.mined@, before, gone(before, applied))
        &&& lists(self.promoted@, applied, promoted(before, applied))
        &&& is_in_nonce_order(self.promoted@)
        &&& lists(self.evicted@, applied, gone(applied, after))
    }
}

/// The transactions that are no longer in the pool.
pub open spec fn gone<T>(before: Pool<T>, after: Pool<T>) -> Set<TxKey> {
    before.txs.dom().difference(after.txs.dom())
}

/// The transactions that went from queued to pending.
pub open spec fn promoted<T>(before: Pool<T>, after: Pool<T>) -> Set<TxKey> {
    before.subpool(false).intersect(after.subpool(true))
}

/// Each of these transactions of the pool once, and nothing else.
pub open spec fn lists<T>(listed: Seq<Arc<PooledTx<T>>>, pool: Pool<T>, keys: Set<TxKey>) -> bool {
    &&& keys_of(listed).no_duplicates()
    &&& keys_of(listed).to_set() == keys
    &&& forall|i: int| 0 <= i < listed.len() ==> pool.has(*#[trigger] listed[i])
}

/// Those of a lane, that is. Lanes can be mixed.
pub open spec fn is_in_nonce_order<T>(listed: Seq<Arc<PooledTx<T>>>) -> bool {
    forall|i: int, j: int| 0 <= i < j < listed.len()
        ==> is_later(#[trigger] keys_of(listed)[i], #[trigger] keys_of(listed)[j])
}

/// If both are of one lane, the second has the higher nonce.
pub open spec fn is_later(first: TxKey, second: TxKey) -> bool {
    first matches TxKey::Lane(a, m) ==> second matches TxKey::Lane(b, n) ==> a == b ==> m < n
}

pub open spec fn keys_of<T>(listed: Seq<Arc<PooledTx<T>>>) -> Seq<TxKey> {
    listed.map_values(|stored: Arc<PooledTx<T>>| stored.tx.key)
}

/// No two changes affect the same transaction.
pub open spec fn are_distinct(changes: Seq<Change>) -> bool {
    forall|i: int, j: int, key: TxKey| 0 <= i < j < changes.len()
        ==> !(#[trigger] changes[i].affects(key) && #[trigger] changes[j].affects(key))
}

} // verus!
