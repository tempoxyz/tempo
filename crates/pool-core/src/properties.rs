//! What follows from the specification. Only the statements matter for a review, not the proofs.

use crate::{lemmas::*, spec::*};
use alloy_primitives::B256;
use vstd::prelude::*;

verus! {

/// Every pool a [PoolCore](crate::PoolCore) can be in satisfies this, by [PoolCore::is_consistent](crate::PoolCore::is_consistent).
pub open spec fn is_consistent<T>(pool: Pool<T>) -> bool {
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].tx.key == key && pool.txs[key].id
        < pool.next_id
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
    &&& forall|lane: NonceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce))
        ==> pool.nonces.contains_key(lane)
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].tx.hash == pool.txs[b].tx.hash ==> a == b
}

// Limits

pub open spec fn is_within_limits<T>(pool: Pool<T>) -> bool {
    forall|limit: Limit| !#[trigger] pool.is_over(limit)
}

/// Enforcing a limit makes it hold, and breaks no other.
pub proof fn enforce_works<T>(pool: Pool<T>, limit: Limit)
    requires
        is_consistent(pool),
    ensures
        is_consistent(pool.enforce(limit)),
        !pool.enforce(limit).is_over(limit),
        forall|other: Limit| !pool.is_over(other) ==> !#[trigger] pool.enforce(limit).is_over(other),
    decreases pool.txs.len(),
{
    if pool.is_over(limit) {
        has_victim(pool, limit);
        let victim = pool.victim(limit);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_without_consistent(pool, set![victim]);
        enforce_works(after, limit);
        assert forall|other: Limit| !pool.is_over(other) implies !#[trigger] pool.enforce(limit).is_over(other) by {
            lemma_evicted(pool, limit, other);
        }
    }
}

/// Every limit holds after every add. A rejected transaction leaves the pool as it was.
pub proof fn add_keeps_limits<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_consistent(pool),
        is_within_limits(pool),
    ensures
        pool.add(tx, state_nonce) matches Ok(after) ==> is_within_limits(after),
{
    if pool.add(tx, state_nonce) is Ok {
        let admitted = pool.admit(tx, state_nonce)->Ok_0;
        let limits = limits_of(tx);
        lemma_admitted(pool, tx, state_nonce);
        assert(limits.take(limits.len() as int) =~= limits);
        lemma_enforce_all(admitted, limits, tx.key, limits.len() as int);
    }
}

/// Every limit holds after every block.
pub proof fn update_keeps_limits<T>(pool: Pool<T>, nonces: Seq<(NonceId, u64)>)
    requires
        is_consistent(pool),
        is_within_limits(pool),
    ensures
        is_within_limits(pool.update(nonces)),
{
    lemma_nonces_set(pool, nonces);
    let after = pool.set_nonces(nonces);
    lemma_enforce_both(pool, after);
}

/// Every limit holds after every removal.
pub proof fn remove_keeps_limits<T>(pool: Pool<T>, hashes: Set<B256>)
    requires
        is_consistent(pool),
        is_within_limits(pool),
    ensures
        is_within_limits(pool.remove(hashes)),
{
    let keys = pool.keys_of_hashes(hashes);
    lemma_without_consistent(pool, keys);
    let after = pool.without(keys);
    lemma_enforce_both(pool, after);
}

/// What is over the limits doesn't depend on the base fee.
pub proof fn base_fee_keeps_limits<T>(pool: Pool<T>, base_fee: u64)
    requires
        is_within_limits(pool),
    ensures
        is_within_limits(pool.set_base_fee(base_fee)),
{
    let after = pool.set_base_fee(base_fee);
    assert(after.subpool(true) =~= pool.subpool(true));
    assert(after.subpool(false) =~= pool.subpool(false));
    assert forall|limit: Limit| !#[trigger] after.is_over(limit) by {
        assert(!pool.is_over(limit));
        assert(after.counted(limit) =~= pool.counted(limit));
    }
}

/// Evicting a pending transaction never leaves another one queued, or the other way around.
pub proof fn eviction_strands_nothing<T>(pool: Pool<T>, limit: Limit, key: TxKey)
    requires
        is_consistent(pool),
        pool.is_over(limit),
        pool.txs.contains_key(key),
        key != pool.victim(limit),
    ensures
        pool.without(set![pool.victim(limit)]).is_pending(key) == pool.is_pending(key),
{
    has_victim(pool, limit);
    lemma_strands_nothing(pool, pool.victim(limit), key);
}

// Building a block

/// After a transaction of a lane, only the one with the next nonce can be taken from it.
pub proof fn take_follows_nonces<T>(
    candidates: Candidates<T>,
    lane: NonceId,
    nonce: u64,
    next: u64,
)
    requires
        candidates.is_ready(TxKey::Lane(lane, nonce)),
        candidates.take(TxKey::Lane(lane, nonce)).is_ready(TxKey::Lane(lane, next)),
    ensures
        next == nonce + 1,
{
}

/// Adding a transaction never changes the next nonce of a lane that was taken from or skipped.
pub proof fn add_keeps_nonces<T>(
    candidates: Candidates<T>,
    stored: PooledTx<T>,
    pool_nonce: u64,
    lane: NonceId,
)
    requires
        candidates.touched.contains(lane),
    ensures
        candidates.add(stored, pool_nonce).touched.contains(lane),
        candidates.add(stored, pool_nonce).nonces.contains_key(lane) == candidates.nonces.contains_key(lane),
        candidates.add(stored, pool_nonce).nonces[lane] == candidates.nonces[lane],
{
}

} // verus!
