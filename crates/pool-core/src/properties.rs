//! What follows from the specification. Only the statements matter for a review, not the proofs.

use crate::{lemmas::*, spec::*};
use alloy_primitives::{Address, B256};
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
    &&& forall|authority: Address| #[trigger] pool.named_by(authority).len() <= pool.limits.max_txs_per_authority
    &&& !pool.is_over(true)
    &&& !pool.is_over(false)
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
        lemma_admitted(pool, tx, state_nonce);
        lemma_trim_first(admitted, &tx);
        lemma_trim_authorities(admitted, tx, 4);
        let trimmed = trim_first(admitted, tx, 4)->Ok_0;
        assert(tx.authorities@.subrange(0, 4) =~= tx.authorities@);
        discard_fits(trimmed);
        lemma_discard_within(trimmed);
        lemma_fewer(trimmed, trimmed.discard());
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
    discard_fits(after);
    lemma_discard_within(after);
    lemma_fewer(pool, after);
    lemma_fewer(after, after.discard());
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
    discard_fits(after);
    lemma_discard_within(after);
    lemma_fewer(pool, after);
    lemma_fewer(after, after.discard());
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
    assert forall|a: Address| #[trigger] after.named_by(a).len() <= after.limits.max_txs_per_authority by {
        assert(after.named_by(a) =~= pool.named_by(a));
    }
}

/// Evicting a pending transaction never leaves another one queued, or the other way around.
pub proof fn eviction_strands_nothing<T>(pool: Pool<T>, victim: TxKey, key: TxKey)
    requires
        is_consistent(pool),
        pool.victim() == Some(victim),
        pool.txs.contains_key(key),
        key != victim,
    ensures
        pool.without(set![victim]).is_pending(key) == pool.is_pending(key),
{
    has_victim(pool);
    lemma_strands_nothing(pool, victim, key);
}

/// The same for what makes room for an authority.
pub proof fn surplus_strands_nothing<T>(pool: Pool<T>, counted: Set<TxKey>, new: TxKey, key: TxKey)
    requires
        is_consistent(pool),
        counted.subset_of(pool.txs.dom()),
        pool.surplus(counted, new) != new,
        pool.is_pending(new),
        pool.txs.contains_key(new),
        pool.txs.contains_key(key),
        key != pool.surplus(counted, new),
    ensures
        pool.without(set![pool.surplus(counted, new)]).is_pending(key) == pool.is_pending(key),
{
    lemma_surplus_counted(pool, counted, new);
    lemma_last_pending(pool, new);
    lemma_strands_nothing(pool, pool.surplus(counted, new), key);
}

/// Discarding brings both subpools within their limits.
pub proof fn discard_fits<T>(pool: Pool<T>)
    requires
        is_consistent(pool),
    ensures
        !pool.discard().is_over(true),
        !pool.discard().is_over(false),
    decreases pool.txs.len(),
{
    has_victim(pool);
    if let Some(victim) = pool.victim() {
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        discard_fits(after);
    } else {
        assert(pool.subpool(true).len() == 0 ==> pool.subpool_size(true) == 0);
        assert(pool.subpool(false).len() == 0 ==> pool.subpool_size(false) == 0);
    }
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
