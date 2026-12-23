//! What follows from the specification. Only the statements matter for a review, not the proofs.

use crate::{lemmas::*, spec::*};
use alloy_primitives::{Address, B256};
use vstd::prelude::*;

verus! {

/// Every pool a [PoolCore](crate::PoolCore) can be in satisfies this, by [PoolCore::is_consistent](crate::PoolCore::is_consistent).
pub open spec fn is_consistent<T>(pool: Pool<T>) -> bool {
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
    &&& forall|lane: NonceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce))
        ==> pool.nonces.contains_key(lane)
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].tx.hash == pool.txs[b].tx.hash ==> a == b
}

// Eviction

/// Evicting a pending transaction never leaves another one queued, or the other way around, unless
/// it is evicted for being oversized.
pub proof fn eviction_strands_nothing<T>(pool: Pool<T>, victim: TxKey, key: TxKey)
    requires
        is_consistent(pool),
        pool.oversized().len() <= pool.limits.max_oversized,
        pool.victim() == Some(victim),
        pool.txs.contains_key(key),
        key != victim,
    ensures
        pool.without(set![victim]).is_pending(key) == pool.is_pending(key),
{
    let after = pool.without(set![victim]);
    has_victim(pool);
    if let TxKey::Lane(lane, nonce) = key {
        assert(after.txs.contains_key(TxKey::Lane(lane, nonce)));
        assert(pool.txs.contains_key(TxKey::Lane(lane, nonce)));
        assert(after.nonces[lane] == pool.nonces[lane]);
        if pool.is_pending(key) {
            assert forall|n: u64| after.nonces[lane] <= n <= nonce implies #[trigger] after.txs.contains_key(
                TxKey::Lane(lane, n),
            ) by {
                assert(pool.txs.contains_key(TxKey::Lane(lane, n)));
                assert(pool.subpool(true).contains(TxKey::Lane(lane, nonce)));
            }
        }
        if after.is_pending(key) {
            assert forall|n: u64| pool.nonces[lane] <= n <= nonce implies #[trigger] pool.txs.contains_key(
                TxKey::Lane(lane, n),
            ) by {
                assert(after.txs.contains_key(TxKey::Lane(lane, n)));
            }
        }
    }
}

/// The limit of oversized transactions evicts no others.
pub proof fn only_oversized_are_evicted_for_their_limit<T>(pool: Pool<T>)
    requires
        is_consistent(pool),
        pool.oversized().len() > pool.limits.max_oversized,
    ensures
        pool.victim() matches Some(victim) && pool.oversized().contains(victim),
{
    has_victim(pool);
}

/// Discarding brings both subpools and the oversized transactions within their limits.
pub proof fn discard_fits<T>(pool: Pool<T>)
    requires
        is_consistent(pool),
    ensures
        !pool.discard().is_over(true),
        !pool.discard().is_over(false),
        pool.discard().oversized().len() <= pool.limits.max_oversized,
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
    stored: Stored<T>,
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

// Adding

/// No authority is ever over its limit.
pub proof fn add_respects_authorities<T>(
    pool: Pool<T>,
    lane: NonceId,
    nonce: u64,
    tx: Tx<T>,
    state_nonce: u64,
)
    requires
        respects_authorities(pool),
    ensures
        pool.add(lane, nonce, tx, state_nonce) matches Ok(after) ==> respects_authorities(after),
{
    let room = pool.make_room(lane, pool.displaced(lane, nonce, tx, state_nonce), pool.next_nonce(lane, nonce, state_nonce));
    if let Ok(accepted) = pool.accept(lane, nonce, tx, state_nonce) {
        lemma_authorities_within(room, pool);
        lemma_authorities_with(room, TxKey::Lane(lane, nonce), tx);
        lemma_discard_authorities(accepted);
    }
}

pub proof fn add_expiring_respects_authorities<T>(
    pool: Pool<T>,
    slot: B256,
    tx: Tx<T>,
)
    requires
        respects_authorities(pool),
    ensures
        pool.add_expiring(slot, tx) matches Ok(after) ==> respects_authorities(after),
{
    if let Ok(accepted) = pool.accept_expiring(slot, tx) {
        lemma_authorities_with(pool, TxKey::Expiring(slot), tx);
        lemma_discard_authorities(accepted);
    }
}

pub open spec fn respects_authorities<T>(pool: Pool<T>) -> bool {
    forall|a: Address| #[trigger] pool.named_by(a).len() <= pool.limits.max_txs_per_authority
}

} // verus!
