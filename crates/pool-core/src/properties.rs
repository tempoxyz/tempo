//! What follows from the specification. Only the statements matter for a review, not the proofs.

use crate::{lemmas::*, spec::*};
use vstd::prelude::*;

verus! {

/// Every pool a [PoolCore](crate::PoolCore) can be in satisfies this, by [PoolCore::is_consistent](crate::PoolCore::is_consistent).
pub open spec fn is_consistent<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> bool {
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
    &&& forall|lane: SequenceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce))
        ==> pool.nonces.contains_key(lane)
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].tx.hash == pool.txs[b].tx.hash ==> a == b
}

// Eviction

/// Evicting a pending transaction never leaves another one queued, or the other way around.
pub proof fn eviction_strands_nothing<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    pending: bool,
    key: TxKey<SequenceId>,
)
    requires
        pool.subpool(pending).len() > 0,
        is_consistent(pool),
        pool.txs.contains_key(key),
        key != pool.victim(pool.subpool(pending), pending),
    ensures
        pool.without(set![pool.victim(pool.subpool(pending), pending)]).is_pending(key) == pool.is_pending(key),
{
    let victim = pool.victim(pool.subpool(pending), pending);
    let after = pool.without(set![victim]);
    has_victim(pool, pool.subpool(pending), pending);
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

/// The pool's oversized transactions, pending or queued.
pub open spec fn all_oversized<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> Set<TxKey<SequenceId>> {
    pool.txs.dom().filter(|key: TxKey<SequenceId>| pool.txs[key].tx.oversized)
}

/// The limit of oversized transactions is met by evicting no others.
pub proof fn trim_oversized_fits<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>)
    requires
        is_consistent(pool),
    ensures
        all_oversized(pool.trim_oversized()).len() <= pool.limits.max_oversized,
        pool.trim_oversized().limits == pool.limits,
        is_consistent(pool.trim_oversized()),
        forall|key: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(key) && !pool.txs[key].tx.oversized
            ==> pool.trim_oversized().txs.contains_key(key),
    decreases pool.txs.len(),
{
    lemma_oversized(pool);
    if all_oversized(pool).len() > pool.limits.max_oversized {
        let pending = pool.oversized(false).len() == 0;
        let keys = pool.oversized(pending);
        has_victim(pool, keys, pending);
        let victim = pool.victim(keys, pending);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        trim_oversized_fits(after);
    }
}

/// Discarding brings both subpools and the oversized transactions within their limits.
pub proof fn discard_fits<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>)
    requires
        is_consistent(pool),
    ensures
        !pool.discard().is_over(true),
        !pool.discard().is_over(false),
        all_oversized(pool.discard()).len() <= pool.limits.max_oversized,
{
    trim_oversized_fits(pool);
    let pool = pool.trim_oversized();
    lemma_trim(pool, false);
    lemma_trim(pool.trim(false), true);
}

// Building a block

/// After a transaction of a lane, only the one with the next nonce can be taken from it.
pub proof fn take_follows_nonces<SequenceId, Address, T>(
    candidates: Candidates<SequenceId, Address, T>,
    lane: SequenceId,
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
pub proof fn add_keeps_nonces<SequenceId, Address, T>(
    candidates: Candidates<SequenceId, Address, T>,
    stored: Stored<SequenceId, Address, T>,
    pool_nonce: u64,
    lane: SequenceId,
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
pub proof fn add_respects_authorities<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lane: SequenceId,
    nonce: u64,
    tx: Tx<Address, T>,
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
        lemma_trim_oversized_authorities(accepted);
        let kept = accepted.trim_oversized();
        lemma_trim_authorities(kept, false);
        lemma_trim_authorities(kept.trim(false), true);
    }
}

pub proof fn add_unordered_respects_authorities<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    id: SequenceId,
    tx: Tx<Address, T>,
)
    requires
        respects_authorities(pool),
    ensures
        pool.add_unordered(id, tx) matches Ok(after) ==> respects_authorities(after),
{
    if let Ok(accepted) = pool.accept_unordered(id, tx) {
        lemma_authorities_with(pool, TxKey::Unordered(id), tx);
        lemma_trim_oversized_authorities(accepted);
        let kept = accepted.trim_oversized();
        lemma_trim_authorities(kept, false);
        lemma_trim_authorities(kept.trim(false), true);
    }
}

pub open spec fn respects_authorities<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> bool {
    forall|a: Address| #[trigger] pool.named_by(a).len() <= pool.limits.max_txs_per_authority
}

} // verus!
