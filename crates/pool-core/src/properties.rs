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

/// The transaction picked for eviction is the lowest ranked, or the last one of its lane.
pub proof fn lemma_victim<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    keys: Set<TxKey<SequenceId>>,
    lowest: TxKey<SequenceId>,
    victim: TxKey<SequenceId>,
    pending: bool,
)
    requires
        keys.subset_of(pool.txs.dom()),
        pool.is_lowest(lowest, keys),
        match lowest {
            TxKey::Lane(lane, _) if pending => victim matches TxKey::Lane(l, n) && l == lane && pool.is_last(
                lane,
                n,
                keys,
            ),
            _ => victim == lowest,
        },
    ensures
        pool.victim(keys, pending) == victim,
        keys.contains(victim),
        pool.txs.contains_key(victim),
{
    let chosen = choose|key: TxKey<SequenceId>| pool.is_lowest(key, keys);
    assert(pool.is_lowest(chosen, keys));
    assert(keys.contains(chosen) && keys.contains(lowest));
    assert(pool.txs.dom().contains(chosen) && pool.txs.dom().contains(lowest));
    assert(chosen == lowest);
    if let TxKey::Lane(lane, _) = lowest {
        if pending {
            let n = victim->Lane_1;
            let last = choose|n: u64| pool.is_last(lane, n, keys);
            assert(pool.is_last(lane, n, keys));
            assert(keys.contains(TxKey::Lane(lane, last)));
            assert(keys.contains(TxKey::Lane(lane, n)));
        }
    }
}

/// There is always one of the transactions to evict.
pub proof fn has_victim<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    keys: Set<TxKey<SequenceId>>,
    pending: bool,
)
    requires
        is_consistent(pool),
        keys.subset_of(pool.txs.dom()),
        keys.len() > 0,
    ensures
        keys.contains(pool.victim(keys, pending)),
        pending ==> (pool.victim(keys, pending) matches TxKey::Lane(lane, nonce) ==> pool.is_last(lane, nonce, keys)),
{
    let lowest = lemma_lowest(pool, keys);
    assert(pool.is_lowest(lowest, keys));
    match lowest {
        TxKey::Lane(lane, nonce) if pending => {
            let last = lemma_last(pool, keys, lane, nonce);
            lemma_victim(pool, keys, lowest, TxKey::Lane(lane, last), pending);
        },
        _ => lemma_victim(pool, keys, lowest, lowest, pending),
    }
}

proof fn lemma_lowest<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    keys: Set<TxKey<SequenceId>>,
) -> (lowest: TxKey<SequenceId>)
    requires
        is_consistent(pool),
        keys.subset_of(pool.txs.dom()),
        keys.len() > 0,
    ensures
        keys.contains(lowest),
        forall|other: TxKey<SequenceId>| #[trigger] keys.contains(other) && other != lowest ==> ranks_below(
            pool.txs[lowest],
            pool.txs[other],
            pool.base_fee,
        ),
    decreases keys.len(),
{
    let key = keys.choose();
    let rest = keys.remove(key);
    if rest.len() == 0 {
        assert forall|other: TxKey<SequenceId>| #[trigger] keys.contains(other) implies other == key by {
            if other != key {
                assert(rest.contains(other));
            }
        }
        key
    } else {
        let lowest = lemma_lowest(pool, rest);
        assert(pool.txs.contains_key(key) && pool.txs.contains_key(lowest));
        let result = if ranks_below(pool.txs[key], pool.txs[lowest], pool.base_fee) { key } else { lowest };
        assert forall|other: TxKey<SequenceId>| #[trigger] keys.contains(other) && other != result implies ranks_below(
            pool.txs[result],
            pool.txs[other],
            pool.base_fee,
        ) by {
            assert(other == key || rest.contains(other));
            assert(pool.txs.contains_key(other));
        }
        result
    }
}

proof fn lemma_last<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    keys: Set<TxKey<SequenceId>>,
    lane: SequenceId,
    nonce: u64,
) -> (last: u64)
    requires
        keys.contains(TxKey::Lane(lane, nonce)),
    ensures
        pool.is_last(lane, last, keys),
    decreases u64::MAX - nonce,
{
    if pool.is_last(lane, nonce, keys) {
        nonce
    } else {
        let later = choose|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) && n > nonce;
        lemma_last(pool, keys, lane, later)
    }
}

/// Discarding brings both subpools and the oversized transactions within their limits.
pub proof fn discard_fits<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, limits: Limits)
    requires
        is_consistent(pool),
    ensures
        !pool.discard(limits).is_over(limits, true),
        !pool.discard(limits).is_over(limits, false),
        pool.discard(limits).oversized(true).len() + pool.discard(limits).oversized(false).len()
            <= limits.max_oversized,
{
    trim_oversized_fits(pool, limits);
    let pool = pool.trim_oversized(limits);
    trim_fits(pool, limits, false);
    trim_fits(pool.trim(limits, false), limits, true);
    lemma_oversized(pool.trim(limits, false).trim(limits, true));
}

/// The pool's oversized transactions, pending or queued.
pub open spec fn all_oversized<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> Set<TxKey<SequenceId>> {
    pool.txs.dom().filter(|key: TxKey<SequenceId>| pool.txs[key].tx.oversized)
}

pub proof fn lemma_oversized<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>)
    ensures
        all_oversized(pool).len() == pool.oversized(true).len() + pool.oversized(false).len(),
{
    assert(all_oversized(pool) =~= pool.oversized(true) + pool.oversized(false));
    vstd::set_lib::lemma_set_disjoint_lens(pool.oversized(true), pool.oversized(false));
}

/// The limit of oversized transactions is met by evicting no others.
pub proof fn trim_oversized_fits<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, limits: Limits)
    requires
        is_consistent(pool),
    ensures
        all_oversized(pool.trim_oversized(limits)).len() <= limits.max_oversized,
        is_consistent(pool.trim_oversized(limits)),
        forall|key: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(key) && !pool.txs[key].tx.oversized
            ==> pool.trim_oversized(limits).txs.contains_key(key),
    decreases pool.txs.len(),
{
    lemma_oversized(pool);
    if all_oversized(pool).len() > limits.max_oversized {
        let pending = pool.oversized(false).len() == 0;
        let keys = pool.oversized(pending);
        has_victim(pool, keys, pending);
        let victim = pool.victim(keys, pending);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        trim_oversized_fits(after, limits);
    }
}

/// Trimming a subpool brings it within its limit and leaves the other one alone.
pub proof fn trim_fits<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, limits: Limits, pending: bool)
    requires
        is_consistent(pool),
    ensures
        !pool.trim(limits, pending).is_over(limits, pending),
        pool.trim(limits, pending).subpool(!pending) == pool.subpool(!pending),
        pool.trim(limits, pending).subpool_size(!pending) == pool.subpool_size(!pending),
        all_oversized(pool.trim(limits, pending)).len() <= all_oversized(pool).len(),
        is_consistent(pool.trim(limits, pending)),
    decreases pool.txs.len(),
{
    if pool.is_over(limits, pending) {
        let keys = pool.subpool(pending);
        if keys.len() == 0 {
            assert(pool.subpool_size(pending) == 0);
        }
        has_victim(pool, keys, pending);
        let victim = pool.victim(keys, pending);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        assert forall|key: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(key) && key != victim implies after.is_pending(key)
            == pool.is_pending(key) by {
            eviction_strands_nothing(pool, pending, key);
        }
        assert(after.subpool(!pending) =~= pool.subpool(!pending));
        lemma_sum_same(
            pool.subpool(!pending),
            |key: TxKey<SequenceId>| pool.txs[key].tx.size as nat,
            |key: TxKey<SequenceId>| after.txs[key].tx.size as nat,
        );
        vstd::set_lib::lemma_len_subset(all_oversized(after), all_oversized(pool));
        trim_fits(after, limits, pending);
    }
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

/// No authority is ever over its limit, as long as the limit stays the same.
pub proof fn add_respects_authorities<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lane: SequenceId,
    nonce: u64,
    tx: Tx<Address, T>,
    state_nonce: u64,
    underpriced: bool,
    limits: Limits,
)
    requires
        forall|a: Address| #[trigger] pool.named_by(a).len() <= limits.max_txs_per_authority,
    ensures
        pool.add(lane, nonce, tx, state_nonce, underpriced, limits) matches Ok(after) ==> forall|a: Address| #[trigger]
            after.named_by(a).len() <= limits.max_txs_per_authority,
{
    let key = TxKey::Lane(lane, nonce);
    let room = pool.make_room(lane, pool.displaced(lane, nonce, tx, state_nonce, limits), pool.next_nonce(lane, nonce, state_nonce));
    if let Ok(after) = pool.add(lane, nonce, tx, state_nonce, underpriced, limits) {
        assert forall|a: Address| #[trigger] after.named_by(a).len() <= limits.max_txs_per_authority by {
            assert(room.named_by(a).subset_of(pool.named_by(a)));
            vstd::set_lib::lemma_len_subset(room.named_by(a), pool.named_by(a));
            assert(pool.named_by(a).len() <= limits.max_txs_per_authority);
            if names(tx, a) {
                assert(!room.blocks(tx, a, limits));
                assert(after.named_by(a).subset_of(room.named_by(a).insert(key)));
                vstd::set_lib::lemma_len_subset(after.named_by(a), room.named_by(a).insert(key));
            } else {
                assert(after.named_by(a).subset_of(room.named_by(a)));
                vstd::set_lib::lemma_len_subset(after.named_by(a), room.named_by(a));
            }
        }
    }
}

} // verus!
