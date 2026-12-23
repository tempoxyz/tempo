//! Facts used by the proofs.

use crate::{properties::*, spec::*};
use alloy_primitives::Address;
use vstd::prelude::*;

verus! {

pub proof fn lemma_sum_remove<K>(keys: Set<K>, value: spec_fn(K) -> nat, key: K)
    requires
        keys.contains(key),
    ensures
        sum(keys, value) == value(key) + sum(keys.remove(key), value),
    decreases keys.len(),
{
    let first = keys.choose();
    if first != key {
        lemma_sum_remove(keys.remove(first), value, key);
        lemma_sum_remove(keys.remove(key), value, first);
        assert(keys.remove(first).remove(key) =~= keys.remove(key).remove(first));
    }
}

pub proof fn lemma_sum_insert<K>(keys: Set<K>, value: spec_fn(K) -> nat, key: K)
    requires
        !keys.contains(key),
    ensures
        sum(keys.insert(key), value) == value(key) + sum(keys, value),
{
    lemma_sum_remove(keys.insert(key), value, key);
    assert(keys.insert(key).remove(key) =~= keys);
}

pub proof fn lemma_sum_same<K>(keys: Set<K>, a: spec_fn(K) -> nat, b: spec_fn(K) -> nat)
    requires
        forall|key: K| #[trigger] keys.contains(key) ==> a(key) == b(key),
    ensures
        sum(keys, a) == sum(keys, b),
    decreases keys.len(),
{
    if keys.len() != 0 {
        let key = keys.choose();
        assert(keys.contains(key));
        lemma_sum_same(keys.remove(key), a, b);
    }
}

pub proof fn lemma_sum_bound<K>(keys: Set<K>, value: spec_fn(K) -> nat, bound: nat)
    requires
        forall|key: K| #[trigger] keys.contains(key) ==> value(key) <= bound,
    ensures
        sum(keys, value) <= keys.len() * bound,
    decreases keys.len(),
{
    if keys.len() != 0 {
        let key = keys.choose();
        assert(keys.contains(key));
        lemma_sum_bound(keys.remove(key), value, bound);
        assert(keys.len() * bound == (keys.len() - 1) * bound + bound) by (nonlinear_arith);
    } else {
        assert(0 * bound == 0) by (nonlinear_arith);
    }
}

/// What the next transaction to evict is picked from.
pub open spec fn evict_from<T>(pool: Pool<T>) -> Set<TxKey> {
    let queued_oversized = pool.oversized().intersect(pool.subpool(false));
    if pool.oversized().len() > pool.limits.max_oversized {
        if queued_oversized.len() > 0 { queued_oversized } else { pool.oversized() }
    } else if pool.is_over(false) {
        pool.subpool(false)
    } else if pool.is_over(true) {
        pool.subpool(true)
    } else {
        Set::empty()
    }
}

pub open spec fn is_lowest<T>(pool: Pool<T>, key: TxKey, keys: Set<TxKey>) -> bool {
    &&& keys.contains(key)
    &&& forall|other: TxKey| #[trigger] keys.contains(other) && other != key ==> ranks_below(
        pool.txs[key],
        pool.txs[other],
        pool.base_fee,
    )
}

pub open spec fn is_last(lane: NonceId, nonce: u64, keys: Set<TxKey>) -> bool {
    &&& keys.contains(TxKey::Lane(lane, nonce))
    &&& forall|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) ==> n <= nonce
}

/// The transaction picked for eviction is the lowest ranked, or the last one of its lane.
pub proof fn lemma_victim<T>(pool: Pool<T>, lowest: TxKey, victim: TxKey)
    requires
        is_lowest(pool, lowest, evict_from(pool)),
        match lowest {
            TxKey::Lane(lane, _) if pool.is_pending(lowest) => victim matches TxKey::Lane(l, n) && l == lane && is_last(
                lane,
                n,
                evict_from(pool),
            ),
            _ => victim == lowest,
        },
    ensures
        pool.victim() == Some(victim),
        evict_from(pool).contains(victim),
        pool.txs.contains_key(victim),
{
    let from = evict_from(pool);
    assert(from.contains(lowest));
    assert(from.len() != 0);
    assert forall|key: TxKey| is_lowest(pool, key, from) implies key == lowest by {
        assert(from.contains(key));
    }
    if let TxKey::Lane(lane, _) = lowest {
        if pool.is_pending(lowest) {
            let n = victim->Lane_1;
            assert(from.contains(TxKey::Lane(lane, n)));
        }
    }
}

/// There is a transaction to evict as long as the pool is over a limit.
pub proof fn has_victim<T>(pool: Pool<T>)
    requires
        is_consistent(pool),
    ensures
        pool.victim() is None <==> evict_from(pool).len() == 0,
        pool.victim() matches Some(victim) ==> {
            &&& pool.txs.contains_key(victim)
            &&& evict_from(pool).contains(victim)
            &&& pool.is_pending(victim) ==> (victim matches TxKey::Lane(lane, nonce) ==> is_last(
                lane,
                nonce,
                evict_from(pool),
            ))
        },
{
    let from = evict_from(pool);
    if from.len() != 0 {
        let lowest = lemma_lowest(pool, from);
        match lowest {
            TxKey::Lane(lane, nonce) if pool.is_pending(lowest) => {
                let last = lemma_last(from, lane, nonce);
                lemma_victim(pool, lowest, TxKey::Lane(lane, last));
            },
            _ => lemma_victim(pool, lowest, lowest),
        }
    }
}

pub proof fn lemma_lowest<T>(
    pool: Pool<T>,
    keys: Set<TxKey>,
) -> (lowest: TxKey)
    requires
        is_consistent(pool),
        keys.subset_of(pool.txs.dom()),
        keys.len() > 0,
    ensures
        keys.contains(lowest),
        forall|other: TxKey| #[trigger] keys.contains(other) && other != lowest ==> ranks_below(
            pool.txs[lowest],
            pool.txs[other],
            pool.base_fee,
        ),
    decreases keys.len(),
{
    let key = keys.choose();
    let rest = keys.remove(key);
    if rest.len() == 0 {
        assert forall|other: TxKey| #[trigger] keys.contains(other) implies other == key by {
            if other != key {
                assert(rest.contains(other));
            }
        }
        key
    } else {
        let lowest = lemma_lowest(pool, rest);
        assert(pool.txs.contains_key(key) && pool.txs.contains_key(lowest));
        let result = if ranks_below(pool.txs[key], pool.txs[lowest], pool.base_fee) { key } else { lowest };
        assert forall|other: TxKey| #[trigger] keys.contains(other) && other != result implies ranks_below(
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

pub proof fn lemma_last(keys: Set<TxKey>, lane: NonceId, nonce: u64) -> (last: u64)
    requires
        keys.contains(TxKey::Lane(lane, nonce)),
    ensures
        is_last(lane, last, keys),
    decreases u64::MAX - nonce,
{
    if is_last(lane, nonce, keys) {
        nonce
    } else {
        let later = choose|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) && n > nonce;
        lemma_last(keys, lane, later)
    }
}

/// Taking transactions out raises no authority's count.
pub proof fn lemma_authorities_within<T>(
    after: Pool<T>,
    before: Pool<T>,
)
    requires
        respects_authorities(before),
        after.limits == before.limits,
        after.txs.submap_of(before.txs),
    ensures
        respects_authorities(after),
{
    assert forall|a: Address| #[trigger] after.named_by(a).len() <= after.limits.max_txs_per_authority by {
        assert(before.named_by(a).len() <= before.limits.max_txs_per_authority);
        assert forall|key: TxKey| #[trigger] after.named_by(a).contains(key) implies before.named_by(a).contains(key) by {
            assert(after.txs.contains_key(key));
            assert(before.txs.contains_key(key) && before.txs[key] == after.txs[key]);
        }
        vstd::set_lib::lemma_len_subset(after.named_by(a), before.named_by(a));
    }
}

pub proof fn lemma_authorities_with<T>(
    room: Pool<T>,
    key: TxKey,
    tx: Tx<T>,
)
    requires
        respects_authorities(room),
        !room.is_blocked(tx),
    ensures
        respects_authorities(room.with(key, tx)),
{
    let after = room.with(key, tx);
    assert forall|a: Address| #[trigger] after.named_by(a).len() <= after.limits.max_txs_per_authority by {
        assert(room.named_by(a).len() <= room.limits.max_txs_per_authority);
        if names(tx, a) {
            assert(!room.blocks(tx, a));
            assert(after.named_by(a).subset_of(room.named_by(a).insert(key)));
            vstd::set_lib::lemma_len_subset(after.named_by(a), room.named_by(a).insert(key));
        } else {
            assert(after.named_by(a).subset_of(room.named_by(a)));
            vstd::set_lib::lemma_len_subset(after.named_by(a), room.named_by(a));
        }
    }
}

pub proof fn lemma_discard_authorities<T>(pool: Pool<T>)
    requires
        respects_authorities(pool),
    ensures
        respects_authorities(pool.discard()),
    decreases pool.txs.len(),
{
    if let Some(victim) = pool.victim() {
        if pool.txs.contains_key(victim) {
            let after = pool.without(set![victim]);
            assert(after.txs =~= pool.txs.remove(victim));
            lemma_authorities_within(after, pool);
            lemma_discard_authorities(after);
        }
    }
}

pub proof fn lemma_oversized<T>(pool: Pool<T>)
    ensures
        pool.oversized().len() == pool.oversized().intersect(pool.subpool(true)).len() + pool.oversized().intersect(
            pool.subpool(false),
        ).len(),
        pool.oversized().intersect(pool.subpool(false)).len() == 0 ==> pool.oversized() == pool.oversized().intersect(
            pool.subpool(true),
        ),
{
    let pending = pool.oversized().intersect(pool.subpool(true));
    let queued = pool.oversized().intersect(pool.subpool(false));
    assert(pool.oversized() =~= pending + queued);
    vstd::set_lib::lemma_set_disjoint_lens(pending, queued);
    if queued.len() == 0 {
        assert(pool.oversized() =~= pending);
    }
}

} // verus!
