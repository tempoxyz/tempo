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

pub open spec fn is_last(lane: NonceId, nonce: u64, keys: Set<TxKey>) -> bool {
    &&& keys.contains(TxKey::Lane(lane, nonce))
    &&& forall|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) ==> n <= nonce
}

/// The transaction picked for eviction is the lowest ranked, or the last one of its lane.
pub proof fn lemma_victim<T>(pool: Pool<T>, limit: Limit, lowest: TxKey)
    requires
        pool.is_lowest(lowest, pool.evictable(limit)),
    ensures
        pool.victim(limit) == if pool.is_pending(lowest) { pool.last_pending(lowest) } else { lowest },
{
    let from = pool.evictable(limit);
    assert forall|key: TxKey| pool.is_lowest(key, from) implies key == lowest by {
        assert(from.contains(key) && from.contains(lowest));
    }
}

/// The last pending transaction of a lane is one, if the lane has any.
pub proof fn lemma_last_pending<T>(pool: Pool<T>, key: TxKey)
    requires
        pool.subpool(true).contains(key),
    ensures
        pool.subpool(true).contains(pool.last_pending(key)),
        key matches TxKey::Lane(l, _) ==> pool.last_pending(key) matches TxKey::Lane(lane, last) && lane == l
            && is_last(l, last, pool.subpool(true)),
{
    if let TxKey::Lane(l, nonce) = key {
        let last = lemma_last(pool.subpool(true), l, nonce);
        assert(is_last(l, last, pool.subpool(true)));
        assert(is_last(l, pool.last_pending(key)->Lane_1, pool.subpool(true)));
    }
}

pub proof fn lemma_is_last_pending<T>(pool: Pool<T>, key: TxKey, last: u64)
    requires
        key is Lane,
        pool.subpool(true).contains(key),
        is_last(key->Lane_0, last, pool.subpool(true)),
    ensures
        pool.last_pending(key) == TxKey::Lane(key->Lane_0, last),
{
    lemma_last_pending(pool, key);
}

/// There is a transaction to evict as long as the pool is over a limit.
pub proof fn has_victim<T>(pool: Pool<T>, limit: Limit)
    requires
        is_consistent(pool),
        pool.is_over(limit),
    ensures
        pool.txs.contains_key(pool.victim(limit)),
        pool.counted(limit).len() > 0,
        pool.is_pending(pool.victim(limit)) ==> (pool.victim(limit) matches TxKey::Lane(lane, nonce) ==> is_last(
            lane,
            nonce,
            pool.subpool(true),
        )),
{
    let from = pool.evictable(limit);
    let lowest = lemma_lowest(pool, from);
    lemma_victim(pool, limit, lowest);
    assert(pool.txs.contains_key(lowest));
    if pool.is_pending(lowest) {
        assert(pool.subpool(true).contains(lowest));
        lemma_last_pending(pool, lowest);
    }
}

/// Evicting the victim of one limit adds to none.
pub proof fn lemma_evicted<T>(pool: Pool<T>, limit: Limit, other: Limit)
    requires
        is_consistent(pool),
        pool.is_over(limit),
        !pool.is_over(other),
    ensures
        !pool.without(set![pool.victim(limit)]).is_over(other),
{
    has_victim(pool, limit);
    let victim = pool.victim(limit);
    let after = pool.without(set![victim]);
    assert(after.txs =~= pool.txs.remove(victim));
    assert forall|key: TxKey| #[trigger] after.txs.contains_key(key) implies after.is_pending(key) == pool.is_pending(key) by {
        lemma_strands_nothing(pool, victim, key);
    }
    let counted = pool.counted(other);
    assert(after.counted(other) =~= counted.remove(victim));
    let size = |key: TxKey| pool.txs[key].tx.size as nat;
    if counted.contains(victim) {
        lemma_sum_remove(counted, size, victim);
    } else {
        assert(counted.remove(victim) =~= counted);
    }
    lemma_sum_same(counted.remove(victim), size, |key: TxKey| after.txs[key].tx.size as nat);
}

pub proof fn lemma_enforce_within<T>(pool: Pool<T>, limit: Limit)
    ensures
        pool.enforce(limit).txs.submap_of(pool.txs),
    decreases pool.txs.len(),
{
    let victim = pool.victim(limit);
    if pool.is_over(limit) && pool.txs.contains_key(victim) {
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_enforce_within(after, limit);
    }
}

pub proof fn lemma_enforce_all_step<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int)
    requires
        0 <= i < limits.len(),
    ensures
        pool.enforce_all(limits.take(i + 1), new) == match pool.enforce_all(limits.take(i), new) {
            Ok(pool) => if pool.enforce(limits[i]).txs.contains_key(new) {
                Ok(pool.enforce(limits[i]))
            } else {
                Err(Reject::Full(limits[i]))
            },
            Err(reject) => Err(reject),
        },
{
    reveal_with_fuel(Seq::fold_left, 2);
    assert(limits.take(i + 1).drop_last() =~= limits.take(i));
}

/// If one of the first limits rejects the new transaction, the rest doesn't change that.
pub proof fn lemma_enforce_all_fails<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int)
    requires
        0 <= i <= limits.len(),
        pool.enforce_all(limits.take(i), new) is Err,
    ensures
        pool.enforce_all(limits, new) == pool.enforce_all(limits.take(i), new),
    decreases limits.len() - i,
{
    if i < limits.len() {
        lemma_enforce_all_step(pool, limits, new, i);
        lemma_enforce_all_fails(pool, limits, new, i + 1);
    } else {
        assert(limits.take(i) =~= limits);
    }
}

/// Taking transactions out only ever breaks the limits of the subpools.
pub proof fn lemma_enforce_both<T>(before: Pool<T>, after: Pool<T>)
    requires
        is_within_limits(before),
        after.txs.submap_of(before.txs),
        after.limits == before.limits,
        is_consistent(after),
    ensures
        is_within_limits(after.enforce(Limit::Queued).enforce(Limit::Pending)),
{
    let queued = after.enforce(Limit::Queued);
    enforce_works(after, Limit::Queued);
    enforce_works(queued, Limit::Pending);
    assert forall|limit: Limit| !#[trigger] queued.enforce(Limit::Pending).is_over(limit) by {
        if let Limit::Authority(a) = limit {
            assert forall|key: TxKey| #[trigger] after.txs.contains_key(key) implies before.txs.contains_key(key)
                && before.txs[key] == after.txs[key] by {
                assert(after.txs.dom().contains(key));
            }
            assert(after.named_by(a).subset_of(before.named_by(a)));
            vstd::set_lib::lemma_len_subset(after.named_by(a), before.named_by(a));
            assert(!before.is_over(limit));
            assert(!after.is_over(limit));
            assert(!queued.is_over(limit));
        }
    }
}

/// Only these limits can be exceeded.
pub open spec fn is_within_others<T>(pool: Pool<T>, limits: Seq<Limit>) -> bool {
    forall|limit: Limit| #[trigger] pool.is_over(limit) ==> limits.contains(limit)
}

pub proof fn lemma_enforce_all<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int)
    requires
        is_consistent(pool),
        is_within_others(pool, limits),
        0 <= i <= limits.len(),
        pool.enforce_all(limits.take(i), new) is Ok,
    ensures
        is_consistent(pool.enforce_all(limits.take(i), new)->Ok_0),
        is_within_others(pool.enforce_all(limits.take(i), new)->Ok_0, limits.skip(i)),
    decreases i,
{
    if i == 0 {
        reveal_with_fuel(Seq::fold_left, 1);
        assert(limits.skip(0) =~= limits);
    } else {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        lemma_enforce_all(pool, limits, new, i - 1);
        let before = pool.enforce_all(limits.take(i - 1), new)->Ok_0;
        let after = pool.enforce_all(limits.take(i), new)->Ok_0;
        enforce_works(before, limits[i - 1]);
        assert forall|limit: Limit| #[trigger] after.is_over(limit) implies limits.skip(i).contains(limit) by {
            assert(before.is_over(limit));
            let j = limits.skip(i - 1).index_of(limit);
            assert(limits.skip(i - 1)[j] == limit);
            assert(j != 0);
            assert(limits.skip(i)[j - 1] == limit);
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

pub proof fn lemma_strands_nothing<T>(pool: Pool<T>, gone: TxKey, key: TxKey)
    requires
        is_consistent(pool),
        pool.txs.contains_key(gone),
        pool.is_pending(gone) ==> (gone matches TxKey::Lane(lane, nonce) ==> is_last(lane, nonce, pool.subpool(true))),
        pool.txs.contains_key(key),
        key != gone,
    ensures
        pool.without(set![gone]).is_pending(key) == pool.is_pending(key),
{
    let after = pool.without(set![gone]);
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
                if gone == TxKey::Lane(lane, n) {
                    assert forall|m: u64| pool.nonces[lane] <= m <= n implies #[trigger] pool.txs.contains_key(
                        TxKey::Lane(lane, m),
                    ) by {}
                    assert(pool.is_pending(gone));
                }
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

pub proof fn lemma_without_consistent<T>(pool: Pool<T>, keys: Set<TxKey>)
    requires
        is_consistent(pool),
    ensures
        is_consistent(pool.without(keys)),
        pool.without(keys).txs.submap_of(pool.txs),
{
}

/// How many limits come before that of this slot, where the subpools are slots 4 and 5.
pub open spec fn slots_before<T>(tx: Tx<T>, slot: int) -> int
    decreases slot,
{
    if slot <= 0 {
        0
    } else {
        slots_before(tx, slot - 1) + if slot <= 4 && tx.authorities[slot - 1] is None { 0int } else { 1 }
    }
}

pub proof fn lemma_limits_of<T>(tx: Tx<T>)
    ensures
        limits_of(tx).len() == slots_before(tx, 6),
        forall|i: int| 0 <= i < 6 ==> 0 <= #[trigger] slots_before(tx, i) <= limits_of(tx).len(),
        forall|i: int| 0 <= i < 4 ==> (tx.authorities@[i] matches Some(a) ==> slots_before(tx, i) < limits_of(tx).len()
            && limits_of(tx)[#[trigger] slots_before(tx, i)] == Limit::Authority(a)),
        slots_before(tx, 5) == slots_before(tx, 4) + 1,
        slots_before(tx, 6) == slots_before(tx, 4) + 2,
        limits_of(tx)[slots_before(tx, 4)] == Limit::Queued,
        limits_of(tx)[slots_before(tx, 5)] == Limit::Pending,
{
    let slots = tx.authorities@;
    let f = |slot: Option<Address>|
        match slot {
            Some(authority) => Some(Limit::Authority(authority)),
            None => None,
        };
    reveal_with_fuel(slots_before, 7);
    assert(slots.take(0).filter_map(f) =~= Seq::<Limit>::empty()) by {
        reveal_with_fuel(Seq::filter_map, 1);
    }
    slots.lemma_filter_map_take_succ(f, 0);
    slots.lemma_filter_map_take_succ(f, 1);
    slots.lemma_filter_map_take_succ(f, 2);
    slots.lemma_filter_map_take_succ(f, 3);
    assert(slots.take(4) =~= slots);
    assert(limits_of(tx) =~= slots.filter_map(f).push(Limit::Queued).push(Limit::Pending));
}

pub proof fn lemma_admitted<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_consistent(pool),
        is_within_limits(pool),
        pool.admit(tx, state_nonce) is Ok,
    ensures
        is_consistent(pool.admit(tx, state_nonce)->Ok_0),
        is_within_others(pool.admit(tx, state_nonce)->Ok_0, limits_of(tx)),
{
    let after = pool.admit(tx, state_nonce)->Ok_0;
    assert forall|key: TxKey| #[trigger] pool.txs.contains_key(key) implies pool.txs[key].tx.hash != tx.hash by {
        assert(!pool.has_hash(tx.hash));
    }
    let limits = limits_of(tx);
    lemma_limits_of(tx);
    assert forall|limit: Limit| #[trigger] after.is_over(limit) implies limits.contains(limit) by {
        if let Limit::Authority(a) = limit {
            if names(tx, a) {
                let i = tx.authorities@.index_of(Some(a));
                assert(limits[slots_before(tx, i)] == limit);
            } else {
                assert(!pool.is_over(limit));
                assert(after.named_by(a).subset_of(pool.named_by(a)));
                vstd::set_lib::lemma_len_subset(after.named_by(a), pool.named_by(a));
            }
        }
    }
}

pub proof fn lemma_nonces_set<T>(pool: Pool<T>, nonces: Seq<(NonceId, u64)>)
    requires
        is_consistent(pool),
    ensures
        is_consistent(pool.set_nonces(nonces)),
        pool.set_nonces(nonces).txs.submap_of(pool.txs),
        pool.set_nonces(nonces).limits == pool.limits,
    decreases nonces.len(),
{
    if nonces.len() > 0 {
        let (id, nonce) = nonces.last();
        lemma_nonces_set(pool, nonces.drop_last());
        let before = pool.set_nonces(nonces.drop_last());
        let set = if before.nonces.contains_key(id) { before.nonces.insert(id, nonce) } else { before.nonces };
        lemma_without_consistent(Pool { nonces: set, ..before }, before.mined(id, nonce));
    }
}

pub proof fn lemma_prefix_contains<Address>(authorities: Seq<Option<Address>>, i: int)
    requires
        0 <= i < authorities.len(),
    ensures
        forall|a: Option<Address>| #[trigger] authorities.subrange(0, i + 1).contains(a)
            <==> authorities.subrange(0, i).contains(a) || a == authorities[i],
{
    assert(authorities.subrange(0, i + 1) =~= authorities.subrange(0, i).push(authorities[i]));
    assert forall|a: Option<Address>| authorities.subrange(0, i).contains(a) || a == authorities[i] implies #[trigger] authorities.subrange(
        0,
        i + 1,
    ).contains(a) by {
        if authorities.subrange(0, i).contains(a) {
            let j = authorities.subrange(0, i).index_of(a);
            assert(authorities.subrange(0, i + 1)[j] == a);
        } else {
            assert(authorities.subrange(0, i + 1)[i] == a);
        }
    }
}

} // verus!
