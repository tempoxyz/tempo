//! Facts used by the proofs.

use crate::spec::{properties::*, *};
use alloy_primitives::{Address, B256};
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub open spec fn keys_of<T>(txs: Seq<Arc<PooledTx<T>>>) -> Seq<TxKey> {
    txs.map_values(|stored: Arc<PooledTx<T>>| stored.tx.key)
}

pub open spec fn contents<T>(txs: Seq<Arc<PooledTx<T>>>) -> Seq<PooledTx<T>> {
    txs.map_values(|stored: Arc<PooledTx<T>>| *stored)
}

pub proof fn lemma_contents<T>(txs: &Vec<Arc<PooledTx<T>>>)
    ensures
        txs.deep_view() == contents(txs@),
{
    assert(txs.deep_view() =~= contents(txs@));
}

pub proof fn lemma_txs_of<T>(pool: Pool<T>, txs: Seq<Arc<PooledTx<T>>>)
    requires
        forall|i: int| 0 <= i < txs.len() ==> pool.has(*#[trigger] txs[i]),
    ensures
        contents(txs) == pool.txs_of(keys_of(txs)),
{
    assert(contents(txs) =~= pool.txs_of(keys_of(txs)));
}

/// What the indexes guarantee: all of is_consistent but which nonces the lanes have.
pub open spec fn is_linked<T>(pool: Pool<T>) -> bool {
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].tx.key == key && pool.txs[key].id
        < pool.next_id
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
    &&& forall|lane: NonceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce))
        ==> pool.nonces.contains_key(lane)
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].tx.hash == pool.txs[b].tx.hash ==> a == b
}

/// Every lane that has a nonce has a transaction.
pub open spec fn has_no_empty_lane<T>(pool: Pool<T>) -> bool {
    forall|lane: NonceId| #[trigger] pool.nonces.contains_key(lane) ==> exists|nonce: u64| #[trigger]
        pool.txs.contains_key(TxKey::Lane(lane, nonce))
}

/// A nonce that no transaction of the lane is below is all that changes.
pub proof fn lemma_none_outdated<T>(before: Pool<T>, pool: Pool<T>, lane: NonceId, next: u64)
    requires
        has_no_empty_lane(before),
        forall|key: TxKey| #[trigger] before.txs.contains_key(key) ==> pool.txs.contains_key(key),
        before.nonces == pool.nonces,
        exists|nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce)),
        forall|nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce)) ==> next <= nonce,
    ensures
        pool.with_nonce(lane, next) == (Pool { nonces: pool.nonces.insert(lane, next), ..pool }),
{
    let after = pool.with_nonce(lane, next);
    let nonces = pool.nonces.insert(lane, next);
    assert(after.txs =~= pool.txs) by {
        assert forall|key: TxKey| #[trigger] pool.txs.contains_key(key) implies after.txs.contains_key(key) by {
            if let TxKey::Lane(l, nonce) = key {
                assert(pool.txs.contains_key(TxKey::Lane(l, nonce)));
            }
        }
    }
    assert(after.nonces =~= nonces) by {
        assert forall|l: NonceId| #[trigger] nonces.contains_key(l) implies after.nonces.contains_key(l) by {
            if l != lane {
                let nonce = choose|nonce: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, nonce));
                assert(after.txs.contains_key(TxKey::Lane(l, nonce)));
            } else {
                let nonce = choose|nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce));
                assert(after.txs.contains_key(TxKey::Lane(lane, nonce)));
            }
        }
    }
}

/// All of these but the outdated ones of a lane.
pub open spec fn is_without_outdated<T>(before: Pool<T>, after: Pool<T>, lane: NonceId, next: u64) -> bool {
    &&& forall|key: TxKey| #[trigger] after.txs.contains_key(key) <==> before.txs.contains_key(key)
        && !(key matches TxKey::Lane(l, nonce) && l == lane && nonce < next)
    &&& forall|key: TxKey| #[trigger] after.txs.contains_key(key) ==> after.txs[key] == before.txs[key]
}

pub proof fn lemma_with_nonce_consistent<T>(pool: Pool<T>, lane: NonceId, next: u64)
    requires
        is_linked(pool),
        forall|l: NonceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, nonce)) && l != lane
            ==> pool.nonces[l] <= nonce,
    ensures
        is_consistent(pool.with_nonce(lane, next)),
        is_without_outdated(pool, pool.with_nonce(lane, next), lane, next),
        pool.with_nonce(lane, next).txs.submap_of(pool.txs),
{
}

pub open spec fn nonces_of<T>(listed: Seq<Arc<PooledTx<T>>>) -> Seq<u64> {
    listed.map_values(|stored: Arc<PooledTx<T>>| stored.tx.key->Lane_1)
}

/// The values of these keys added up.
pub open spec fn sum<K>(keys: Set<K>, value: spec_fn(K) -> nat) -> nat
    decreases keys.len(),
{
    if keys.len() == 0 {
        0
    } else {
        let key = keys.choose();
        value(key) + sum(keys.remove(key), value)
    }
}

/// That is what the fold of the rules is.
pub proof fn lemma_fold_is_sum<K>(keys: Set<K>, value: spec_fn(K) -> nat)
    ensures
        keys.fold(0nat, |total: nat, key: K| total + value(key)) == sum(keys, value),
    decreases keys.len(),
{
    let add = |total: nat, key: K| total + value(key);
    if keys.len() == 0 {
        assert(keys =~= Set::empty());
        assert(keys.to_iset() =~= ISet::empty());
        vstd::iset::fold::lemma_fold_empty(0nat, add);
    } else {
        let key = keys.choose();
        let rest = keys.remove(key);
        lemma_fold_is_sum(rest, value);
        assert(rest.to_iset().insert(key) =~= keys.to_iset());
        vstd::iset::fold::lemma_fold_insert(rest.to_iset(), 0nat, add, key);
    }
}

pub proof fn lemma_subpool_size<T>(pool: Pool<T>, pending: bool)
    ensures
        pool.subpool_size(pending) == sum(pool.subpool(pending), |key: TxKey| pool.txs[key].tx.size as nat),
{
    let size = |key: TxKey| pool.txs[key].tx.size as nat;
    lemma_fold_is_sum(pool.subpool(pending), size);
    assert((|total: nat, key: TxKey| total + size(key)) =~= (|total: nat, key: TxKey| total + pool.txs[key].tx.size as nat));
}

/// The tip of a transaction with these fees.
pub open spec fn tip(max_fee: u128, max_priority_fee: u128, base_fee: u64) -> Option<u64> {
    if max_fee < base_fee {
        None
    } else {
        let left = max_fee - base_fee;
        let tip = if left < max_priority_fee { left } else { max_priority_fee as int };
        Some(if tip > u64::MAX { u64::MAX } else { tip as u64 })
    }
}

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
            && pool.is_last_pending(l, last),
{
    if let TxKey::Lane(l, nonce) = key {
        let last = lemma_last(pool, l, nonce);
        assert(pool.is_last_pending(l, last));
        assert(pool.is_last_pending(l, pool.last_pending(key)->Lane_1));
    }
}

pub proof fn lemma_is_last_pending<T>(pool: Pool<T>, key: TxKey, last: u64)
    requires
        key is Lane,
        pool.subpool(true).contains(key),
        pool.is_last_pending(key->Lane_0, last),
    ensures
        pool.last_pending(key) == TxKey::Lane(key->Lane_0, last),
{
    lemma_last_pending(pool, key);
}

/// There is a transaction to evict as long as the pool is over a limit.
pub proof fn has_victim<T>(pool: Pool<T>, limit: Limit)
    requires
        is_linked(pool),
        pool.is_over(limit),
    ensures
        pool.txs.contains_key(pool.victim(limit)),
        pool.counted(limit).len() > 0,
        pool.is_pending(pool.victim(limit)) ==> (pool.victim(limit) matches TxKey::Lane(lane, nonce) ==> pool.is_last_pending(
            lane, nonce)),
{
    lemma_subpool_size(pool, true);
    lemma_subpool_size(pool, false);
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
        !pool.without(pool.victim(limit)).is_over(other),
{
    has_victim(pool, limit);
    let victim = pool.victim(limit);
    let after = pool.without(victim);
    assert(after.txs =~= pool.txs.remove(victim));
    assert forall|key: TxKey| #[trigger] after.txs.contains_key(key) implies after.is_pending(key) == pool.is_pending(key) by {
        lemma_strands_nothing(pool, victim, key);
    }
    lemma_subpool_size(pool, true);
    lemma_subpool_size(pool, false);
    lemma_subpool_size(after, true);
    lemma_subpool_size(after, false);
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
        pool.enforce(limit).0.txs.submap_of(pool.txs),
    decreases pool.txs.len(),
{
    let victim = pool.victim(limit);
    if pool.is_over(limit) && pool.txs.contains_key(victim) {
        let after = pool.without(victim);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_enforce_within(after, limit);
    }
}

pub proof fn lemma_enforce_all_step<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int)
    requires
        0 <= i < limits.len(),
    ensures
        pool.enforce_all(limits.take(i + 1), new) == match pool.enforce_all(limits.take(i), new) {
            Ok((before, evicted)) => {
                let (after, more) = before.enforce(limits[i]);
                if after.txs.contains_key(new) {
                    Ok((after, evicted + more))
                } else {
                    Err(Reject::Full(limits[i]))
                }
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
        is_valid(after.enforce_subpools().0),
{
    let queued = after.enforce(Limit::Queued).0;
    enforce_works(after, Limit::Queued);
    enforce_works(queued, Limit::Pending);
    assert forall|limit: Limit| !#[trigger] queued.enforce(Limit::Pending).0.is_over(limit) by {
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
        is_consistent(pool.enforce_all(limits.take(i), new)->Ok_0.0),
        is_within_others(pool.enforce_all(limits.take(i), new)->Ok_0.0, limits.skip(i)),
    decreases i,
{
    if i == 0 {
        reveal_with_fuel(Seq::fold_left, 1);
        assert(limits.skip(0) =~= limits);
    } else {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        lemma_enforce_all(pool, limits, new, i - 1);
        let before = pool.enforce_all(limits.take(i - 1), new)->Ok_0.0;
        let after = pool.enforce_all(limits.take(i), new)->Ok_0.0;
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
        is_linked(pool),
        keys.subset_of(pool.txs.dom()),
        keys.len() > 0,
    ensures
        keys.contains(lowest),
        forall|other: TxKey| #[trigger] keys.contains(other) && other != lowest ==> pool.txs[lowest].ranks_below(pool.txs[other], pool.base_fee),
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
        let result = if pool.txs[key].ranks_below(pool.txs[lowest], pool.base_fee) { key } else { lowest };
        assert forall|other: TxKey| #[trigger] keys.contains(other) && other != result implies pool.txs[result].ranks_below(pool.txs[other], pool.base_fee) by {
            assert(other == key || rest.contains(other));
            assert(pool.txs.contains_key(other));
        }
        result
    }
}

pub proof fn lemma_last<T>(pool: Pool<T>, lane: NonceId, nonce: u64) -> (last: u64)
    requires
        pool.subpool(true).contains(TxKey::Lane(lane, nonce)),
    ensures
        pool.is_last_pending(lane, last),
    decreases u64::MAX - nonce,
{
    if pool.is_last_pending(lane, nonce) {
        nonce
    } else {
        let later = choose|n: u64| #[trigger] pool.subpool(true).contains(TxKey::Lane(lane, n)) && n > nonce;
        lemma_last(pool, lane, later)
    }
}

pub proof fn lemma_strands_nothing<T>(pool: Pool<T>, gone: TxKey, key: TxKey)
    requires
        is_consistent(pool),
        pool.txs.contains_key(gone),
        pool.is_pending(gone) ==> (gone matches TxKey::Lane(lane, nonce) ==> pool.is_last_pending(lane, nonce)),
        pool.txs.contains_key(key),
        key != gone,
    ensures
        pool.without(gone).is_pending(key) == pool.is_pending(key),
{
    let after = pool.without(gone);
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

pub proof fn lemma_without_consistent<T>(pool: Pool<T>, key: TxKey)
    requires
        is_consistent(pool),
    ensures
        is_consistent(pool.without(key)),
        pool.without(key).txs.submap_of(pool.txs),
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
    let f = |slot: Option<Address>| slot;
    reveal_with_fuel(slots_before, 7);
    assert(slots.take(0).filter_map(f) =~= Seq::<Address>::empty()) by {
        reveal_with_fuel(Seq::filter_map, 1);
    }
    slots.lemma_filter_map_take_succ(f, 0);
    slots.lemma_filter_map_take_succ(f, 1);
    slots.lemma_filter_map_take_succ(f, 2);
    slots.lemma_filter_map_take_succ(f, 3);
    assert(slots.take(4) =~= slots);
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
    let with = pool.with(tx);
    match tx.key {
        TxKey::Lane(lane, nonce) => {
            let start = Pool { nonces: with.nonces.insert(lane, state_nonce), ..with };
            assert(start.with_nonce(lane, state_nonce) == after) by {
                assert(start.nonces.insert(lane, state_nonce) =~= start.nonces);
            }
            assert forall|l: NonceId, n: u64| #[trigger] start.txs.contains_key(TxKey::Lane(l, n)) && l != lane implies start.nonces[l]
                <= n by {
                assert(pool.txs.contains_key(TxKey::Lane(l, n)));
            }
            lemma_with_nonce_consistent(start, lane, state_nonce);
        },
        TxKey::Expiring(_) => {
            assert forall|l: NonceId| #[trigger] after.nonces.contains_key(l) implies exists|n: u64| #[trigger]
                after.txs.contains_key(TxKey::Lane(l, n)) by {
                let n = choose|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n));
                assert(after.txs.contains_key(TxKey::Lane(l, n)));
            }
        },
    }
    let limits = limits_of(tx);
    lemma_limits_of(tx);
    assert forall|limit: Limit| #[trigger] after.is_over(limit) implies limits.contains(limit) by {
        if let Limit::Authority(a) = limit {
            if tx.names(a) {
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

pub proof fn lemma_all_applied<T>(pool: Pool<T>, changes: Seq<Change>)
    requires
        is_consistent(pool),
    ensures
        is_consistent(with_changes(pool, changes).0),
        with_changes(pool, changes).0.txs.submap_of(pool.txs),
        with_changes(pool, changes).0.limits == pool.limits,
    decreases changes.len(),
{
    reveal_with_fuel(Seq::fold_left, 2);
    if changes.len() > 0 {
        lemma_all_applied(pool, changes.drop_last());
        lemma_change(pool, changes);
        let before = with_changes(pool, changes.drop_last()).0;
        assert(with_changes(pool, changes).0 == before.apply(changes.last()).0);
        match changes.last() {
            Change::Nonce(lane, next) => {
                lemma_with_nonce_consistent(before, lane, next);
            },
            Change::Executed(slot) => lemma_without_consistent(before, TxKey::Expiring(slot)),
        }
        lemma_submap(with_changes(pool, changes).0.txs, before.txs, pool.txs);
    }
}

impl<T> Pool<T> {
    /// enforce_for with a list of limits, to reason about the first few.
    pub open spec fn enforce_all(self, limits: Seq<Limit>, new: TxKey) -> Result<(Self, Seq<TxKey>), Reject> {
        limits.fold_left(
            Ok((self, seq![])),
            |acc: Result<(Self, Seq<TxKey>), Reject>, limit: Limit|
                match acc {
                    Ok((pool, evicted)) => {
                        let (after, more) = pool.enforce(limit);
                        if after.txs.contains_key(new) { Ok((after, evicted + more)) } else { Err(Reject::Full(limit)) }
                    },
                    Err(reject) => Err(reject),
                },
        )
    }

    /// The pool has this transaction under its key.
    pub open spec fn has(self, stored: PooledTx<T>) -> bool {
        self.txs.contains_key(stored.tx.key) && self.txs[stored.tx.key] == stored
    }

    /// The last pending transaction of this pending one's lane. An expiring nonce one is alone.
    pub open spec fn last_pending(self, key: TxKey) -> TxKey {
        match key {
            TxKey::Lane(lane, _) => {
                let last = choose|last: u64| self.is_last_pending(lane, last);
                TxKey::Lane(lane, last)
            },
            TxKey::Expiring(_) => key,
        }
    }
}

impl<T> Candidates<T> {
    pub open spec fn has(self, stored: PooledTx<T>) -> bool {
        self.txs.contains_key(stored.tx.key) && self.txs[stored.tx.key] == stored
    }
}

impl<T> Pool<T> {
    /// What update does for one change.
    pub open spec fn apply(self, change: Change) -> (Self, UpdatedView<T>) {
        match change {
            Change::Nonce(lane, next) => {
                let after = self.with_nonce(lane, next);
                let updated = UpdatedView {
                    mined: self.lane_txs(lane, |n: u64| n < next),
                    promoted: after.lane_txs(lane, |n: u64| self.is_promoted(TxKey::Lane(lane, n), after)),
                    evicted: seq![],
                };
                (after, updated)
            },
            Change::Executed(slot) => {
                let mined = match self.txs.get(TxKey::Expiring(slot)) {
                    Some(stored) => seq![stored],
                    None => seq![],
                };
                (self.without(TxKey::Expiring(slot)), UpdatedView { mined, promoted: seq![], evicted: seq![] })
            },
        }
    }
}

/// The pool while update applies these changes, and what they did.
pub open spec fn with_changes<T>(pool: Pool<T>, changes: Seq<Change>) -> (Pool<T>, UpdatedView<T>) {
    changes.fold_left(
        (pool, UpdatedView { mined: seq![], promoted: seq![], evicted: seq![] }),
        |acc: (Pool<T>, UpdatedView<T>), change: Change|
            {
                let (pool, updated) = acc;
                match change {
                    Change::Nonce(lane, next) => {
                        let after = pool.with_nonce(lane, next);
                        let mined = pool.lane_txs(lane, |n: u64| n < next);
                        let promoted = after.lane_txs(lane, |n: u64| pool.is_promoted(TxKey::Lane(lane, n), after));
                        let updated = UpdatedView {
                            mined: updated.mined + mined,
                            promoted: updated.promoted + promoted,
                            ..updated
                        };
                        (after, updated)
                    },
                    Change::Executed(slot) => {
                        let mined = match pool.txs.get(TxKey::Expiring(slot)) {
                            Some(stored) => seq![stored],
                            None => seq![],
                        };
                        (pool.without(TxKey::Expiring(slot)), UpdatedView { mined: updated.mined + mined, ..updated })
                    },
                }
            },
    )
}

pub proof fn lemma_change<T>(pool: Pool<T>, changes: Seq<Change>)
    requires
        changes.len() > 0,
    ensures
        ({
            let (before, so_far) = with_changes(pool, changes.drop_last());
            let (after, more) = before.apply(changes.last());
            with_changes(pool, changes) == (
                after,
                UpdatedView { mined: so_far.mined + more.mined, promoted: so_far.promoted + more.promoted, ..so_far },
            )
        }),
{
    reveal_with_fuel(Seq::fold_left, 2);
    let (before, so_far) = with_changes(pool, changes.drop_last());
    if changes.last() is Executed {
        assert(so_far.promoted + seq![] =~= so_far.promoted);
    }
}

/// The pool while remove takes out these transactions, and those it took out.
pub open spec fn without_hashes<T>(pool: Pool<T>, hashes: Seq<B256>) -> (Pool<T>, Seq<PooledTx<T>>) {
    hashes.fold_left(
        (pool, seq![]),
        |acc: (Pool<T>, Seq<PooledTx<T>>), hash: B256|
            {
                let (pool, removed) = acc;
                match pool.get_by_hash(hash) {
                    Some(stored) => (pool.without(stored.tx.key), removed.push(stored)),
                    None => (pool, removed),
                }
            },
    )
}

pub proof fn lemma_all_removed<T>(pool: Pool<T>, hashes: Seq<B256>)
    requires
        is_consistent(pool),
    ensures
        is_consistent(without_hashes(pool, hashes).0),
        without_hashes(pool, hashes).0.txs.submap_of(pool.txs),
        without_hashes(pool, hashes).0.limits == pool.limits,
    decreases hashes.len(),
{
    reveal_with_fuel(Seq::fold_left, 2);
    if hashes.len() > 0 {
        lemma_all_removed(pool, hashes.drop_last());
        let before = without_hashes(pool, hashes.drop_last()).0;
        if let Some(stored) = before.get_by_hash(hashes.last()) {
            lemma_without_consistent(before, stored.tx.key);
        }
        lemma_submap(without_hashes(pool, hashes).0.txs, before.txs, pool.txs);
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

/// A replacement by a transaction that is no larger and names no one else keeps every limit.
pub proof fn lemma_smaller<T>(pool: Pool<T>, after: Pool<T>, key: TxKey)
    requires
        is_within_limits(pool),
        pool.txs.contains_key(key),
        after.txs == pool.txs.insert(key, after.txs[key]),
        after.nonces == pool.nonces,
        after.limits == pool.limits,
        after.txs[key].tx.size <= pool.txs[key].tx.size,
        forall|account: Address| #[trigger] after.txs[key].tx.names(account) ==> pool.txs[key].tx.names(account),
    ensures
        is_within_limits(after),
{
    assert(after.txs.dom() =~= pool.txs.dom());
    assert forall|k: TxKey| #[trigger] after.is_pending(k) == pool.is_pending(k) by {
        assert forall|k: TxKey| #[trigger] after.txs.contains_key(k) == pool.txs.contains_key(k) by {}
    }
    assert(after.subpool(true) =~= pool.subpool(true));
    assert(after.subpool(false) =~= pool.subpool(false));
    lemma_subpool_size(pool, true);
    lemma_subpool_size(pool, false);
    lemma_subpool_size(after, true);
    lemma_subpool_size(after, false);
    lemma_sum_le(pool.subpool(true), |k: TxKey| after.txs[k].tx.size as nat, |k: TxKey| pool.txs[k].tx.size as nat);
    lemma_sum_le(pool.subpool(false), |k: TxKey| after.txs[k].tx.size as nat, |k: TxKey| pool.txs[k].tx.size as nat);
    assert forall|limit: Limit| !#[trigger] after.is_over(limit) by {
        assert(!pool.is_over(limit));
        if let Limit::Authority(account) = limit {
            assert forall|k: TxKey| #[trigger] after.named_by(account).contains(k) implies pool.named_by(account).contains(k) by {
                assert(after.txs[k].tx.names(account));
            }
            vstd::set_lib::lemma_len_subset(after.named_by(account), pool.named_by(account));
        }
    }
}

proof fn lemma_sum_le<K>(keys: Set<K>, a: spec_fn(K) -> nat, b: spec_fn(K) -> nat)
    requires
        forall|key: K| #[trigger] keys.contains(key) ==> a(key) <= b(key),
    ensures
        sum(keys, a) <= sum(keys, b),
    decreases keys.len(),
{
    if keys.len() > 0 {
        lemma_sum_le(keys.remove(keys.choose()), a, b);
    }
}

/// Enforcing limits that hold changes nothing.
pub proof fn lemma_none_over<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey)
    requires
        is_within_limits(pool),
        pool.txs.contains_key(new),
    ensures
        pool.enforce_all(limits, new) == Ok::<_, Reject>((pool, seq![])),
    decreases limits.len(),
{
    reveal_with_fuel(Seq::fold_left, 2);
    if limits.len() > 0 {
        lemma_none_over(pool, limits.drop_last(), new);
        assert(!pool.is_over(limits.last()));
        assert(seq![] + seq![] =~= Seq::<TxKey>::empty());
    }
}

proof fn lemma_submap<K, V>(a: Map<K, V>, b: Map<K, V>, c: Map<K, V>)
    requires
        a.submap_of(b),
        b.submap_of(c),
    ensures
        a.submap_of(c),
{
    assert forall|key: K| #[trigger] a.dom().contains(key) implies c.dom().contains(key) && a[key] == c[key] by {
        assert(b.dom().contains(key));
    }
}

/// The new transaction was the victim when the limit rejected it.
pub proof fn lemma_rejected<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int, limit: Limit)
    requires
        0 <= i <= limits.len(),
        pool.txs.contains_key(new),
        pool.enforce_all(limits.take(i), new) == Err::<(Pool<T>, Seq<TxKey>), _>(Reject::Full(limit)),
    ensures
        exists|during: Pool<T>| during.txs.submap_of(pool.txs) && during.is_over(limit) && #[trigger] during.victim(limit)
            == new,
    decreases i,
{
    reveal_with_fuel(Seq::fold_left, 2);
    if i > 0 {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        match pool.enforce_all(limits.take(i - 1), new) {
            Ok((before, _)) => {
                lemma_enforce_all_within(pool, limits, new, i - 1);
                let during = lemma_evicts(before, limit, new);
                lemma_submap(during.txs, before.txs, pool.txs);
                assert(during.victim(limit) == new);
            },
            Err(_) => lemma_rejected(pool, limits, new, i - 1, limit),
        }
    }
}

proof fn lemma_enforce_all_within<T>(pool: Pool<T>, limits: Seq<Limit>, new: TxKey, i: int)
    requires
        0 <= i <= limits.len(),
        pool.txs.contains_key(new),
        pool.enforce_all(limits.take(i), new) is Ok,
    ensures
        pool.enforce_all(limits.take(i), new)->Ok_0.0.txs.submap_of(pool.txs),
        pool.enforce_all(limits.take(i), new)->Ok_0.0.txs.contains_key(new),
    decreases i,
{
    reveal_with_fuel(Seq::fold_left, 2);
    if i > 0 {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        lemma_enforce_all_within(pool, limits, new, i - 1);
        let before = pool.enforce_all(limits.take(i - 1), new)->Ok_0.0;
        lemma_enforce_within(before, limits[i - 1]);
        lemma_submap(before.enforce(limits[i - 1]).0.txs, before.txs, pool.txs);
    }
}

proof fn lemma_evicts<T>(pool: Pool<T>, limit: Limit, key: TxKey) -> (during: Pool<T>)
    requires
        pool.txs.contains_key(key),
        !pool.enforce(limit).0.txs.contains_key(key),
    ensures
        during.txs.submap_of(pool.txs),
        during.is_over(limit),
        during.victim(limit) == key,
    decreases pool.txs.len(),
{
    let victim = pool.victim(limit);
    if victim == key {
        pool
    } else {
        let after = pool.without(victim);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_evicts(after, limit, key)
    }
}

// Lists

pub open spec fn is_increasing(nonces: Seq<u64>) -> bool {
    forall|i: int, j: int| 0 <= i < j < nonces.len() ==> nonces[i] < nonces[j]
}

proof fn lemma_same_increasing(a: Seq<u64>, b: Seq<u64>)
    requires
        is_increasing(a),
        is_increasing(b),
        forall|n: u64| #[trigger] a.contains(n) <==> b.contains(n),
    ensures
        a == b,
    decreases a.len(),
{
    if a.len() == 0 {
        if b.len() > 0 {
            assert(b.contains(b[0]));
            assert(a.contains(b[0]));
        }
        assert(a =~= b);
    } else {
        assert(a[a.len() - 1] == a.last());
        assert(a.contains(a.last()));
        assert(b.contains(a.last()));
        let i = b.index_of(a.last());
        assert(b[b.len() - 1] == b.last());
        assert(b.contains(b.last()));
        assert(a.contains(b.last()));
        let j = a.index_of(b.last());
        assert(a.last() == b.last());
        let c = a.drop_last();
        let d = b.drop_last();
        assert forall|n: u64| #[trigger] c.contains(n) <==> d.contains(n) by {
            if c.contains(n) {
                assert(a[c.index_of(n)] == n);
                assert(a.contains(n));
                assert(d[b.index_of(n)] == n);
            }
            if d.contains(n) {
                assert(b[d.index_of(n)] == n);
                assert(b.contains(n));
                assert(a.contains(n));
                assert(c[a.index_of(n)] == n);
            }
        }
        lemma_same_increasing(c, d);
        assert(a =~= c.push(a.last()));
        assert(b =~= d.push(b.last()));
    }
}

/// A list of these transactions in nonce order is the one the rules define.
pub proof fn lemma_lane_txs<T>(pool: Pool<T>, lane: NonceId, condition: spec_fn(u64) -> bool, listed: Seq<PooledTx<T>>, nonces: Seq<u64>)
    requires
        is_increasing(nonces),
        listed.len() == nonces.len(),
        forall|i: int| 0 <= i < listed.len() ==> #[trigger] listed[i] == pool.txs[TxKey::Lane(lane, nonces[i])],
        forall|n: u64| #[trigger] nonces.contains(n) <==> pool.txs.contains_key(TxKey::Lane(lane, n)) && condition(n),
    ensures
        listed == pool.lane_txs(lane, condition),
{
    let ours = lemma_listed_nonces(pool, lane, condition);
    lemma_same_increasing(ours, nonces);
    assert(listed =~= pool.lane_txs(lane, condition));
}

pub proof fn lemma_same_lane<T>(a: Pool<T>, b: Pool<T>, lane: NonceId, of_a: spec_fn(u64) -> bool, of_b: spec_fn(u64) -> bool)
    requires
        a.txs == b.txs,
        forall|n: u64| #[trigger] a.txs.contains_key(TxKey::Lane(lane, n)) ==> of_a(n) == of_b(n),
    ensures
        a.lane_txs(lane, of_a) == b.lane_txs(lane, of_b),
{
    let nonces = lemma_listed_nonces(a, lane, of_a);
    lemma_lane_txs(b, lane, of_b, a.lane_txs(lane, of_a), nonces);
}

/// Where the lane has the same transactions for the conditions, it has the same list.
pub proof fn lemma_same_in_lane<T>(a: Pool<T>, b: Pool<T>, lane: NonceId, condition: spec_fn(u64) -> bool)
    requires
        forall|n: u64| condition(n) ==> #[trigger] a.txs.contains_key(TxKey::Lane(lane, n)) == b.txs.contains_key(TxKey::Lane(lane, n)),
        forall|n: u64| condition(n) && #[trigger] a.txs.contains_key(TxKey::Lane(lane, n)) ==> a.txs[TxKey::Lane(lane, n)]
            == b.txs[TxKey::Lane(lane, n)],
    ensures
        a.lane_txs(lane, condition) == b.lane_txs(lane, condition),
{
    let nonces = lemma_listed_nonces(a, lane, condition);
    assert forall|i: int| 0 <= i < nonces.len() implies #[trigger] a.lane_txs(lane, condition)[i] == b.txs[TxKey::Lane(lane, nonces[i])] by {
        assert(nonces.contains(nonces[i]));
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> b.txs.contains_key(TxKey::Lane(lane, n)) && condition(n) by {
        assert(a.txs.contains_key(TxKey::Lane(lane, n)) || !a.txs.contains_key(TxKey::Lane(lane, n)));
    }
    lemma_lane_txs(b, lane, condition, a.lane_txs(lane, condition), nonces);
}

proof fn lemma_set_filter_map<A, B>(set: Set<A>, f: spec_fn(A) -> Option<B>, b: B)
    ensures
        set.filter_map(f).contains(b) <==> exists|a: A| #[trigger] set.contains(a) && f(a) == Some(b),
{
    broadcast use {Set::lemma_flatten_contains, Set::lemma_map_contains};

    let to_set = |a: A|
        match f(a) {
            Some(b) => set!{b},
            None => set!{},
        };
    assert(set.filter_map(f) == set.map(to_set).flatten());
    if exists|a: A| #[trigger] set.contains(a) && f(a) == Some(b) {
        let a = choose|a: A| #[trigger] set.contains(a) && f(a) == Some(b);
        assert(set.map(to_set).contains(to_set(a)) && to_set(a).contains(b));
    }
}

/// The nonces of the lane's transactions that the rules list.
pub proof fn lemma_listed_nonces<T>(pool: Pool<T>, lane: NonceId, condition: spec_fn(u64) -> bool) -> (nonces: Seq<u64>)
    ensures
        is_increasing(nonces),
        nonces.len() == pool.lane_txs(lane, condition).len(),
        forall|i: int| 0 <= i < nonces.len() ==> #[trigger] pool.lane_txs(lane, condition)[i] == pool.txs[TxKey::Lane(lane, nonces[i])],
        forall|n: u64| #[trigger] nonces.contains(n) <==> pool.txs.contains_key(TxKey::Lane(lane, n)) && condition(n),
{
    let nonce_of = |key: TxKey|
        match key {
            TxKey::Lane(l, nonce) if l == lane && condition(nonce) => Some(nonce),
            _ => None,
        };
    let found = pool.txs.dom().filter_map(nonce_of);
    let leq = |a: u64, b: u64| a <= b;
    let nonces = found.to_sorted_seq(leq);
    found.lemma_to_seq_to_set_id();
    found.lemma_to_seq_no_duplicates();
    found.to_seq().lemma_sort_by_ensures(leq);
    // Sorting keeps what is in the list, and that nothing is in it twice.
    let unsorted = found.to_seq();
    unsorted.to_multiset_ensures();
    nonces.to_multiset_ensures();
    unsorted.lemma_multiset_has_no_duplicates();
    assert forall|n: u64| nonces.to_multiset().contains(n) implies nonces.to_multiset().count(n) == 1 by {
        assert(unsorted.to_multiset().contains(n));
    }
    nonces.lemma_multiset_has_no_duplicates_conv();
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> pool.txs.contains_key(TxKey::Lane(lane, n)) && condition(n) by {
        assert(nonces.contains(n) <==> nonces.to_multiset().count(n) > 0);
        assert(unsorted.contains(n) <==> unsorted.to_multiset().count(n) > 0);
        assert(unsorted.contains(n) <==> unsorted.to_set().contains(n));
        lemma_set_filter_map(pool.txs.dom(), nonce_of, n);
        if pool.txs.contains_key(TxKey::Lane(lane, n)) && condition(n) {
            assert(pool.txs.dom().contains(TxKey::Lane(lane, n)));
            assert(nonce_of(TxKey::Lane(lane, n)) == Some(n));
        }
    }
    assert forall|i: int, j: int| 0 <= i < j < nonces.len() implies nonces[i] < nonces[j] by {
        assert(leq(nonces[i], nonces[j]));
    }
    nonces
}

/// Without the first ones, which are outdated, the list is that of the pool without them.
pub proof fn lemma_listed_after<T>(
    before: Pool<T>,
    after: Pool<T>,
    lane: NonceId,
    next: u64,
    first: spec_fn(u64) -> bool,
    goal: spec_fn(u64) -> bool,
    count: int,
)
    requires
        is_linked(before),
        is_without_outdated(before, after, lane, next),
        0 <= count <= before.lane_txs(lane, first).len(),
        forall|i: int| 0 <= i < count ==> (#[trigger] before.lane_txs(lane, first)[i]).tx.key->Lane_1 < next,
        count < before.lane_txs(lane, first).len() ==> before.lane_txs(lane, first)[count].tx.key->Lane_1 >= next,
        forall|n: u64| n >= next && #[trigger] before.txs.contains_key(TxKey::Lane(lane, n)) ==> first(n) == goal(n),
    ensures
        before.lane_txs(lane, first).skip(count) == after.lane_txs(lane, goal),
{
    let listed = before.lane_txs(lane, first);
    let nonces = lemma_listed_nonces(before, lane, first);
    let rest = nonces.skip(count);
    assert forall|i: int| 0 <= i < nonces.len() implies listed[i].tx.key == TxKey::Lane(lane, #[trigger] nonces[i])
        && before.txs.contains_key(TxKey::Lane(lane, nonces[i])) && first(nonces[i]) by {
        assert(nonces.contains(nonces[i]));
        assert(listed[i] == before.txs[TxKey::Lane(lane, nonces[i])]);
    }
    assert forall|i: int| count <= i < nonces.len() implies #[trigger] nonces[i] >= next by {
        assert(nonces[count] >= next);
    }
    assert forall|i: int| 0 <= i < count implies #[trigger] nonces[i] < next by {
        assert(listed[i].tx.key->Lane_1 < next);
    }
    assert forall|i: int| 0 <= i < rest.len() implies #[trigger] listed.skip(count)[i] == after.txs[TxKey::Lane(lane, rest[i])] by {
        assert(rest[i] == nonces[i + count]);
        assert(listed.skip(count)[i] == listed[i + count]);
        assert(after.txs.contains_key(TxKey::Lane(lane, rest[i])));
    }
    assert forall|n: u64| #[trigger] rest.contains(n) <==> after.txs.contains_key(TxKey::Lane(lane, n)) && goal(n) by {
        if rest.contains(n) {
            let i = rest.index_of(n);
            assert(nonces[i + count] == n);
            assert(after.txs.contains_key(TxKey::Lane(lane, n)));
        }
        if after.txs.contains_key(TxKey::Lane(lane, n)) && goal(n) {
            assert(before.txs.contains_key(TxKey::Lane(lane, n)));
            assert(nonces.contains(n));
            let i = nonces.index_of(n);
            assert(rest[i - count] == n);
        }
    }
    lemma_lane_txs(after, lane, goal, listed.skip(count), rest);
}

/// A list of these transactions in the order of their ranks is the one the rules define.
pub proof fn lemma_ranked<T>(pool: Pool<T>, keys: Set<TxKey>, listed: Seq<TxKey>)
    requires
        forall|key: TxKey| #[trigger] keys.contains(key) <==> listed.contains(key),
        forall|i: int, j: int| 0 <= i < j < listed.len() ==> listed[i] != listed[j] && pool.txs[#[trigger] listed[i]].ranks_below(pool.txs[#[trigger] listed[j]], pool.base_fee),
    ensures
        pool.sorted_by_rank(keys) == pool.txs_of(listed),
    decreases listed.len(),
{
    if listed.len() == 0 {
        assert(pool.sorted_by_rank(keys) =~= pool.txs_of(listed));
    } else {
        let first = listed[0];
        assert(keys.contains(first)) by {
            assert(listed.contains(first));
        }
        assert(pool.is_lowest(first, keys)) by {
            assert forall|other: TxKey| #[trigger] keys.contains(other) && other != first implies pool.txs[first].ranks_below(pool.txs[other], pool.base_fee) by {
                let i = listed.index_of(other);
                assert(listed[0] == first && listed[i] == other);
            }
        }
        assert(pool.lowest(keys) == first) by {
            let lowest = pool.lowest(keys);
            assert(pool.is_lowest(lowest, keys));
            assert(keys.contains(lowest));
        }
        let rest = listed.drop_first();
        let others = keys.remove(first);
        assert forall|key: TxKey| #[trigger] others.contains(key) <==> rest.contains(key) by {
            if others.contains(key) {
                let i = listed.index_of(key);
                assert(rest[i - 1] == key);
            }
            if rest.contains(key) {
                let i = rest.index_of(key);
                assert(listed[i + 1] == key);
                assert(listed.contains(key));
                assert(listed[0] != listed[i + 1]);
            }
        }
        assert forall|i: int, j: int| 0 <= i < j < rest.len() implies rest[i] != rest[j] && pool.txs[#[trigger] rest[i]].ranks_below(pool.txs[#[trigger] rest[j]], pool.base_fee) by {
            assert(rest[i] == listed[i + 1] && rest[j] == listed[j + 1]);
        }
        lemma_ranked(pool, others, rest);
        assert(pool.sorted_by_rank(keys) =~= pool.txs_of(listed));
    }
}

/// There is a best one among ready transactions with different ids.
pub proof fn lemma_highest<T>(candidates: Candidates<T>, keys: Set<TxKey>) -> (highest: TxKey)
    requires
        keys.len() > 0,
        forall|a: TxKey, b: TxKey| #[trigger] keys.contains(a) && #[trigger] keys.contains(b) && a != b
            ==> candidates.txs[a].id != candidates.txs[b].id,
    ensures
        keys.contains(highest),
        forall|other: TxKey| #[trigger] keys.contains(other) && other != highest ==> candidates.txs[other].ranks_below(candidates.txs[highest], candidates.base_fee),
    decreases keys.len(),
{
    let key = keys.choose();
    let rest = keys.remove(key);
    assert(keys.contains(key));
    if rest.len() == 0 {
        assert forall|other: TxKey| #[trigger] keys.contains(other) implies other == key by {
            if other != key {
                assert(rest.contains(other));
            }
        }
        key
    } else {
        let highest = lemma_highest(candidates, rest);
        assert(keys.contains(highest));
        let result = if candidates.txs[key].ranks_below(candidates.txs[highest], candidates.base_fee) { highest } else { key };
        assert forall|other: TxKey| #[trigger] keys.contains(other) && other != result implies candidates.txs[other].ranks_below(candidates.txs[result], candidates.base_fee) by {
            assert(other == key || rest.contains(other));
        }
        result
    }
}

pub proof fn lemma_next<T>(candidates: Candidates<T>, key: TxKey)
    requires
        candidates.is_best(key),
    ensures
        candidates.next() == (candidates.take(key), Some(candidates.txs[key])),
{
    let best = choose|key: TxKey| candidates.is_best(key);
    assert(candidates.is_best(best));
    assert(candidates.is_ready(best));
}

// Every operation keeps the pool valid

pub proof fn new_is_valid<T>(limits: Limits)
    ensures
        is_valid(Pool::<T>::new(limits)),
{
    let pool = Pool::<T>::new(limits);
    lemma_subpool_size(pool, true);
    lemma_subpool_size(pool, false);
    assert(pool.subpool(true) =~= Set::empty());
    assert(pool.subpool(false) =~= Set::empty());
    assert forall|limit: Limit| !#[trigger] pool.is_over(limit) by {
        assert(pool.counted(limit) =~= Set::empty());
    }
}

pub proof fn add_keeps_valid<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.add(tx, state_nonce).0),
{
    if pool.add(tx, state_nonce).1 is Ok {
        let admitted = pool.admit(tx, state_nonce)->Ok_0;
        let limits = limits_of(tx);
        lemma_admitted(pool, tx, state_nonce);
        assert(limits.take(limits.len() as int) =~= limits);
        lemma_enforce_all(admitted, limits, tx.key, limits.len() as int);
    }
}

pub proof fn update_keeps_valid<T>(pool: Pool<T>, changes: Seq<Change>)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.update(changes).0),
{
    lemma_all_applied(pool, changes);
    let after = with_changes(pool, changes).0;
    lemma_enforce_both(pool, after);
}

pub proof fn remove_keeps_valid<T>(pool: Pool<T>, hashes: Seq<B256>)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.remove(hashes).0),
{
    lemma_all_removed(pool, hashes);
    let after = without_hashes(pool, hashes).0;
    lemma_enforce_both(pool, after);
}

pub proof fn set_base_fee_keeps_valid<T>(pool: Pool<T>, base_fee: u64)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.set_base_fee(base_fee)),
{
    let after = pool.set_base_fee(base_fee);
    assert(after.subpool(true) =~= pool.subpool(true));
    assert(after.subpool(false) =~= pool.subpool(false));
    assert forall|limit: Limit| !#[trigger] after.is_over(limit) by {
        assert(!pool.is_over(limit));
        assert(after.counted(limit) =~= pool.counted(limit));
    }
}

} // verus!
