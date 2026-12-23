//! Facts used by the proofs.

use crate::spec::{properties::*, *};
use alloy_primitives::Address;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub open spec fn is_promoted<T>(
    before: Pool<T>,
    after: Pool<T>,
    key: TxKey,
) -> bool {
    before.subpool(false).contains(key) && after.subpool(true).contains(key)
}

/// These are exactly the transactions that are gone.
pub open spec fn lists_removed<T>(
    removed: Seq<Arc<PooledTx<T>>>,
    before: Pool<T>,
    after: Pool<T>,
) -> bool {
    &&& keys_of(removed).no_duplicates()
    &&& forall|i: int| 0 <= i < removed.len() ==> before.has(*#[trigger] removed[i])
    &&& forall|key: TxKey| #[trigger]
        keys_of(removed).contains(key) <==> before.txs.contains_key(key) && !after.txs.contains_key(key)
}

/// These are exactly the transactions that went from queued to pending, those of a lane in nonce
/// order.
pub open spec fn lists_promoted<T>(
    promoted: Seq<Arc<PooledTx<T>>>,
    before: Pool<T>,
    after: Pool<T>,
) -> bool {
    &&& forall|i: int| 0 <= i < promoted.len() ==> after.has(*#[trigger] promoted[i])
    &&& forall|i: int, j: int| 0 <= i < j < promoted.len() ==> is_later(#[trigger] keys_of(promoted)[i], #[trigger] keys_of(promoted)[j])
    &&& forall|key: TxKey| #[trigger] keys_of(promoted).contains(key) <==> is_promoted(before, after, key)
}

/// These are exactly the lane's transactions that satisfy the condition, in nonce order.
pub open spec fn lists_lane<T>(
    listed: Seq<Arc<PooledTx<T>>>,
    pool: Pool<T>,
    lane: NonceId,
    condition: spec_fn(TxKey) -> bool,
) -> bool {
    let nonces = nonces_of(listed);
    &&& forall|i: int| 0 <= i < listed.len() ==> pool.has(*#[trigger] listed[i]) && listed[i].tx.key == TxKey::Lane(
        lane,
        nonces[i],
    )
    &&& forall|i: int, j: int| 0 <= i < j < nonces.len() ==> nonces[i] < nonces[j]
    &&& forall|n: u64| #[trigger] nonces.contains(n) <==> condition(TxKey::Lane(lane, n))
}

pub open spec fn nonces_of<T>(listed: Seq<Arc<PooledTx<T>>>) -> Seq<u64> {
    listed.map_values(|stored: Arc<PooledTx<T>>| stored.tx.key->Lane_1)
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
        is_valid(after.enforce(Limit::Queued).enforce(Limit::Pending)),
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
        slots_before(tx, slot - 1) + if slot <= 4 && tx.authorities.0[slot - 1] is None { 0int } else { 1 }
    }
}

pub proof fn lemma_limits_of<T>(tx: Tx<T>)
    ensures
        limits_of(tx).len() == slots_before(tx, 6),
        forall|i: int| 0 <= i < 6 ==> 0 <= #[trigger] slots_before(tx, i) <= limits_of(tx).len(),
        forall|i: int| 0 <= i < 4 ==> (tx.authorities.0@[i] matches Some(a) ==> slots_before(tx, i) < limits_of(tx).len()
            && limits_of(tx)[#[trigger] slots_before(tx, i)] == Limit::Authority(a)),
        slots_before(tx, 5) == slots_before(tx, 4) + 1,
        slots_before(tx, 6) == slots_before(tx, 4) + 2,
        limits_of(tx)[slots_before(tx, 4)] == Limit::Queued,
        limits_of(tx)[slots_before(tx, 5)] == Limit::Pending,
{
    let slots = tx.authorities.0@;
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
    assert(tx.authorities@ == slots.filter_map(f));
}

/// The accounts are those that some slot has.
pub proof fn lemma_names(authorities: Authorities, authority: Address)
    ensures
        authorities@.contains(authority) == authorities.0@.contains(Some(authority)),
{
    let slots = authorities.0@;
    let f = |slot: Option<Address>| slot;
    lemma_filter_map_contains(slots, authority);
    assert(authorities@ == slots.filter_map(f));
}

proof fn lemma_filter_map_contains(slots: Seq<Option<Address>>, authority: Address)
    ensures
        slots.filter_map(|slot: Option<Address>| slot).contains(authority) == slots.contains(Some(authority)),
    decreases slots.len(),
{
    let f = |slot: Option<Address>| slot;
    reveal_with_fuel(Seq::filter_map, 2);
    if slots.len() > 0 {
        let rest = slots.drop_last();
        lemma_filter_map_contains(rest, authority);
        let count = rest.len() as int;
        slots.lemma_filter_map_take_succ(f, count);
        assert(slots.take(count) =~= rest && slots.take(count + 1) =~= slots);
        let before = rest.filter_map(f);
        let after = slots.filter_map(f);
        if before.contains(authority) {
            assert(after[before.index_of(authority)] == authority);
        }
        if slots.last() == Some(authority) {
            assert(after[before.len() as int] == authority);
            assert(slots[count] == Some(authority));
        }
        if after.contains(authority) {
            let i = after.index_of(authority);
            if i < before.len() {
                assert(before[i] == authority);
            }
        }
        if rest.contains(Some(authority)) {
            assert(slots[rest.index_of(Some(authority))] == Some(authority));
        }
        if slots.contains(Some(authority)) {
            let i = slots.index_of(Some(authority));
            if i < count {
                assert(rest[i] == Some(authority));
            }
        }
    }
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
                let i = tx.authorities@.index_of(a);
                assert(limits[i] == limit);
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
        is_consistent(pool.apply_all(changes)),
        pool.apply_all(changes).txs.submap_of(pool.txs),
        pool.apply_all(changes).limits == pool.limits,
    decreases changes.len(),
{
    reveal_with_fuel(Seq::fold_left, 2);
    if changes.len() > 0 {
        lemma_all_applied(pool, changes.drop_last());
        let before = pool.apply_all(changes.drop_last());
        assert(pool.apply_all(changes) == before.apply(changes.last()));
        match changes.last() {
            Change::Nonce(lane, next) => {
                let nonces = if before.nonces.contains_key(lane) { before.nonces.insert(lane, next) } else { before.nonces };
                let outdated = before.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(l, nonce) && l == lane && nonce < next);
                lemma_without_consistent(Pool { nonces, ..before }, outdated);
            },
            Change::Executed(slot) => lemma_without_consistent(before, set![TxKey::Expiring(slot)]),
        }
        lemma_submap(pool.apply_all(changes).txs, before.txs, pool.txs);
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
        forall|account: Address| #[trigger] names(after.txs[key].tx, account) ==> names(pool.txs[key].tx, account),
    ensures
        is_within_limits(after),
{
    assert(after.txs.dom() =~= pool.txs.dom());
    assert forall|k: TxKey| #[trigger] after.is_pending(k) == pool.is_pending(k) by {
        assert forall|k: TxKey| #[trigger] after.txs.contains_key(k) == pool.txs.contains_key(k) by {}
    }
    assert(after.subpool(true) =~= pool.subpool(true));
    assert(after.subpool(false) =~= pool.subpool(false));
    lemma_sum_le(pool.subpool(true), |k: TxKey| after.txs[k].tx.size as nat, |k: TxKey| pool.txs[k].tx.size as nat);
    lemma_sum_le(pool.subpool(false), |k: TxKey| after.txs[k].tx.size as nat, |k: TxKey| pool.txs[k].tx.size as nat);
    assert forall|limit: Limit| !#[trigger] after.is_over(limit) by {
        assert(!pool.is_over(limit));
        if let Limit::Authority(account) = limit {
            assert forall|k: TxKey| #[trigger] after.named_by(account).contains(k) implies pool.named_by(account).contains(k) by {
                assert(names(after.txs[k].tx, account));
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
        pool.enforce_all(limits, new) == Ok::<_, Reject>(pool),
    decreases limits.len(),
{
    reveal_with_fuel(Seq::fold_left, 2);
    if limits.len() > 0 {
        lemma_none_over(pool, limits.drop_last(), new);
        assert(!pool.is_over(limits.last()));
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
        pool.enforce_all(limits.take(i), new) == Err::<Pool<T>, _>(Reject::Full(limit)),
    ensures
        exists|during: Pool<T>| during.txs.submap_of(pool.txs) && during.is_over(limit) && #[trigger] during.victim(limit)
            == new,
    decreases i,
{
    reveal_with_fuel(Seq::fold_left, 2);
    if i > 0 {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        match pool.enforce_all(limits.take(i - 1), new) {
            Ok(before) => {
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
        pool.enforce_all(limits.take(i), new)->Ok_0.txs.submap_of(pool.txs),
        pool.enforce_all(limits.take(i), new)->Ok_0.txs.contains_key(new),
    decreases i,
{
    reveal_with_fuel(Seq::fold_left, 2);
    if i > 0 {
        lemma_enforce_all_step(pool, limits, new, i - 1);
        lemma_enforce_all_within(pool, limits, new, i - 1);
        let before = pool.enforce_all(limits.take(i - 1), new)->Ok_0;
        lemma_enforce_within(before, limits[i - 1]);
        lemma_submap(before.enforce(limits[i - 1]).txs, before.txs, pool.txs);
    }
}

proof fn lemma_evicts<T>(pool: Pool<T>, limit: Limit, key: TxKey) -> (during: Pool<T>)
    requires
        pool.txs.contains_key(key),
        !pool.enforce(limit).txs.contains_key(key),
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
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_evicts(after, limit, key)
    }
}

// From how the implementation lists transactions to how the reports do

pub proof fn lemma_reports_removed<T>(removed: Seq<Arc<PooledTx<T>>>, before: Pool<T>, after: Pool<T>)
    requires
        lists_removed(removed, before, after),
    ensures
        lists(removed, before, gone(before, after)),
{
    assert(keys_of(removed).to_set() =~= gone(before, after));
}

pub proof fn lemma_reports_promoted<T>(listed: Seq<Arc<PooledTx<T>>>, before: Pool<T>, after: Pool<T>)
    requires
        lists_promoted(listed, before, after),
    ensures
        lists(listed, after, promoted(before, after)),
        is_in_nonce_order(listed),
{
    let keys = keys_of(listed);
    assert(keys.to_set() =~= promoted(before, after)) by {
        assert forall|key: TxKey| #[trigger] keys.to_set().contains(key) == promoted(before, after).contains(key) by {
            assert(keys.contains(key) == is_promoted(before, after, key));
        }
    }
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < j < keys.len() implies keys[i] != keys[j] by {
            assert(is_later(keys[i], keys[j]));
            assert(keys.contains(keys[i]));
            assert(is_promoted(before, after, keys[i]));
        }
    }
}

pub proof fn lemma_reports_lane<T>(
    listed: Seq<Arc<PooledTx<T>>>,
    pool: Pool<T>,
    lane: NonceId,
    condition: spec_fn(TxKey) -> bool,
    keys: Set<TxKey>,
)
    requires
        lists_lane(listed, pool, lane, condition),
        forall|key: TxKey| #[trigger] keys.contains(key) <==> (key matches TxKey::Lane(l, _) && l == lane && condition(key)),
    ensures
        lists(listed, pool, keys),
        is_in_nonce_order(listed),
{
    let nonces = nonces_of(listed);
    let of = keys_of(listed);
    assert forall|i: int| 0 <= i < of.len() implies #[trigger] of[i] == TxKey::Lane(lane, nonces[i]) by {
        assert(pool.has(*listed[i]));
    }
    assert(of.to_set() =~= keys) by {
        assert forall|key: TxKey| #[trigger] of.to_set().contains(key) == keys.contains(key) by {
            if of.contains(key) {
                let i = of.index_of(key);
                assert(of[i] == TxKey::Lane(lane, nonces[i]));
                assert(nonces.contains(nonces[i]));
            }
            if keys.contains(key) {
                assert(condition(TxKey::Lane(lane, key->Lane_1)));
                assert(nonces.contains(key->Lane_1));
                assert(of[nonces.index_of(key->Lane_1)] == key);
            }
        }
    }
    assert(of.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < j < of.len() implies of[i] != of[j] by {
            assert(nonces[i] < nonces[j]);
        }
    }
}

/// Adding a transaction promotes others of its lane only.
pub proof fn lemma_promoted_in_lane<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64, key: TxKey)
    requires
        pool.admit(tx, state_nonce) is Ok,
        key != tx.key,
        promoted(pool, pool.admit(tx, state_nonce)->Ok_0).contains(key),
    ensures
        key matches TxKey::Lane(l, _) && tx.key matches TxKey::Lane(lane, _) && l == lane,
{
    let admitted = pool.admit(tx, state_nonce)->Ok_0;
    if let TxKey::Lane(l, nonce) = key {
        if !(tx.key matches TxKey::Lane(lane, _) && l == lane) {
            assert(admitted.nonces[l] == pool.nonces[l]);
            assert forall|n: u64| pool.nonces[l] <= n <= nonce implies #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) by {
                assert(admitted.txs.contains_key(TxKey::Lane(l, n)));
            }
            assert(pool.is_pending(key));
        }
    }
}

} // verus!
