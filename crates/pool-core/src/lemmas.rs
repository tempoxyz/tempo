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
    if pool.is_over(false) {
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
pub proof fn lemma_victim<T>(pool: Pool<T>, lowest: TxKey)
    requires
        is_lowest(pool, lowest, evict_from(pool)),
    ensures
        pool.victim() == Some(if pool.is_pending(lowest) { pool.last_pending(lowest) } else { lowest }),
{
    let from = evict_from(pool);
    assert(from.contains(lowest));
    assert(from.len() != 0);
    assert forall|key: TxKey| is_lowest(pool, key, from) implies key == lowest by {
        assert(from.contains(key));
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

pub proof fn lemma_discard_within<T>(pool: Pool<T>)
    ensures
        pool.discard().txs.submap_of(pool.txs),
        pool.discard().limits == pool.limits,
    decreases pool.txs.len(),
{
    if let Some(victim) = pool.victim() {
        if pool.txs.contains_key(victim) {
            let after = pool.without(set![victim]);
            assert(after.txs =~= pool.txs.remove(victim));
            lemma_discard_within(after);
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
        lemma_victim(pool, lowest);
        if pool.is_pending(lowest) {
            assert(from == pool.subpool(true));
            lemma_last_pending(pool, lowest);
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

/// One of them has the highest id.
pub proof fn lemma_newest_exists<T>(pool: Pool<T>, keys: Set<TxKey>) -> (newest: TxKey)
    requires
        keys.len() > 0,
    ensures
        keys.contains(newest),
        forall|other: TxKey| #[trigger] keys.contains(other) ==> pool.txs[other].id <= pool.txs[newest].id,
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
        let newest = lemma_newest_exists(pool, rest);
        let result = if pool.txs[key].id > pool.txs[newest].id { key } else { newest };
        assert forall|other: TxKey| #[trigger] keys.contains(other) implies pool.txs[other].id <= pool.txs[result].id by {
            assert(other == key || rest.contains(other));
        }
        result
    }
}

pub proof fn lemma_surplus_counted<T>(pool: Pool<T>, counted: Set<TxKey>, new: TxKey)
    requires
        pool.surplus(counted, new) != new,
    ensures
        counted.contains(pool.surplus(counted, new)),
        counted.intersect(pool.subpool(false)).contains(pool.surplus(counted, new)) || pool.surplus(counted, new)
            == pool.last_pending(new),
{
    let queued = counted.intersect(pool.subpool(false));
    if queued.len() > 0 {
        let newest = lemma_newest_exists(pool, queued);
        assert(queued.contains(newest));
    }
}

/// The second pool is the first with some transactions taken out.
pub proof fn lemma_fewer<T>(before: Pool<T>, after: Pool<T>)
    requires
        after.txs.submap_of(before.txs),
    ensures
        forall|l: NonceId| #[trigger] after.lane(l).len() <= before.lane(l).len(),
        forall|a: Address| #[trigger] after.named_by(a).len() <= before.named_by(a).len(),
{
    assert forall|key: TxKey| #[trigger] after.txs.contains_key(key) implies before.txs.contains_key(key)
        && before.txs[key] == after.txs[key] by {
        assert(after.txs.dom().contains(key));
    }
    assert forall|l: NonceId| #[trigger] after.lane(l).len() <= before.lane(l).len() by {
        assert(after.lane(l).subset_of(before.lane(l)));
        vstd::set_lib::lemma_len_subset(after.lane(l), before.lane(l));
    }
    assert forall|a: Address| #[trigger] after.named_by(a).len() <= before.named_by(a).len() by {
        assert(after.named_by(a).subset_of(before.named_by(a)));
        vstd::set_lib::lemma_len_subset(after.named_by(a), before.named_by(a));
    }
}

/// The lanes and authorities of a transaction are at most one over the limit, and the others
/// within it. The first count authorities of the transaction are within it too.
pub open spec fn is_one_over<T>(pool: Pool<T>, new: Tx<T>, lane_fits: bool, count: int) -> bool {
    &&& forall|l: NonceId| #[trigger] pool.lane(l).len() <= pool.limits.max_txs_per_lane + if !lane_fits && (new.key matches TxKey::Lane(lane, _) && lane == l) {
        1int
    } else {
        0
    }
    &&& forall|a: Address| #[trigger] pool.named_by(a).len() <= pool.limits.max_txs_per_authority + if names(new, a)
        && !new.authorities@.subrange(0, count).contains(Some(a)) {
        1int
    } else {
        0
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

pub proof fn lemma_admitted<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_consistent(pool),
        is_within_limits(pool),
        pool.admit(tx, state_nonce) is Ok,
    ensures
        is_consistent(pool.admit(tx, state_nonce)->Ok_0),
        is_one_over(pool.admit(tx, state_nonce)->Ok_0, tx, false, 0),
{
    let after = pool.admit(tx, state_nonce)->Ok_0;
    assert forall|key: TxKey| #[trigger] pool.txs.contains_key(key) implies pool.txs[key].tx.hash != tx.hash by {
        assert(!pool.has_hash(tx.hash));
    }
    assert(tx.authorities@.subrange(0, 0) =~= Seq::empty());
    assert forall|l: NonceId| #[trigger] after.lane(l).len() <= pool.limits.max_txs_per_lane + if (tx.key matches TxKey::Lane(lane, _) && lane == l) {
        1int
    } else {
        0
    } by {
        let allowed = if (tx.key matches TxKey::Lane(lane, _) && lane == l) {
            pool.lane(l).insert(tx.key)
        } else {
            pool.lane(l)
        };
        assert(pool.lane(l).len() <= pool.limits.max_txs_per_lane);
        assert(after.lane(l).subset_of(allowed));
        vstd::set_lib::lemma_len_subset(after.lane(l), allowed);
    }
    assert forall|a: Address| #[trigger] after.named_by(a).len() <= pool.limits.max_txs_per_authority + if names(tx, a) {
        1int
    } else {
        0
    } by {
        let allowed = if names(tx, a) { pool.named_by(a).insert(tx.key) } else { pool.named_by(a) };
        assert(pool.named_by(a).len() <= pool.limits.max_txs_per_authority);
        assert(after.named_by(a).subset_of(allowed));
        vstd::set_lib::lemma_len_subset(after.named_by(a), allowed);
    }
}

pub proof fn lemma_trim_lane<T>(pool: Pool<T>, new: Tx<T>)
    requires
        is_consistent(pool),
        is_one_over(pool, new, false, 0),
        pool.trim_lane(new) is Ok,
    ensures
        is_consistent(pool.trim_lane(new)->Ok_0),
        is_one_over(pool.trim_lane(new)->Ok_0, new, true, 0),
{
    let after = pool.trim_lane(new)->Ok_0;
    if let TxKey::Lane(l, _) = new.key {
        let counted = pool.lane(l);
        if counted.len() > pool.limits.max_txs_per_lane {
            let surplus = pool.surplus(counted, new.key);
            lemma_surplus_counted(pool, counted, new.key);
            lemma_without_consistent(pool, set![surplus]);
            lemma_fewer(pool, after);
            assert(after.lane(l) =~= counted.remove(surplus));
        }
    }
}

pub proof fn lemma_trim_authorities<T>(pool: Pool<T>, new: Tx<T>, count: nat)
    requires
        is_consistent(pool),
        is_one_over(pool, new, true, 0),
        count <= 4,
        pool.trim_authorities(new, count) is Ok,
    ensures
        is_consistent(pool.trim_authorities(new, count)->Ok_0),
        is_one_over(pool.trim_authorities(new, count)->Ok_0, new, true, count as int),
        pool.trim_authorities(new, count)->Ok_0.limits == pool.limits,
    decreases count,
{
    if count > 0 {
        let i = count - 1;
        lemma_trim_authorities(pool, new, i as nat);
        lemma_prefix_contains(new.authorities@, i);
        let before = pool.trim_authorities(new, i as nat)->Ok_0;
        let after = pool.trim_authorities(new, count)->Ok_0;
        if let Some(authority) = new.authorities[i] {
            assert(new.authorities@[i] == Some(authority));
            assert(names(new, authority));
            let counted = before.named_by(authority);
            if counted.len() > before.limits.max_txs_per_authority {
                let surplus = before.surplus(counted, new.key);
                lemma_surplus_counted(before, counted, new.key);
                lemma_without_consistent(before, set![surplus]);
                lemma_fewer(before, after);
                assert(after.named_by(authority) =~= counted.remove(surplus));
            }
            assert(after.named_by(authority).len() <= after.limits.max_txs_per_authority);
        }
        assert forall|a: Address| #[trigger] after.named_by(a).len() <= after.limits.max_txs_per_authority + if names(new, a)
            && !new.authorities@.subrange(0, count as int).contains(Some(a)) {
            1int
        } else {
            0
        } by {
            assert(after.named_by(a).len() <= before.named_by(a).len());
            assert(new.authorities@.subrange(0, i + 1).contains(Some(a)) <==> new.authorities@.subrange(0, i).contains(
                Some(a),
            ) || Some(a) == new.authorities@[i]);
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
