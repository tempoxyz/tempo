//! Facts used by the proofs.

use crate::{properties::*, spec::*};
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

/// The transaction picked for eviction is the lowest ranked, or the last pending one of its lane.
pub proof fn lemma_victim<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lowest: TxKey<SequenceId>,
    victim: TxKey<SequenceId>,
    pending: bool,
)
    requires
        pool.is_lowest(lowest, pending),
        match lowest {
            TxKey::Lane(lane, _) if pending => victim matches TxKey::Lane(l, n) && l == lane && pool.is_last_pending(
                lane,
                n,
            ),
            _ => victim == lowest,
        },
    ensures
        pool.victim(pending) == victim,
        pool.txs.contains_key(victim),
{
    let chosen = choose|key: TxKey<SequenceId>| pool.is_lowest(key, pending);
    assert(pool.is_lowest(chosen, pending));
    assert(pool.subpool(pending).contains(chosen) && pool.subpool(pending).contains(lowest));
    assert(chosen == lowest);
    if let TxKey::Lane(lane, _) = lowest {
        if pending {
            let n = victim->Lane_1;
            let last = choose|n: u64| pool.is_last_pending(lane, n);
            assert(pool.is_last_pending(lane, n));
            assert(pool.subpool(true).contains(TxKey::Lane(lane, last)));
            assert(pool.subpool(true).contains(TxKey::Lane(lane, n)));
        }
    }
}

/// A subpool that isn't empty has a transaction to evict, of the same subpool.
pub proof fn has_victim<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, pending: bool)
    requires
        is_consistent(pool),
        pool.subpool(pending).len() > 0,
    ensures
        pool.subpool(pending).contains(pool.victim(pending)),
        pending ==> (pool.victim(pending) matches TxKey::Lane(lane, nonce) ==> pool.is_last_pending(lane, nonce)),
{
    let lowest = lemma_lowest(pool, pool.subpool(pending));
    assert(pool.is_lowest(lowest, pending));
    match lowest {
        TxKey::Lane(lane, nonce) if pending => {
            let last = lemma_last(pool, lane, nonce);
            lemma_victim(pool, lowest, TxKey::Lane(lane, last), pending);
        },
        _ => lemma_victim(pool, lowest, lowest, pending),
    }
}

pub proof fn lemma_lowest<SequenceId, Address, T>(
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

pub proof fn lemma_last<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, lane: SequenceId, nonce: u64) -> (last: u64)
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

/// Trimming a subpool brings it within its limit and leaves the other one alone.
pub proof fn lemma_trim<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, pending: bool)
    requires
        is_consistent(pool),
    ensures
        !pool.trim(pending).is_over(pending),
        pool.trim(pending).limits == pool.limits,
        pool.trim(pending).subpool(!pending) == pool.subpool(!pending),
        pool.trim(pending).subpool_size(!pending) == pool.subpool_size(!pending),
        is_consistent(pool.trim(pending)),
    decreases pool.txs.len(),
{
    if pool.is_over(pending) {
        let keys = pool.subpool(pending);
        if keys.len() == 0 {
            assert(pool.subpool_size(pending) == 0);
        }
        has_victim(pool, pending);
        let victim = pool.victim(pending);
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
        lemma_trim(after, pending);
    }
}

/// Taking transactions out raises no authority's count.
pub proof fn lemma_authorities_within<SequenceId, Address, T>(
    after: Pool<SequenceId, Address, T>,
    before: Pool<SequenceId, Address, T>,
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
        assert(after.named_by(a).subset_of(before.named_by(a)));
        vstd::set_lib::lemma_len_subset(after.named_by(a), before.named_by(a));
    }
}

pub proof fn lemma_authorities_with<SequenceId, Address, T>(
    room: Pool<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
    tx: Tx<Address, T>,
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

pub proof fn lemma_trim_authorities<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, pending: bool)
    requires
        respects_authorities(pool),
    ensures
        respects_authorities(pool.trim(pending)),
    decreases pool.txs.len(),
{
    let victim = pool.victim(pending);
    if pool.is_over(pending) && pool.txs.contains_key(victim) {
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_authorities_within(after, pool);
        lemma_trim_authorities(after, pending);
    }
}

} // verus!
