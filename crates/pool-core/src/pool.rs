//! The pool: every transaction indexed by lane, by rank and by authority.

#[cfg(verus_keep_ghost)]
use crate::{
    authorities::is_lawful_key, authorities::named_by, lemmas::*, newest::is_lawful_order,
    properties::*,
};
use crate::{authorities::is_listed, best::*, index::*, lane::*, moves::*, spec::*, subpool::*};
use alloy_primitives::{Address, B256};
use std::{collections::HashMap, hash::BuildHasher, sync::Arc};
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;
use vstd::{prelude::*, slice::slice_subrange};

verus! {

broadcast use group_hash_axioms;

#[verifier::reject_recursive_types(S)]
#[verifier::reject_recursive_types(AddressHasher)]
#[verifier::reject_recursive_types(TxHasher)]
pub struct PoolCore<T, S, AddressHasher, TxHasher> {
    lanes: HashMap<NonceId, Lane<T>, S>,
    pending: Subpool<T, false>,
    queued: Subpool<T, true>,
    index: Index<T, AddressHasher, TxHasher>,
    base_fee: u64,
    next_id: u64,
    limits: Limits,
    model: Ghost<Pool<T>>,
}

// The invariant

spec fn part<T>(
    pool: Pool<T>,
    pending: bool,
) -> Map<TxKey, PooledTx<T>> {
    pool.txs.restrict(pool.subpool(pending))
}

/// The transactions that can execute right away, which are all pending.
spec fn ready<T>(pool: Pool<T>) -> Set<TxKey> {
    pool.txs.dom().filter(
        |key: TxKey|
            match key {
                TxKey::Lane(l, nonce) => pool.nonces[l] == nonce,
                TxKey::Expiring(_) => true,
            },
    )
}

spec fn lane_matches<T>(pool: Pool<T>, l: NonceId, lane: Lane<T>) -> bool {
    &&& lane.wf()
    &&& lane.txs.len() > 0
    &&& is_keyed(l, lane.txs@)
    &&& pool.nonces.contains_key(l)
    &&& pool.nonces[l] == lane.nonce
    &&& forall|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n)
    &&& forall|i: int| 0 <= i < lane.txs.len() ==> pool.txs[TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce)]
        == pooled(lane.txs@[i])
}

spec fn lanes_match<T>(
    pool: Pool<T>,
    lanes: Map<NonceId, Lane<T>>,
) -> bool {
    &&& forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) <==> lanes.contains_key(l)
    &&& forall|l: NonceId| #[trigger] lanes.contains_key(l) ==> lane_matches(pool, l, lanes[l])
    &&& forall|l: NonceId, n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) ==> lanes.contains_key(l)
}

#[verifier::opaque]
spec fn ids_unique<T>(pool: Pool<T>) -> bool {
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id < pool.next_id
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
}

impl<T, S, AddressHasher, TxHasher> View for PoolCore<T, S, AddressHasher, TxHasher> {
    type V = Pool<T>;

    closed spec fn view(&self) -> Self::V {
        self.model@
    }
}

impl<
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> PoolCore<T, S, AddressHasher, TxHasher> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<NonceId>()
        &&& is_lawful_key::<Address>()
        &&& is_lawful_key::<B256>()
        &&& builds_valid_hashers::<S>()
        &&& hash_map_inv(&self.lanes)
        &&& lanes_match(self@, self.lanes@)
        &&& ids_unique(self@)
        &&& self.pending.wf(self.base_fee)
        &&& self.queued.wf(self.base_fee)
        &&& self.pending@ == part(self@, true)
        &&& self.queued@ == part(self@, false)
        &&& self.pending.ready() == ready(self@)
        &&& self.index.wf()
        &&& self.index@ == self@.txs
        &&& self.limits == self@.limits
        &&& self.base_fee == self@.base_fee
        &&& self.next_id == self@.next_id
        &&& self.next_id <= usize::MAX
    }
}

/// This is what the pool had under the key.
pub open spec fn is_removed<T>(
    before: Pool<T>,
    key: TxKey,
    removed: Option<Arc<PooledTx<T>>>,
) -> bool {
    match removed {
        Some(stored) => stored.tx.key == key && before.has(*stored),
        None => !before.txs.contains_key(key),
    }
}

spec fn same_other_lanes<T>(
    a: Pool<T>,
    b: Pool<T>,
    l: NonceId,
) -> bool {
    &&& same_outside(a.txs, b.txs, l)
    &&& forall|other: NonceId|
        #![trigger a.nonces.contains_key(other)]
        #![trigger b.nonces.contains_key(other)]
        other != l ==> (a.nonces.contains_key(other) <==> b.nonces.contains_key(other)) && (a.nonces.contains_key(
            other,
        ) ==> a.nonces[other] == b.nonces[other])
}

proof fn lemma_lanes_used<T>(pool: Pool<T>, lanes: Map<NonceId, Lane<T>>)
    requires
        lanes_match(pool, lanes),
    ensures
        forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) ==> exists|n: u64| #[trigger]
            pool.txs.contains_key(TxKey::Lane(l, n)),
{
    assert forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) implies exists|n: u64| #[trigger]
        pool.txs.contains_key(TxKey::Lane(l, n)) by {
        assert(lanes.contains_key(l));
        assert(has_nonce(lanes[l].txs@, lanes[l].txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(l, lanes[l].txs@[0].nonce)));
    }
}

proof fn lemma_no_gap<T>(pool: Pool<T>, l: NonceId, nonce: u64)
    requires
        pool.is_pending(TxKey::Lane(l, nonce)),
    ensures
        forall|n: u64| pool.nonces[l] <= n <= nonce ==> #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)),
{
    let key = TxKey::Lane(l, nonce);
    assert forall|n: u64| pool.nonces[l] <= n <= nonce implies #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) by {
        assert(pool.nonces[key->Lane_0] <= n <= key->Lane_1);
        assert(pool.txs.contains_key(TxKey::Lane(key->Lane_0, n)));
    }
}

proof fn lemma_is_pending<T>(pool: Pool<T>, l: NonceId, lane: Lane<T>)
    requires
        lane_matches(pool, l, lane),
    ensures
        forall|i: int| 0 <= i < lane.txs.len() ==> (pool.is_pending(TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce)) <==> i
            < lane.pending),
        has_range(part(pool, true), l, lane.txs@, 0, lane.pending as int),
        has_range(part(pool, false), l, lane.txs@, lane.pending as int, lane.txs.len() as int),
{
    reveal(holds);
    assert forall|i: int| 0 <= i < lane.txs.len() implies (pool.is_pending(
        TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce),
    ) <==> i < lane.pending) by {
        assert(is_reached(lane.txs@, lane.nonce, i) <==> i < lane.pending);
        if i < lane.pending {
            assert forall|n: u64| lane.nonce <= n <= lane.txs@[i].nonce implies #[trigger] pool.txs.contains_key(
                TxKey::Lane(l, n),
            ) by {
                assert(has_nonce(lane.txs@, n));
            }
        } else if pool.is_pending(TxKey::Lane(l, lane.txs@[i].nonce)) {
            lemma_no_gap(pool, l, lane.txs@[i].nonce);
            assert forall|n: u64| lane.nonce <= n <= lane.txs@[i].nonce implies #[trigger] has_nonce(lane.txs@, n) by {
                assert(pool.nonces[l] <= n);
                assert(pool.txs.contains_key(TxKey::Lane(l, n)));
            }
        }
    }
    assert forall|n: u64, pending: bool| #[trigger] part(pool, pending).contains_key(TxKey::Lane(l, n)) implies has_nonce(
        lane.txs@,
        n,
    ) by {
        assert(pool.txs.contains_key(TxKey::Lane(l, n)));
    }
    assert forall|i: int| 0 <= i < lane.txs.len() implies pool.txs.contains_key(
        TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce),
    ) by {
        assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
    }
}

/// The lane of an operation is dealt with, so the whole pool is.
proof fn lemma_settled<T>(
    before: Pool<T>,
    after: Pool<T>,
    lanes: Map<NonceId, Lane<T>>,
    l: NonceId,
    lane: Option<Lane<T>>,
    noted: Subpool<T, false>,
    pending: Map<TxKey, PooledTx<T>>,
    queued: Map<TxKey, PooledTx<T>>,
)
    requires
        lanes_match(before, lanes),
        same_other_lanes(before, after, l),
        pending == noted@,
        same_ready_outside(ready(before), noted.ready(), l),
        same_outside(part(before, true), pending, l),
        same_outside(part(before, false), queued, l),
        match lane {
            Some(lane) => {
                &&& is_noted(noted, l, lane.nonce)
                &&& lane_matches(after, l, lane)
                &&& has_range(pending, l, lane.txs@, 0, lane.pending as int)
                &&& has_range(queued, l, lane.txs@, lane.pending as int, lane.txs.len() as int)
            },
            None => {
                &&& forall|n: u64| !#[trigger] noted.ready().contains(TxKey::Lane(l, n))
                &&& !after.nonces.contains_key(l)
                &&& forall|n: u64| !#[trigger] after.txs.contains_key(TxKey::Lane(l, n))
                &&& forall|n: u64| !#[trigger] pending.contains_key(TxKey::Lane(l, n))
                &&& forall|n: u64| !#[trigger] queued.contains_key(TxKey::Lane(l, n))
            },
        },
    ensures
        lanes_match(
            after,
            match lane {
                Some(lane) => lanes.insert(l, lane),
                None => lanes.remove(l),
            },
        ),
        pending == part(after, true),
        queued == part(after, false),
        noted.ready() == ready(after),
{
    reveal(holds);
    let lanes_after = match lane {
        Some(lane) => lanes.insert(l, lane),
        None => lanes.remove(l),
    };
    assert forall|other: NonceId| #[trigger] lanes_after.contains_key(other) implies lane_matches(
        after,
        other,
        lanes_after[other],
    ) by {
        if other != l {
            assert(lanes.contains_key(other));
            assert(before.nonces.contains_key(other));
            let lane = lanes[other];
            assert forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(other, n)) <==> has_nonce(
                lane.txs@,
                n,
            ) by {
                assert(before.txs.contains_key(TxKey::Lane(other, n)) <==> has_nonce(lane.txs@, n));
            }
            assert forall|i: int| 0 <= i < lane.txs.len() implies after.txs[TxKey::Lane(
                other,
                (#[trigger] lane.txs@[i]).nonce,
            )] == pooled(lane.txs@[i]) by {
                assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
                assert(before.txs.contains_key(TxKey::Lane(other, lane.txs@[i].nonce)));
                assert(after.txs.contains_key(TxKey::Lane(other, lane.txs@[i].nonce)));
            }
        }
    }
    assert forall|l: NonceId| #[trigger] after.nonces.contains_key(l) <==> lanes_after.contains_key(l) by {
        assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
    }
    assert forall|other: NonceId, n: u64| #[trigger] after.txs.contains_key(
        TxKey::Lane(other, n),
    ) implies lanes_after.contains_key(other) by {
        if other != l {
            assert(before.txs.contains_key(TxKey::Lane(other, n)));
        }
    }
    assert forall|key: TxKey| !in_lane(key, l) && #[trigger] before.txs.contains_key(key) implies before.is_pending(key)
        == after.is_pending(key) by {
        if let TxKey::Lane(other, nonce) = key {
            assert(before.txs.contains_key(TxKey::Lane(other, nonce)));
            assert(lanes.contains_key(other));
            assert(before.nonces.contains_key(other));
            assert forall|n: u64| true implies (#[trigger] before.txs.contains_key(TxKey::Lane(other, n))
                <==> after.txs.contains_key(TxKey::Lane(other, n))) by {
                assert(!in_lane(TxKey::Lane(other, n), l));
            }
        }
    }
    if let Some(lane) = lane {
        lemma_is_pending(after, l, lane);
    }
    assert forall|which: bool, key: TxKey| #[trigger] part(after, which).contains_key(key) <==> (if which {
        pending
    } else {
        queued
    }).contains_key(key) by {
        if !in_lane(key, l) {
            assert(before.txs.contains_key(key) <==> after.txs.contains_key(key));
            assert(part(before, which).contains_key(key) <==> (if which { pending } else { queued }).contains_key(key));
        } else {
            let n = key->Lane_1;
            assert(key == TxKey::Lane(l, n));
            assert(pending.contains_key(TxKey::Lane(l, n)) || !pending.contains_key(TxKey::Lane(l, n)));
            assert(queued.contains_key(TxKey::Lane(l, n)) || !queued.contains_key(TxKey::Lane(l, n)));
            assert(after.txs.contains_key(TxKey::Lane(l, n)) || !after.txs.contains_key(TxKey::Lane(l, n)));
        }
    }
    assert forall|which: bool, key: TxKey| #[trigger] part(after, which).contains_key(key) implies part(after, which)[key]
        == (if which { pending } else { queued })[key] by {
        if !in_lane(key, l) {
            assert(after.txs.contains_key(key));
            assert(before.txs.contains_key(key));
            assert(part(before, which).contains_key(key));
            assert((if which { pending } else { queued }).contains_key(key));
        } else {
            let n = key->Lane_1;
            let lane = lane->0;
            let (start, end) = if which { (0, lane.pending as int) } else { (lane.pending as int, lane.txs.len() as int) };
            assert(part(after, which).contains_key(TxKey::Lane(l, n)));
            assert(has_nonce(lane.txs@, n));
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(after.txs[TxKey::Lane(l, lane.txs@[i].nonce)] == pooled(lane.txs@[i]));
        }
    }
    assert(pending =~= part(after, true));
    assert forall|key: TxKey| #[trigger] queued.contains_key(key) <==> part(after, false).contains_key(key) by {}
    assert forall|key: TxKey| #[trigger] queued.contains_key(key) implies queued[key] == part(after, false)[key] by {
        assert(part(after, false).contains_key(key));
    }
    assert(queued =~= part(after, false));
    assert forall|key: TxKey| #[trigger] noted.ready().contains(key) <==> ready(after).contains(key) by {
        if in_lane(key, l) {
            let n = key->Lane_1;
            assert(key == TxKey::Lane(l, n));
            assert(noted.ready().contains(TxKey::Lane(l, n)) || !noted.ready().contains(TxKey::Lane(l, n)));
            assert(part(after, true).contains_key(TxKey::Lane(l, n)) <==> pending.contains_key(TxKey::Lane(l, n)));
            assert(after.txs.contains_key(TxKey::Lane(l, n)) || !after.txs.contains_key(TxKey::Lane(l, n)));
        } else {
            assert(ready(before).contains(key) <==> noted.ready().contains(key));
            assert(before.txs.contains_key(key) <==> after.txs.contains_key(key));
            if let TxKey::Lane(other, n) = key {
                assert(before.txs.contains_key(TxKey::Lane(other, n)) ==> lanes.contains_key(other));
                assert(before.nonces.contains_key(other) <==> lanes.contains_key(other));
            }
        }
    }
    assert(noted.ready() =~= ready(after));
}

/// Of a lane, the transaction with its next nonce is noted as ready.
proof fn lemma_noted<T>(
    pool: Pool<T>,
    l: NonceId,
    lane: Lane<T>,
    pending: Subpool<T, false>,
)
    requires
        lane_matches(pool, l, lane),
        pending@ == part(pool, true),
        pending.ready() == ready(pool),
    ensures
        is_noted(pending, l, lane.nonce),
{
    assert forall|n: u64| #[trigger] pending.ready().contains(TxKey::Lane(l, n)) <==> n == lane.nonce
        && pending@.contains_key(TxKey::Lane(l, n)) by {
        assert(ready(pool).contains(TxKey::Lane(l, n)) <==> pool.txs.contains_key(TxKey::Lane(l, n)) && pool.nonces[l] == n);
    }
}

/// A transaction outside the lanes doesn't affect them.
proof fn lemma_lanes_kept<T>(
    before: Pool<T>,
    after: Pool<T>,
    lanes: Map<NonceId, Lane<T>>,
)
    requires
        lanes_match(before, lanes),
        after.nonces == before.nonces,
        forall|l: NonceId, n: u64|
            #![trigger before.txs.contains_key(TxKey::Lane(l, n))]
            #![trigger after.txs.contains_key(TxKey::Lane(l, n))]
            (before.txs.contains_key(TxKey::Lane(l, n)) <==> after.txs.contains_key(TxKey::Lane(l, n)))
                && (before.txs.contains_key(TxKey::Lane(l, n)) ==> before.txs[TxKey::Lane(l, n)]
                == after.txs[TxKey::Lane(l, n)]),
    ensures
        lanes_match(after, lanes),
        forall|key: TxKey|
            #![trigger before.is_pending(key)]
            #![trigger after.is_pending(key)]
            before.is_pending(key) == after.is_pending(key),
{
    assert forall|key: TxKey| true implies #[trigger] before.is_pending(key) == after.is_pending(key) by {
        if let TxKey::Lane(l, nonce) = key {
            assert forall|n: u64| true implies (#[trigger] before.txs.contains_key(TxKey::Lane(l, n))
                <==> after.txs.contains_key(TxKey::Lane(l, n))) by {}
            if before.is_pending(TxKey::Lane(l, nonce)) {
                lemma_no_gap(before, l, nonce);
                assert(after.is_pending(TxKey::Lane(l, nonce)));
            }
            if after.is_pending(TxKey::Lane(l, nonce)) {
                lemma_no_gap(after, l, nonce);
                assert(before.is_pending(TxKey::Lane(l, nonce)));
            }
        }
    }
    assert forall|l: NonceId| #[trigger] lanes.contains_key(l) implies lane_matches(after, l, lanes[l]) by {
        let lane = lanes[l];
        assert(lane_matches(before, l, lane));
        assert forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n) by {
            assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n));
        }
        assert forall|i: int| 0 <= i < lane.txs.len() implies after.txs[TxKey::Lane(
            l,
            (#[trigger] lane.txs@[i]).nonce,
        )] == pooled(lane.txs@[i]) by {
            assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
            assert(before.txs.contains_key(TxKey::Lane(l, lane.txs@[i].nonce)));
        }
    }
}

/// Taking out a transaction of a lane.
proof fn lemma_without<T>(
    pool: Pool<T>,
    lanes: Map<NonceId, Lane<T>>,
    l: NonceId,
    nonce: u64,
)
    requires
        lanes_match(pool, lanes),
        lanes.contains_key(l),
    ensures
        ({
            let after = pool.without(set![TxKey::Lane(l, nonce)]);
            &&& after.txs == pool.txs.remove(TxKey::Lane(l, nonce))
            &&& same_other_lanes(pool, after, l)
            &&& after.nonces.contains_key(l) <==> exists|n: u64| n != nonce && #[trigger] has_nonce(lanes[l].txs@, n)
            &&& after.nonces.contains_key(l) ==> after.nonces[l] == pool.nonces[l]
        }),
{
    let after = pool.without(set![TxKey::Lane(l, nonce)]);
    assert(after.txs =~= pool.txs.remove(TxKey::Lane(l, nonce)));
    let lane = lanes[l];
    assert(lane_matches(pool, l, lane));
    assert forall|other: NonceId| #[trigger] pool.nonces.contains_key(other) && other != l implies after.nonces.contains_key(
        other,
    ) by {
        let lane = lanes[other];
        assert(lane_matches(pool, other, lane));
        assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(other, lane.txs@[0].nonce)));
        assert(after.txs.contains_key(TxKey::Lane(other, lane.txs@[0].nonce)));
    }
    if after.nonces.contains_key(l) {
        let n = choose|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n));
        assert(pool.txs.contains_key(TxKey::Lane(l, n)));
        assert(has_nonce(lane.txs@, n));
    }
    if exists|n: u64| n != nonce && #[trigger] has_nonce(lane.txs@, n) {
        let n = choose|n: u64| n != nonce && #[trigger] has_nonce(lane.txs@, n);
        assert(pool.txs.contains_key(TxKey::Lane(l, n)));
        assert(after.txs.contains_key(TxKey::Lane(l, n)));
    }
}

/// Taking out a transaction that isn't there.
proof fn lemma_without_absent<T>(
    pool: Pool<T>,
    lanes: Map<NonceId, Lane<T>>,
    key: TxKey,
)
    requires
        lanes_match(pool, lanes),
        !pool.txs.contains_key(key),
    ensures
        pool.without(set![key]) == pool,
{
    let after = pool.without(set![key]);
    assert(after.txs =~= pool.txs);
    assert forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
        let lane = lanes[l];
        assert(lane_matches(pool, l, lane));
        assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
    }
    assert(after.nonces =~= pool.nonces);
}

proof fn lemma_parts_distinct<T>(pool: Pool<T>)
    requires
        ids_unique(pool),
    ensures
        ids_distinct(part(pool, true), part(pool, false)),
        ids_distinct(part(pool, false), part(pool, true)),
{
    reveal(ids_unique);
    reveal(ids_distinct);
}

proof fn lemma_taken<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    index: int,
)
    requires
        lane_matches(before, l, whole),
        lane.wf(),
        lane.nonce == whole.nonce,
        0 <= index < whole.txs.len(),
        lane.txs@ == whole.txs@.remove(index),
        after.txs == before.txs.remove(TxKey::Lane(l, whole.txs@[index].nonce)),
        after.nonces.contains_key(l) <==> exists|n: u64| n != whole.txs@[index].nonce && #[trigger] has_nonce(
            whole.txs@,
            n,
        ),
        after.nonces.contains_key(l) ==> after.nonces[l] == before.nonces[l],
    ensures
        lane.txs.len() > 0 ==> lane_matches(after, l, lane),
        lane.txs.len() == 0 ==> !after.nonces.contains_key(l) && forall|n: u64| !#[trigger] after.txs.contains_key(
            TxKey::Lane(l, n),
        ),
{
    lemma_lane_remove(whole, lane.txs@, index);
    assert forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n) by {
        assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n));
    }
    if lane.txs.len() > 0 {
        assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
    }
    if after.nonces.contains_key(l) {
        let n = choose|n: u64| n != whole.txs@[index].nonce && #[trigger] has_nonce(whole.txs@, n);
        assert(has_nonce(lane.txs@, n));
    }
    assert forall|i: int| 0 <= i < lane.txs.len() implies after.txs[TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce)]
        == pooled(lane.txs@[i]) by {
        assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
        assert(after.txs.contains_key(TxKey::Lane(l, lane.txs@[i].nonce)));
        let j = if i < index { i } else { i + 1 };
        assert(before.txs[TxKey::Lane(l, whole.txs@[j].nonce)] == pooled(whole.txs@[j]));
    }
}

proof fn lemma_lane_len<T>(pool: Pool<T>, l: NonceId, lane: Lane<T>)
    requires
        lane_matches(pool, l, lane),
    ensures
        pool.lane(l).len() == lane.txs.len(),
{
    let keys = lane.txs@.map_values(|entry: LaneTx<T>| TxKey::Lane(l, entry.nonce));
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < keys.len() && 0 <= j < keys.len() && i != j implies keys[i] != keys[j] by {
            if i < j {
                assert(lane.txs@[i].nonce < lane.txs@[j].nonce);
            } else {
                assert(lane.txs@[j].nonce < lane.txs@[i].nonce);
            }
        }
    }
    assert(keys.to_set() =~= pool.lane(l)) by {
        assert forall|key: TxKey| #[trigger] pool.lane(l).contains(key) implies keys.to_set().contains(key) by {
            let n = key->Lane_1;
            assert(pool.txs.contains_key(TxKey::Lane(l, n)));
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(keys[i] == key);
        }
        assert forall|key: TxKey| #[trigger] keys.to_set().contains(key) implies pool.lane(l).contains(key) by {
            let i = keys.index_of(key);
            assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
            assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[i].nonce)));
        }
    }
    keys.unique_seq_to_set();
}

impl<
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> PoolCore<T, S, AddressHasher, TxHasher> {
    pub fn new(limits: Limits) -> (pool: Self)
        requires
            is_lawful_key::<NonceId>(),
            is_lawful_key::<Address>(),
            is_lawful_order::<Address>(),
            is_lawful_key::<B256>(),
            builds_valid_hashers::<S>(),
            builds_valid_hashers::<AddressHasher>(),
            builds_valid_hashers::<TxHasher>(),
        ensures
            pool.wf(),
            pool@ == Pool::<T>::empty(limits),
    {
        let pool = PoolCore {
            lanes: HashMap::default(),
            pending: Subpool::new(),
            queued: Subpool::new(),
            index: Index::new(),
            base_fee: 0,
            next_id: 0,
            limits,
            model: Ghost(Pool::empty(limits)),
        };
        assert(ids_unique(pool@)) by {
            reveal(ids_unique);
        }
        assert(part(pool@, true) =~= Map::empty());
        assert(part(pool@, false) =~= Map::empty());
        assert(pool.pending.ready() =~= ready(pool@));
        pool
    }

    /// Takes a transaction out, which can leave later ones of its lane queued.
    pub fn remove(&mut self, hash: &B256) -> (removed: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match removed {
                Some(removed) => {
                    &&& removed.tx.hash == *hash && old(self)@.has(*removed)
                    &&& final(self)@ == old(self)@.without(set![removed.tx.key])
                },
                None => !old(self)@.has_hash(*hash) && final(self)@ == old(self)@,
            },
    {
        let key = self.index.get(hash)?.tx.key;
        self.take(key)
    }

    fn take(&mut self, key: TxKey) -> (removed: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![key]),
            is_removed(old(self)@, key, removed),
    {
        match key {
            TxKey::Lane(l, nonce) => self.remove_from_lane(l, nonce),
            TxKey::Expiring(id) => self.remove_expiring(id),
        }
    }

    fn remove_expiring(&mut self, slot: B256) -> (removed: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![TxKey::Expiring(slot)]),
            is_removed(old(self)@, TxKey::Expiring(slot), removed),
    {
        let ghost key = TxKey::Expiring(slot);
        let ghost before = self@;
        let ghost after = before.without(set![key]);
        proof {
            assert(before.txs.contains_key(TxKey::Expiring(slot)) <==> part(before, true).contains_key(key));
        }
        let Some(stored) = self.index.remove_expiring(&slot) else {
            proof {
                lemma_without_absent(before, self.lanes@, key);
            }
            return None;
        };
        self.pending.remove(&stored, self.base_fee);
        proof {
            assert(after.txs =~= before.txs.remove(key));
            assert forall|l: NonceId| #[trigger] before.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
                let lane = self.lanes@[l];
                assert(lane_matches(before, l, lane));
                assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
                assert(before.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
                assert(after.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
            }
            assert(after.nonces =~= before.nonces);
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true).remove(key));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before).remove(key));
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            self.model@ = after;
        }
        Some(stored)
    }

    fn remove_from_lane(&mut self, l: NonceId, nonce: u64) -> (removed: Option<Arc<PooledTx<T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![TxKey::Lane(l, nonce)]),
            is_removed(old(self)@, TxKey::Lane(l, nonce), removed),
    {
        let ghost key = TxKey::Lane(l, nonce);
        let ghost before = self@;
        let ghost after = before.without(set![key]);
        let ghost lanes = self.lanes@;
        assert(before.txs.contains_key(TxKey::Lane(l, nonce)) || !before.txs.contains_key(TxKey::Lane(l, nonce)));
        let Some(mut lane) = self.lanes.remove(&l) else {
            proof {
                lemma_without_absent(before, lanes, key);
                assert(self.lanes@ =~= lanes);
            }
            return None;
        };
        let ghost whole = lane;
        assert(lane_matches(before, l, whole));
        let (index, found) = lane.find(nonce);
        if !found {
            self.lanes.insert(l, lane);
            proof {
                lemma_without_absent(before, lanes, key);
                assert(self.lanes@ =~= lanes);
            }
            return None;
        }
        proof {
            lemma_is_pending(before, l, whole);
            lemma_noted(before, l, whole, self.pending);
            lemma_without(before, lanes, l, nonce);
            lemma_parts_distinct(before);
            assert(before.txs[TxKey::Lane(l, whole.txs@[index as int].nonce)] == pooled(whole.txs@[index as int]));
        }
        let gone = take(&mut self.pending, &mut self.queued, l, &mut lane, index, self.base_fee);
        self.index.remove(&gone.stored);
        proof {
            lemma_lane_remove(whole, lane.txs@, index as int);
            lemma_taken(before, after, l, whole, lane, index as int);
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            self.model@ = after;
            if lane.txs.len() == 0 {
                reveal(holds);
            }
            lemma_settled(
                before,
                after,
                lanes,
                l,
                if lane.txs.len() > 0 { Some(lane) } else { None },
                self.pending,
                self.pending@,
                self.queued@,
            );
        }
        if lane.txs.len() > 0 {
            self.lanes.insert(l, lane);
        }
        proof {
            assert(self.lanes@ =~= if lane.txs.len() > 0 { lanes.insert(l, lane) } else { lanes.remove(l) });
        }
        Some(gone.stored)
    }

    /// The next nonce that the transaction's lane has, if it can be admitted.
    fn check(&self, tx: &Tx<T>, Ghost(admitted): Ghost<Result<Pool<T>, Reject>>, state_nonce: u64) -> (nonce: Result<
        Option<u64>,
        Reject,
    >)
        requires
            self.wf(),
            admitted == self@.admit(*tx, state_nonce),
        ensures
            match nonce {
                Ok(nonce) => admitted is Ok && (tx.key matches TxKey::Lane(l, _) ==> nonce == self@.nonces.get(l)),
                Err(reject) => admitted == Err::<Pool<T>, _>(reject),
            },
    {
        if self.index.get(&tx.hash).is_some() {
            return Err(Reject::AlreadyImported);
        }
        let mut known = None;
        match tx.key {
            TxKey::Expiring(slot) => {
                if self.index.get_expiring(&slot).is_some() {
                    return Err(Reject::AlreadyImported);
                }
            },
            TxKey::Lane(l, nonce) => {
                if nonce < state_nonce {
                    return Err(Reject::StaleNonce);
                }
                assert(self@.txs.contains_key(TxKey::Lane(l, nonce)) ==> self.lanes@.contains_key(l));
                assert(self@.nonces.contains_key(l) <==> self.lanes@.contains_key(l));
                if let Some(lane) = self.lanes.get(&l) {
                    assert(lane_matches(self@, l, *lane));
                    known = Some(lane.nonce);
                    let (index, replaces) = lane.find(nonce);
                    assert(self@.txs.contains_key(TxKey::Lane(l, nonce)) <==> replaces);
                    if replaces {
                        let replaced = &lane.txs[index].stored.tx;
                        assert(self@.txs[TxKey::Lane(l, lane.txs@[index as int].nonce)] == pooled(
                            lane.txs@[index as int],
                        ));
                        if self.is_underpriced(tx, replaced) {
                            return Err(Reject::Underpriced);
                        }
                    }
                }
            },
        }
        if self.next_id >= usize::MAX as u64 {
            return Err(Reject::OutOfIds);
        }
        Ok(known)
    }

    fn is_underpriced(&self, tx: &Tx<T>, replaced: &Tx<T>) -> (underpriced: bool)
        requires
            self.wf(),
        ensures
            underpriced == self@.is_underpriced(*tx, *replaced),
    {
        tx.max_fee < self.bumped(replaced.max_fee) || lower(tx.max_fee, tx.max_priority_fee) < self.bumped(
            lower(replaced.max_fee, replaced.max_priority_fee),
        )
    }

    fn bumped(&self, fee: u128) -> (bumped: u128)
        requires
            self.wf(),
        ensures
            bumped == self@.bumped(fee),
    {
        let bump = self.limits.price_bump;
        proof {
            let exact = 100 + bump as int;
            let used = if exact > u128::MAX { u128::MAX as int } else { exact };
            if exact > u128::MAX && fee > 0 {
                assert(fee * exact > u128::MAX) by (nonlinear_arith) requires fee >= 1, exact > u128::MAX;
                assert(fee * used >= u128::MAX) by (nonlinear_arith) requires fee >= 1, used == u128::MAX;
            }
        }
        let raised = fee.saturating_mul(bump.saturating_add(100));
        raised / 100 + if raised % 100 == 0 { 0 } else { 1 }
    }

    /// Puts a transaction in its lane, in place of the one with its nonce.
    fn insert(&mut self, l: NonceId, nonce: u64, next: u64, stored: Arc<PooledTx<T>>) -> (added: Added<T>)
        requires
            old(self).wf(),
            stored.tx.key == TxKey::Lane(l, nonce),
            is_new(old(self)@, *stored),
            old(self)@.nonces.contains_key(l) ==> old(self)@.nonces[l] <= next,
        ensures
            final(self).wf(),
            final(self)@ == with_stored(old(self)@, stored, next),
            added.stored == stored,
            added.evicted@.len() == 0,
            added.pending == final(self)@.is_pending(TxKey::Lane(l, nonce)),
            is_removed(old(self)@, TxKey::Lane(l, nonce), added.replaced),
            lists(
                added.promoted@,
                final(self)@,
                l,
                |key: TxKey| key != TxKey::Lane(l, nonce) && is_promoted(old(self)@, final(self)@, key),
            ),
    {
        let ghost key = TxKey::Lane(l, nonce);
        let ghost id = stored.id;
        let ghost before = self@;
        let ghost after = with_stored(before, stored, next);
        let ghost lanes = self.lanes@;
        let mut lane = match self.lanes.remove(&l) {
            Some(lane) => lane,
            None => Lane { nonce: next, pending: 0, txs: Vec::new() },
        };
        let ghost whole = lane;
        proof {
            assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
            assert forall|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n) by {
                if !lanes.contains_key(l) {
                    assert(!before.txs.contains_key(TxKey::Lane(l, n)));
                }
            }
            if lanes.contains_key(l) {
                assert(lane_matches(before, l, whole));
                lemma_is_pending(before, l, whole);
                lemma_noted(before, l, whole, self.pending);
            } else {
                assert(is_split(self.pending@, self.queued@, l, whole)) by {
                    reveal(holds);
                }
            }
            lemma_parts_distinct(before);
            assert(is_unused(self.pending@, id) && is_unused(self.queued@, id)) by {
                reveal(ids_unique);
            }
        }
        let (index, replaces) = lane.find(nonce);
        let mut replaced = None;
        proof {
            lemma_ids_counted(before, stored.id);
            lemma_named_less(before.txs, key);
        }
        proof {
            assert(before.txs.contains_key(TxKey::Lane(l, nonce)) <==> replaces);
        }
        if replaces {
            proof {
                assert(before.txs[TxKey::Lane(l, whole.txs@[index as int].nonce)] == pooled(whole.txs@[index as int]));
            }
            let old = &lane.txs[index].stored;
            self.index.remove(old);
            replaced = Some(old.clone());
        } else {
            assert(before.txs.remove(key) =~= before.txs);
        }
        self.index.insert(&stored);
        assert(self.index@ =~= after.txs);
        let ghost placed = LaneTx { nonce, stored };
        let promoted = place(
            &mut self.pending,
            &mut self.queued,
            l,
            &mut lane,
            index,
            replaces,
            next,
            LaneTx { nonce, stored: stored.clone() },
            self.base_fee,
        );
        proof {
            lemma_placed(before, after, l, whole, lane, index as int, placed, replaces);
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            self.model@ = after;
            lemma_settled(before, after, lanes, l, Some(lane), self.pending, self.pending@, self.queued@);
            lemma_is_pending(after, l, lane);
            assert(lane.txs@[index as int].nonce == nonce);
            lemma_promoted(before, after, l, whole, lane, index as int, replaces, promoted@);
        }
        let pending = index < lane.pending;
        self.lanes.insert(l, lane);
        assert(self.lanes@ =~= lanes.insert(l, lane));
        Added { stored, pending, replaced, promoted, evicted: Vec::new() }
    }

    /// Changes the next nonce of a lane, which moves transactions but takes none out.
    fn set_next(&mut self, l: NonceId, nonce: u64)
        requires
            old(self).wf(),
            old(self)@.nonces.contains_key(l),
        ensures
            final(self).wf(),
            final(self)@ == (Pool { nonces: old(self)@.nonces.insert(l, nonce), ..old(self)@ }),
    {
        let ghost before = self@;
        let ghost after = Pool { nonces: before.nonces.insert(l, nonce), ..before };
        let ghost lanes = self.lanes@;
        assert(lanes.contains_key(l));
        let mut lane = self.lanes.remove(&l).unwrap();
        let ghost whole = lane;
        proof {
            assert(lane_matches(before, l, whole));
            lemma_is_pending(before, l, whole);
            lemma_noted(before, l, whole, self.pending);
            lemma_parts_distinct(before);
        }
        point(&mut self.pending, Ghost(l), &mut lane, nonce, self.base_fee);
        recount(&mut self.pending, &mut self.queued, l, &mut lane, false, self.base_fee);
        proof {
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            self.model@ = after;
            lemma_settled(before, after, lanes, l, Some(lane), self.pending, self.pending@, self.queued@);
        }
        self.lanes.insert(l, lane);
        assert(self.lanes@ =~= lanes.insert(l, lane));
    }

    /// Puts an expiring nonce transaction in a slot that has none.
    fn insert_expiring(&mut self, stored: Arc<PooledTx<T>>) -> (added: Added<T>)
        requires
            old(self).wf(),
            stored.tx.key is Expiring,
            is_new(old(self)@, *stored),
            !old(self)@.txs.contains_key(stored.tx.key),
        ensures
            final(self).wf(),
            final(self)@ == with_stored(old(self)@, stored, 0),
            added.stored == stored,
            added.pending && added.replaced is None && added.promoted@.len() == 0 && added.evicted@.len() == 0,
    {
        let ghost key = stored.tx.key;
        let ghost before = self@;
        let ghost after = with_stored(before, stored, 0);
        proof {
            lemma_ids_counted(before, stored.id);
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
        }
        self.index.insert(&stored);
        self.pending.insert(&stored, true, self.base_fee);
        proof {
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true).insert(key, *stored));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before).insert(key));
            self.model@ = after;
        }
        Added { stored, pending: true, replaced: None, promoted: Vec::new(), evicted: Vec::new() }
    }

    fn set_next_id(&mut self, next_id: u64)
        requires
            old(self).wf(),
            next_id <= usize::MAX,
            forall|key: TxKey| #[trigger] old(self)@.txs.contains_key(key) ==> old(self)@.txs[key].id < next_id,
        ensures
            final(self).wf(),
            final(self)@ == (Pool { next_id, ..old(self)@ }),
    {
        let ghost before = self@;
        let ghost after = Pool { next_id, ..before };
        proof {
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before));
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
        }
        self.next_id = next_id;
        self.model = Ghost(after);
    }

    /// Adds a transaction that passed the check, and its lane's next nonce from there.
    fn admit(&mut self, tx: Tx<T>, state_nonce: u64, known: Option<u64>) -> (added: Added<T>)
        requires
            old(self).wf(),
            old(self)@.admit(tx, state_nonce) is Ok,
            tx.key matches TxKey::Lane(l, _) ==> known == old(self)@.nonces.get(l),
        ensures
            final(self).wf(),
            old(self)@.admit(tx, state_nonce) == Ok::<_, Reject>(final(self)@),
            *added.stored == (PooledTx { tx, id: old(self)@.next_id }),
            added.pending == final(self)@.is_pending(tx.key),
            is_removed(old(self)@, tx.key, added.replaced),
            added.evicted@.len() == 0,
            match tx.key {
                TxKey::Lane(lane, _) => lists(
                    added.promoted@,
                    final(self)@,
                    lane,
                    |key: TxKey| key != tx.key && is_promoted(old(self)@, final(self)@, key),
                ),
                TxKey::Expiring(_) => added.promoted@.len() == 0,
            },
    {
        let ghost before = self@;
        let ghost admitted = before.admit(tx, state_nonce)->Ok_0;
        let ghost key = tx.key;
        let id = self.next_id;
        proof {
            reveal(ids_unique);
        }
        self.set_next_id(id + 1);
        let ghost mid = self@;
        let key = tx.key;
        let stored = Arc::new(PooledTx { tx, id });
        proof {
            assert(is_new(mid, *stored));
            assert(ids_unique(mid));
        }
        match key {
            TxKey::Expiring(_) => {
                let added = self.insert_expiring(stored);
                assert(self@ == admitted);
                added
            },
            TxKey::Lane(lane, nonce) => {
                let next = match known {
                    Some(known) if known > state_nonce => known,
                    _ => state_nonce,
                };
                let mut added = self.insert(lane, nonce, next, stored);
                let ghost inserted = self@;
                if nonce < next {
                    self.set_next(lane, state_nonce);
                    added.pending = self.is_lane_tx_pending(lane, nonce);
                    proof {
                        assert(added.pending == self@.is_pending(key)) by {
                            assert(self@.txs.contains_key(key));
                        }
                        assert(before.txs.contains_key(TxKey::Lane(lane, nonce)) || !before.txs.contains_key(TxKey::Lane(lane, nonce)));
                        assert forall|n: u64| n != nonce implies !(#[trigger] is_promoted(mid, inserted, TxKey::Lane(lane, n)))
                            && !is_promoted(mid, self@, TxKey::Lane(lane, n)) by {
                            assert(mid.txs.contains_key(TxKey::Lane(lane, n)) ==> mid.nonces.contains_key(lane)) by {
                                assert(old(self)@.txs.contains_key(TxKey::Lane(lane, n)) ==> old(self).lanes@.contains_key(lane));
                                assert(old(self)@.nonces.contains_key(lane) <==> old(self).lanes@.contains_key(lane));
                            }
                            assert(inserted.txs.dom() =~= mid.txs.dom().insert(key));
                            lemma_lowered(mid, inserted, self@, lane, nonce, n);
                        }
                    }
                }
                proof {
                    assert(self@.nonces =~= admitted.nonces);
                    assert(self@ == admitted);
                    lemma_same_pending(before, mid);
                    assert forall|n: u64| true implies #[trigger] is_promoted(mid, self@, TxKey::Lane(lane, n))
                        == is_promoted(before, self@, TxKey::Lane(lane, n)) by {}
                }
                added
            },
        }
    }

    /// Adds a transaction, or replaces the one with its lane and nonce.
    pub fn add(&mut self, tx: Tx<T>, state_nonce: u64) -> (result: Result<Added<T>, Reject>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self)@.add(tx, state_nonce) == match result {
                Ok(_) => Ok(final(self)@),
                Err(reject) => Err(reject),
            },
            result is Err ==> final(self)@ == old(self)@,
            result matches Ok(added) ==> {
                let admitted = old(self)@.admit(tx, state_nonce)->Ok_0;
                &&& final(self)@.has(*added.stored) && added.stored.tx.key == tx.key
                &&& added.pending == admitted.is_pending(tx.key)
                &&& is_removed(old(self)@, tx.key, added.replaced)
                &&& match tx.key {
                    TxKey::Lane(lane, _) => lists(
                        added.promoted@,
                        admitted,
                        lane,
                        |key: TxKey| key != tx.key && is_promoted(old(self)@, admitted, key),
                    ),
                    TxKey::Expiring(_) => added.promoted@.len() == 0,
                }
                &&& lists_removed(added.evicted@, admitted, final(self)@)
            },
    {
        let known = self.check(&tx, Ghost(self@.admit(tx, state_nonce)), state_nonce)?;
        let mut added = self.admit(tx, state_nonce, known);
        let ghost admitted = self@;
        let mut evicted = Evicted { txs: Vec::new(), nonces: Vec::new() };
        assert(is_gone(evicted.txs@, admitted, self@));
        if let Err(reject) = self.trim(&added.stored, &mut evicted, Ghost(admitted)) {
            self.undo(added, known, evicted, Ghost(*old(self)), Ghost(admitted));
            return Err(reject);
        }
        added.evicted = evicted.txs;
        Ok(added)
    }

    /// Puts the pool back to what it was before the transaction was admitted.
    fn undo(
        &mut self,
        added: Added<T>,
        known: Option<u64>,
        evicted: Evicted<T>,
        Ghost(old_self): Ghost<Self>,
        Ghost(admitted): Ghost<Pool<T>>,
    )
        requires
            old(self).wf(),
            old_self.wf(),
            is_admitted(old_self@, admitted, *added.stored),
            is_trimmed(admitted, old(self)@, evicted),
            old(self)@.has(*added.stored),
            is_removed(old_self@, added.stored.tx.key, added.replaced),
            added.stored.id == old_self@.next_id,
            added.stored.tx.key matches TxKey::Lane(l, _) ==> known == old_self@.nonces.get(l),
        ensures
            final(self).wf(),
            final(self)@ == old_self@,
    {
        let ghost before = old_self@;
        let ghost key = added.stored.tx.key;
        // What to go back to, but with the lane's new nonce.
        let ghost goal = Pool {
            nonces: match key {
                TxKey::Lane(l, _) if before.nonces.contains_key(l) => before.nonces.insert(l, admitted.nonces[l]),
                _ => before.nonces,
            },
            next_id: admitted.next_id,
            ..before
        };
        let mut evicted = evicted;
        let mut next = 0;
        let ghost trimmed = self@;
        proof {
            old_self.is_consistent();
            lemma_lanes_used(before, old_self.lanes@);
            assert(trimmed.txs.contains_key(key));
            assert(before.txs.contains_key(key) || !before.txs.contains_key(key));
        }
        if let TxKey::Lane(l, _) = added.stored.tx.key {
            assert(self@.nonces.contains_key(l)) by {
                self.is_consistent();
                assert(self@.txs.contains_key(TxKey::Lane(l, key->Lane_1)));
            }
            next = self.next_nonce(&l).unwrap();
        }
        self.take(added.stored.tx.key);
        let ghost listed = evicted.txs@;
        if let Some(replaced) = added.replaced {
            evicted.txs.push(replaced);
            evicted.nonces.push(next);
        }
        proof {
            lemma_undo_start(before, admitted, trimmed, self@, goal, key, listed, evicted, added.replaced);
        }
        proof {
            reveal(ids_unique);
        }
        loop
            invariant
                self.wf(),
                is_partial(goal, self@, evicted),
                is_consistent(goal),
                ids_unique(goal),
            ensures
                evicted.txs@.len() == 0,
                self.wf(),
                is_partial(goal, self@, evicted),
            decreases evicted.txs@.len(),
        {
            let ghost now = self@;
            let ghost missing = evicted.txs@;
            let ghost nonces = evicted.nonces@;
            let Some(stored) = evicted.txs.pop() else {
                break ;
            };
            let nonce = evicted.nonces.pop().unwrap();
            let key = stored.tx.key;
            proof {
                assert(missing =~= evicted.txs@.push(stored));
                assert(nonces =~= evicted.nonces@.push(nonce));
                assert(missing[missing.len() - 1] == stored);
                assert(keys_of(missing)[missing.len() - 1] == key);
                assert(keys_of(missing).contains(key));
                assert(goal.has(*stored) && !now.txs.contains_key(key));
                assert(knows_nonce(goal, key, nonce));
                assert forall|other: TxKey| #[trigger] now.txs.contains_key(other) implies now.txs[other].id != stored.id
                    && now.txs[other].tx.hash != stored.tx.hash by {
                    assert(goal.txs.contains_key(other) && goal.txs.contains_key(key));
                }
                assert(stored.id < now.next_id) by {
                    reveal(ids_unique);
                }
                assert forall|i: int| 0 <= i < evicted.txs.len() implies knows_nonce(
                    goal,
                    (#[trigger] evicted.txs@[i]).tx.key,
                    evicted.nonces@[i],
                ) by {
                    assert(missing[i] == evicted.txs@[i]);
                }
            }
            match key {
                TxKey::Lane(l, n) => {
                    self.insert(l, n, nonce, stored);
                },
                TxKey::Expiring(_) => {
                    self.insert_expiring(stored);
                },
            }
            proof {
                lemma_put_back(goal, now, self@, evicted, stored, nonce);
            }
        }
        proof {
            lemma_put_back_all(goal, self@, evicted.txs@);
            self.is_consistent();
            assert forall|l: NonceId| #[trigger] before.nonces.contains_key(l) implies self@.nonces.contains_key(l) by {
                let n = choose|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n));
                assert(self@.txs.contains_key(TxKey::Lane(l, n)));
            }
            assert forall|l: NonceId| #[trigger] self@.nonces.contains_key(l) implies before.nonces.contains_key(l)
                && self@.nonces[l] == goal.nonces[l] by {
                assert(goal.nonces.contains_key(l));
            }
        }
        if let TxKey::Lane(l, _) = added.stored.tx.key {
            if let Some(known) = known {
                if known != next {
                    self.set_next(l, known);
                }
            }
        }
        proof {
            assert(self@.nonces =~= before.nonces);
            reveal(ids_unique);
        }
        self.set_next_id(added.stored.id);
        assert(self@ == before);
    }

    /// Evicts until the limits hold, unless that would evict the new transaction.
    fn trim(&mut self, new: &Arc<PooledTx<T>>, evicted: &mut Evicted<T>, Ghost(start): Ghost<Pool<T>>) -> (fits: Result<
        (),
        Reject,
    >)
        requires
            old(self).wf(),
            old(self)@.has(**new),
            new.id + 1 == old(self)@.next_id,
            is_trimmed(start, old(self)@, *old(evicted)),
        ensures
            final(self).wf(),
            final(self)@.has(**new),
            is_trimmed(start, final(self)@, *final(evicted)),
            old(self)@.trim(new.tx) == match fits {
                Ok(_) => Ok(final(self)@),
                Err(reject) => Err(reject),
            },
    {
        if let TxKey::Lane(l, _) = &new.tx.key {
            if self.lane_len(l) > self.limits.max_txs_per_lane {
                let Some(surplus) = self.lane_surplus(l, new) else {
                    return Err(Reject::LaneFull);
                };
                self.evict(surplus, evicted, Ghost(start));
            }
        }
        let ghost pool = self@;
        assert(old(self)@.trim_lane(new.tx) == Ok::<_, Reject>(pool));
        assert(pool.trim_authorities(new.tx, 0) == Ok::<_, Reject>(pool));
        for i in 0..4usize
            invariant
                self.wf(),
                self@.has(**new),
                new.id + 1 == self@.next_id,
                self@.limits == pool.limits,
                is_trimmed(start, self@, *evicted),
                old(self)@.trim_lane(new.tx) == Ok::<_, Reject>(pool),
                pool.trim_authorities(new.tx, i as nat) == Ok::<_, Reject>(self@),
        {
            if let Some(authority) = new.tx.authorities[i] {
                let ghost now = self@;
                if self.named_by(&authority) > self.limits.max_txs_per_authority {
                    proof {
                        assert(new.tx.authorities@[i as int] == Some(authority));
                        assert(names(new.tx, authority));
                    }
                    let Some(surplus) = self.authority_surplus(&authority, new) else {
                        proof {
                            assert(pool.trim_authorities(new.tx, (i + 1) as nat) == Err::<Pool<T>, _>(
                                Reject::AuthorityFull(authority),
                            ));
                            lemma_trim_fails(pool, &new.tx, (i + 1) as nat);
                        }
                        return Err(Reject::AuthorityFull(authority));
                    };
                    self.evict(surplus, evicted, Ghost(start));
                }
            }
        }
        if self.discard(Some(new), evicted, Ghost(start)) { Ok(()) } else { Err(Reject::PoolFull) }
    }

    /// The lane's transaction to evict, or None if it is the new one.
    fn lane_surplus(&self, l: &NonceId, new: &PooledTx<T>) -> (surplus: Option<TxKey>)
        requires
            self.wf(),
            self@.has(*new),
            new.id + 1 == self@.next_id,
            new.tx.key matches TxKey::Lane(lane, _) && lane == *l,
        ensures
            match surplus {
                Some(key) => key != new.tx.key && self@.txs.contains_key(key) && key == self@.surplus(
                    self@.lane(*l),
                    new.tx.key,
                ),
                None => self@.surplus(self@.lane(*l), new.tx.key) == new.tx.key,
            },
    {
        let ghost counted = self@.lane(*l);
        assert(counted.contains(new.tx.key));
        if !self.is_pending(&new.tx.key) {
            proof {
                self.lemma_newest(counted, *new);
            }
            return None;
        }
        if let Some(key) = self.newest_in_lane(l, Ghost(new.tx.key->Lane_1)) {
            proof {
                self.lemma_surplus(counted, new.tx.key, key);
            }
            return Some(key);
        }
        let last = self.last_pending(&new.tx.key);
        proof {
            assert(counted.contains(last.tx.key)) by {
                lemma_last_pending(self@, new.tx.key);
            }
            self.lemma_last_surplus(counted, *new, *last);
        }
        if last.id == new.id { None } else { Some(last.tx.key) }
    }

    /// The queued transaction of the lane that was submitted last.
    fn newest_in_lane(&self, l: &NonceId, Ghost(nonce): Ghost<u64>) -> (newest: Option<TxKey>)
        requires
            self.wf(),
            self@.txs.contains_key(TxKey::Lane(*l, nonce)),
        ensures
            is_newest(self@, self@.lane(*l), newest),
    {
        let ghost queued = self@.lane(*l).intersect(self@.subpool(false));
        let lane = self.lanes.get(l).unwrap();
        proof {
            assert(lane_matches(self@, *l, *lane));
            lemma_is_pending(self@, *l, *lane);
            assert(has_nonce(lane.txs@, nonce));
            assert forall|i: int| 0 <= i < lane.txs.len() implies self@.txs.contains_key(
                TxKey::Lane(*l, (#[trigger] lane.txs@[i]).nonce),
            ) by {
                assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
            }
        }
        if lane.pending == lane.txs.len() {
            assert forall|key: TxKey| !#[trigger] queued.contains(key) by {
                if queued.contains(key) {
                    assert(key == TxKey::Lane(*l, key->Lane_1));
                    assert(self@.txs.contains_key(TxKey::Lane(*l, key->Lane_1)));
                    assert(has_nonce(lane.txs@, key->Lane_1));
                }
            }
            assert(queued =~= Set::empty());
            return None;
        }
        let mut newest = lane.pending;
        for i in lane.pending..lane.txs.len()
            invariant
                lane.pending <= newest < lane.txs.len(),
                forall|j: int| lane.pending <= j < i ==> (#[trigger] lane.txs@[j]).stored.id <= lane.txs@[newest as int].stored.id,
        {
            if lane.txs[i].stored.id > lane.txs[newest].stored.id {
                newest = i;
            }
        }
        let key = TxKey::Lane(*l, lane.txs[newest].nonce);
        proof {
            assert(self@.txs[key] == pooled(lane.txs@[newest as int]));
            assert forall|other: TxKey| #[trigger] queued.contains(other) implies self@.txs[other].id <= self@.txs[key].id by {
                let n = other->Lane_1;
                assert(self@.txs.contains_key(TxKey::Lane(*l, n)));
                assert(has_nonce(lane.txs@, n));
                let j = choose|j: int| 0 <= j < lane.txs.len() && (#[trigger] lane.txs@[j]).nonce == n;
                assert(self@.txs[TxKey::Lane(*l, lane.txs@[j].nonce)] == pooled(lane.txs@[j]));
            }
            assert(queued.contains(key));
        }
        Some(key)
    }

    /// The transaction of this authority to evict, or None if it is the new one.
    fn authority_surplus(&self, authority: &Address, new: &PooledTx<T>) -> (surplus: Option<TxKey>)
        requires
            self.wf(),
            self@.has(*new),
            new.id + 1 == self@.next_id,
            names(new.tx, *authority),
        ensures
            match surplus {
                Some(key) => key != new.tx.key && self@.txs.contains_key(key) && key == self@.surplus(
                    self@.named_by(*authority),
                    new.tx.key,
                ),
                None => self@.surplus(self@.named_by(*authority), new.tx.key) == new.tx.key,
            },
    {
        let ghost counted = self@.named_by(*authority);
        if !self.is_pending(&new.tx.key) {
            proof {
                self.lemma_newest(counted, *new);
            }
            return None;
        }
        if let Some(key) = self.newest_naming(authority) {
            proof {
                self.lemma_surplus(counted, new.tx.key, key);
            }
            return Some(key);
        }
        let last = self.last_naming(authority, &new.tx.key);
        proof {
            assert(counted.contains(new.tx.key));
            self.lemma_last_surplus(counted, *new, *last.0);
        }
        if last.1 && last.0.id != new.id { Some(last.0.tx.key) } else { None }
    }

    /// The last pending transaction of the lane, and if it names the authority.
    fn last_naming(&self, authority: &Address, key: &TxKey) -> (last: (&Arc<PooledTx<T>>, bool))
        requires
            self.wf(),
            self@.subpool(true).contains(*key),
        ensures
            self@.has(**last.0),
            last.0.tx.key == self@.last_pending(*key),
            last.1 == self@.named_by(*authority).contains(last.0.tx.key),
    {
        let last = self.last_pending(key);
        assert(last.tx.authorities@.subrange(0, 4) =~= last.tx.authorities@);
        (last, is_listed(&last.tx.authorities, 4, *authority))
    }

    /// The queued transaction naming the authority that was submitted last.
    fn newest_naming(&self, authority: &Address) -> (newest: Option<TxKey>)
        requires
            self.wf(),
        ensures
            is_newest(self@, self@.named_by(*authority), newest),
    {
        let ghost queued = self@.named_by(*authority).intersect(self@.subpool(false));
        let newest = self.queued.newest(authority, Ghost(self.base_fee));
        proof {
            assert forall|key: TxKey| #[trigger] queued.contains(key) implies part(self@, false).contains_key(key)
                && part(self@, false)[key] == self@.txs[key] by {}
            if let Some(key) = newest {
                assert(part(self@, false).contains_key(key));
                assert(queued.contains(key));
                assert(self@.txs.contains_key(key));
                assert forall|other: TxKey| #[trigger] queued.contains(other) implies self@.txs[other].id
                    <= self@.txs[key].id by {
                    assert(part(self@, false).contains_key(other));
                }
            } else {
                assert forall|key: TxKey| !#[trigger] queued.contains(key) by {
                    if queued.contains(key) {
                        assert(part(self@, false).contains_key(key));
                    }
                }
                assert(queued =~= Set::empty());
            }
        }
        newest
    }

    /// A new transaction that is queued is itself the newest queued one.
    proof fn lemma_newest(self, counted: Set<TxKey>, new: PooledTx<T>)
        requires
            self.wf(),
            self@.has(new),
            new.id + 1 == self@.next_id,
            !self@.is_pending(new.tx.key),
            counted.contains(new.tx.key),
            counted.subset_of(self@.txs.dom()),
        ensures
            self@.surplus(counted, new.tx.key) == new.tx.key,
    {
        reveal(ids_unique);
        let queued = counted.intersect(self@.subpool(false));
        assert(self@.txs.contains_key(new.tx.key));
        assert(queued.contains(new.tx.key));
        assert forall|other: TxKey| #[trigger] queued.contains(other) implies self@.txs[other].id <= new.id by {
            assert(self@.txs.contains_key(other));
        }
        self.lemma_surplus(counted, new.tx.key, new.tx.key);
    }

    /// With none queued, it is the last pending one of the lane if that one counts.
    proof fn lemma_last_surplus(self, counted: Set<TxKey>, new: PooledTx<T>, last: Arc<PooledTx<T>>)
        requires
            self.wf(),
            is_newest(self@, counted, None),
            self@.has(new),
            self@.has(*last),
            last.tx.key == self@.last_pending(new.tx.key),
        ensures
            self@.surplus(counted, new.tx.key) == if counted.contains(last.tx.key) { last.tx.key } else { new.tx.key },
            last.id == new.id <==> last.tx.key == new.tx.key,
    {
        reveal(ids_unique);
    }

    proof fn lemma_surplus(self, counted: Set<TxKey>, new: TxKey, newest: TxKey)
        requires
            self.wf(),
            counted.subset_of(self@.txs.dom()),
            is_newest(self@, counted, Some(newest)),
        ensures
            self@.surplus(counted, new) == newest,
    {
        reveal(ids_unique);
        let queued = counted.intersect(self@.subpool(false));
        assert(queued.len() > 0);
        let chosen = self@.surplus(counted, new);
        assert(queued.contains(chosen) && self@.txs[newest].id <= self@.txs[chosen].id);
        assert(self@.txs.contains_key(chosen) && self@.txs.contains_key(newest));
    }

    /// Takes the transaction out and notes what it takes to put it back.
    fn evict(&mut self, key: TxKey, evicted: &mut Evicted<T>, Ghost(start): Ghost<Pool<T>>)
        requires
            old(self).wf(),
            old(self)@.txs.contains_key(key),
            is_trimmed(start, old(self)@, *old(evicted)),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![key]),
            final(self)@.txs == old(self)@.txs.remove(key),
            is_trimmed(start, final(self)@, *final(evicted)),
    {
        let ghost before = self@;
        let ghost listed = evicted.txs@;
        let ghost nonces = evicted.nonces@;
        let nonce = match &key {
            TxKey::Lane(l, n) => {
                assert(self@.txs.contains_key(TxKey::Lane(*l, *n)));
                assert(self@.nonces.contains_key(*l) <==> self.lanes@.contains_key(*l));
                self.next_nonce(l).unwrap()
            },
            TxKey::Expiring(_) => 0,
        };
        let gone = self.take(key).unwrap();
        evicted.txs.push(gone);
        evicted.nonces.push(nonce);
        proof {
            assert(self@.txs =~= before.txs.remove(key));
            lemma_gone_push(start, before, self@, listed, gone);
            assert(knows_nonce(start, key, nonce)) by {
                if let TxKey::Lane(l, _) = key {
                    assert(before.nonces.contains_key(l));
                }
            }
            assert forall|i: int| 0 <= i < evicted.txs.len() implies knows_nonce(
                start,
                (#[trigger] evicted.txs@[i]).tx.key,
                evicted.nonces@[i],
            ) by {
                if i < listed.len() {
                    assert(evicted.txs@[i] == listed[i]);
                    assert(evicted.nonces@[i] == nonces[i]);
                }
            }
        }
    }

    /// Follows the chain: drops what is executed or outdated and moves what that connects or
    /// strands. What the result lists is only proved if no NonceId is given twice.
    pub fn update(&mut self, nonces: Vec<(NonceId, u64)>) -> (updated: Updated<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.update(nonces@),
            are_distinct(nonces@) ==> {
                let moved = old(self)@.set_nonces(nonces@);
                &&& lists_removed(updated.mined@, old(self)@, moved)
                &&& lists_promoted(updated.promoted@, old(self)@, moved)
                &&& lists_removed(updated.evicted@, moved, final(self)@)
            },
    {
        let mut mined = Vec::new();
        let mut promoted = Vec::new();
        let ghost start = self@;
        let ghost distinct = are_distinct(nonces@);
        let mut i = 0;
        proof {
            assert(nonces@.take(0) =~= Seq::empty());
        }
        while i < nonces.len()
            invariant
                self.wf(),
                i <= nonces.len(),
                distinct == are_distinct(nonces@),
                self@ == start.set_nonces(nonces@.take(i as int)),
                distinct ==> is_gone(mined@, start, self@),
                distinct ==> lists_promoted(promoted@, start, self@),
                distinct ==> forall|key: TxKey| (forall|j: int| 0 <= j < i ==> (#[trigger] nonces@[j]).0 != nonce_id_of(key))
                    ==> #[trigger] is_same_at(start, self@, key),
            decreases nonces.len() - i,
        {
            let (id, nonce) = nonces[i];
            let ghost before = self@;
            let ghost mined_before = mined@;
            let ghost promoted_before = promoted@;
            self.set_nonce(id, nonce, &mut mined, &mut promoted);
            proof {
                assert(nonces@.take(i + 1).drop_last() =~= nonces@.take(i as int));
                assert(nonces@.take(i + 1).last() == (id, nonce));
                if distinct {
                    assert forall|key: TxKey| nonce_id_of(key) == id implies #[trigger] is_same_at(start, before, key) by {
                        assert forall|j: int| 0 <= j < i implies (#[trigger] nonces@[j]).0 != nonce_id_of(key) by {
                            assert(nonces@[i as int].0 == id);
                        }
                    }
                    lemma_step(start, before, self@, id, mined_before, mined@, promoted_before, promoted@);
                    assert forall|key: TxKey| (forall|j: int| 0 <= j < i + 1 ==> (#[trigger] nonces@[j]).0 != nonce_id_of(key))
                    implies #[trigger] is_same_at(start, self@, key) by {
                        assert(nonces@[i as int].0 != nonce_id_of(key));
                        assert(is_same_at(start, before, key));
                        assert(is_same_at(before, self@, key));
                    }
                }
            }
            i = i + 1;
        }
        proof {
            assert(nonces@.take(nonces.len() as int) =~= nonces@);
        }
        let mut evicted = Evicted { txs: Vec::new(), nonces: Vec::new() };
        self.discard(None, &mut evicted, Ghost(self@));
        Updated { mined, promoted, evicted: evicted.txs }
    }

    /// Adds what it takes out to mined, and what becomes pending to promoted.
    fn set_nonce(
        &mut self,
        id: NonceId,
        nonce: u64,
        mined: &mut Vec<Arc<PooledTx<T>>>,
        promoted: &mut Vec<Arc<PooledTx<T>>>,
    )
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_nonce(id, nonce),
            is_extended(old(mined)@, final(mined)@, |more: Seq<Arc<PooledTx<T>>>| is_gone(more, old(self)@, final(self)@)),
            is_extended(old(promoted)@, final(promoted)@, |more: Seq<Arc<PooledTx<T>>>| lists_promoted(more, old(self)@, final(self)@)),
            forall|key: TxKey| nonce_id_of(key) != id ==> #[trigger] is_same_at(old(self)@, final(self)@, key),
    {
        let ghost before = self@;
        let ghost mut gone = Seq::<Arc<PooledTx<T>>>::empty();
        if let NonceId::Slot(slot) = id {
            if nonce > 0 {
                if let Some(stored) = self.remove_expiring(slot) {
                    proof {
                        gone = seq![stored];
                    }
                    mined.push(stored);
                }
            }
        }
        let ghost mid = self@;
        let ghost lanes = self.lanes@;
        let mut update = self.set_lane_nonce(id, nonce);
        proof {
            lemma_lanes_used(before, old(self).lanes@);
            lemma_lanes_used(mid, lanes);
            lemma_set_nonce(before, mid, self@, id, nonce, gone, update.mined@, update.promoted@);
            assert(old(mined)@ + (gone + update.mined@) =~= mined@ + update.mined@);
        }
        let ghost gone = gone + update.mined@;
        let ghost connected = update.promoted@;
        mined.append(&mut update.mined);
        promoted.append(&mut update.promoted);
        proof {
            assert(mined@.take(old(mined)@.len() as int) =~= old(mined)@);
            assert(mined@.skip(old(mined)@.len() as int) =~= gone);
            assert(promoted@.take(old(promoted)@.len() as int) =~= old(promoted)@);
            assert(promoted@.skip(old(promoted)@.len() as int) =~= connected);
        }
    }

    /// The lane's nonce on chain changed: drops what it passed, and moves what it connects or
    /// strands.
    fn set_lane_nonce(&mut self, l: NonceId, nonce: u64) -> (update: NonceUpdate<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == set_lane_nonce(old(self)@, l, nonce),
            lists(update.mined@, old(self)@, l, |key: TxKey| old(self)@.txs.contains_key(key) && key->Lane_1 < nonce),
            lists(update.promoted@, final(self)@, l, |key: TxKey| is_promoted(old(self)@, final(self)@, key)),
    {
        let ghost before = self@;
        let ghost after = set_lane_nonce(before, l, nonce);
        let ghost lanes = self.lanes@;
        assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
        let Some(mut lane) = self.lanes.remove(&l) else {
            assert(self.lanes@ =~= lanes);
            assert forall|n: u64| !#[trigger] before.txs.contains_key(TxKey::Lane(l, n)) by {}
            proof {
                lemma_lanes_used(before, lanes);
                assert forall|key: TxKey| #[trigger] before.txs.contains_key(key) implies !in_lane(key, l) by {
                    if in_lane(key, l) {
                        assert(before.txs.contains_key(TxKey::Lane(l, key->Lane_1)));
                    }
                }
                assert(after.txs =~= before.txs);
                assert(after.nonces =~= before.nonces);
            }
            return NonceUpdate { mined: Vec::new(), promoted: Vec::new() };
        };
        let ghost whole = lane;
        proof {
            assert(lane_matches(before, l, whole));
            lemma_is_pending(before, l, whole);
            lemma_noted(before, l, whole, self.pending);
            lemma_parts_distinct(before);
            assert(has_range(before.txs, l, whole.txs@, 0, whole.txs.len() as int)) by {
                reveal(holds);
                assert forall|i: int| 0 <= i < whole.txs.len() implies before.txs.contains_key(
                    TxKey::Lane(l, (#[trigger] whole.txs@[i]).nonce),
                ) by {
                    assert(has_nonce(whole.txs@, whole.txs@[i].nonce));
                }
            }
        }
        let mined = mine(
            &mut self.pending,
            &mut self.queued,
            &mut self.index,
            l,
            &mut lane,
            nonce,
            self.base_fee,
        );
        let raised = nonce >= lane.nonce;
        point(&mut self.pending, Ghost(l), &mut lane, nonce, self.base_fee);
        let ghost rest = lane;
        proof {
            lemma_lanes_used(before, lanes);
            lemma_mined(before, after, l, whole, rest, self.index@, mined@);
            lemma_ids_within(part(before, true), part(before, false), self.pending@, self.queued@);
            lemma_ids_within(part(before, false), part(before, true), self.queued@, self.pending@);
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            if raised {
                assert forall|i: int| 0 <= i < rest.pending implies #[trigger] is_reached(rest.txs@, nonce, i) by {
                    lemma_reached_after(whole, rest, mined.len() as int, i);
                }
            }
        }
        let promoted = recount(&mut self.pending, &mut self.queued, l, &mut lane, raised, self.base_fee);
        proof {
            self.model@ = after;
            if lane.txs.len() == 0 {
                reveal(holds);
            }
            lemma_settled(
                before,
                after,
                lanes,
                l,
                if lane.txs.len() > 0 { Some(lane) } else { None },
                self.pending,
                self.pending@,
                self.queued@,
            );
            lemma_connected(before, after, l, whole, lane, mined.len() as int, promoted@);
        }
        if lane.txs.len() > 0 {
            self.lanes.insert(l, lane);
        }
        assert(self.lanes@ =~= if lane.txs.len() > 0 { lanes.insert(l, lane) } else { lanes.remove(l) });
        NonceUpdate { mined, promoted }
    }

    pub fn set_base_fee(&mut self, base_fee: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_base_fee(base_fee),
    {
        let ghost before = self@;
        let ghost after = before.set_base_fee(base_fee);
        proof {
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before));
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
        }
        if base_fee != self.base_fee {
            proof {
                reveal(ids_unique);
            }
            self.pending.set_base_fee(Ghost(self.base_fee), base_fee);
            self.queued.set_base_fee(Ghost(self.base_fee), base_fee);
            self.base_fee = base_fee;
        }
        self.model = Ghost(after);
    }

    /// Evicts until neither subpool is over its limits, queued transactions first. Stops with false
    /// where it would evict the one to keep.
    fn discard(&mut self, keep: Option<&Arc<PooledTx<T>>>, evicted: &mut Evicted<T>, Ghost(start): Ghost<Pool<T>>) -> (
        fits: bool)
        requires
            old(self).wf(),
            is_trimmed(start, old(self)@, *old(evicted)),
            keep matches Some(keep) ==> old(self)@.has(**keep),
        ensures
            final(self).wf(),
            is_trimmed(start, final(self)@, *final(evicted)),
            keep matches Some(keep) ==> final(self)@.has(**keep),
            fits ==> final(self)@ == old(self)@.discard(),
            !fits ==> keep is Some && !old(self)@.discard().txs.contains_key(keep->0.tx.key),
    {
        loop
            invariant
                self.wf(),
                self@.discard() == old(self)@.discard(),
                is_trimmed(start, self@, *evicted),
                keep matches Some(keep) ==> self@.has(**keep),
            ensures
                self@.discard() == self@,
            decreases self@.txs.len(),
        {
            let pending = if self.is_over(false) {
                false
            } else if self.is_over(true) {
                true
            } else {
                break ;
            };
            let ghost from = evict_from(self@);
            assert(from =~= part(self@, pending).dom());
            let lowest = if pending {
                self.pending.lowest(Ghost(self.base_fee))
            } else {
                self.queued.lowest(Ghost(self.base_fee))
            };
            let Some(lowest) = lowest else {
                assert(from.len() == 0);
                break ;
            };
            let victim = if pending { self.last_pending(&lowest.tx.key) } else { lowest };
            proof {
                assert forall|other: TxKey| #[trigger] from.contains(other) && other != lowest.tx.key implies ranks_below(
                    self@.txs[lowest.tx.key],
                    self@.txs[other],
                    self@.base_fee,
                ) by {
                    assert(part(self@, pending).contains_key(other));
                }
                lemma_victim(self@, lowest.tx.key);
                assert(self@.without(set![victim.tx.key]).txs =~= self@.txs.remove(victim.tx.key));
                lemma_discard_within(self@.without(set![victim.tx.key]));
            }
            if let Some(keep) = keep {
                if victim.id == keep.id {
                    proof {
                        reveal(ids_unique);
                    }
                    return false;
                }
            }
            let victim = victim.tx.key;
            self.evict(victim, evicted, Ghost(start));
        }
        true
    }

    fn is_over(&self, pending: bool) -> (over: bool)
        requires
            self.wf(),
        ensures
            over == self@.is_over(pending),
    {
        let limit = if pending { &self.limits.pending } else { &self.limits.queued };
        self.len(pending) > limit.max_txs || self.size(pending) > limit.max_size as u128
    }

    /// The last pending transaction of this pending one's lane.
    fn last_pending(&self, key: &TxKey) -> (last: &Arc<PooledTx<T>>)
        requires
            self.wf(),
            self@.subpool(true).contains(*key),
        ensures
            self@.has(**last),
            self@.subpool(true).contains(last.tx.key),
            last.tx.key == self@.last_pending(*key),
    {
        match key {
            TxKey::Expiring(slot) => self.index.get_expiring(slot).unwrap(),
            TxKey::Lane(l, nonce) => {
                let last = self.last_in_lane(l, Ghost(*nonce));
                proof {
                    lemma_is_last_pending(self@, *key, last.tx.key->Lane_1);
                }
                last
            },
        }
    }

    fn last_in_lane(&self, l: &NonceId, Ghost(nonce): Ghost<u64>) -> (last: &Arc<PooledTx<T>>)
        requires
            self.wf(),
            self@.subpool(true).contains(TxKey::Lane(*l, nonce)),
        ensures
            self@.has(**last),
            last.tx.key matches TxKey::Lane(lane, n) && lane == *l && is_last(*l, n, self@.subpool(true)),
    {
        assert(self@.txs.contains_key(TxKey::Lane(*l, nonce)));
        let lane = self.lanes.get(l).unwrap();
        proof {
            assert(lane_matches(self@, *l, *lane));
            lemma_is_pending(self@, *l, *lane);
            assert forall|n: u64| #[trigger] self@.subpool(true).contains(TxKey::Lane(*l, n)) implies exists|i: int|
                0 <= i < lane.pending && (#[trigger] lane.txs@[i]).nonce == n by {
                assert(self@.txs.contains_key(TxKey::Lane(*l, n)));
                assert(has_nonce(lane.txs@, n));
            }
        }
        let last = &lane.txs[lane.pending - 1];
        proof {
            assert(has_nonce(lane.txs@, last.nonce));
            assert(self@.txs.contains_key(TxKey::Lane(*l, last.nonce)));
            assert(self@.txs[TxKey::Lane(*l, lane.txs@[lane.pending - 1].nonce)] == pooled(*last));
        }
        &last.stored
    }

    pub proof fn is_consistent(self)
        requires
            self.wf(),
        ensures
            is_consistent(self@),
    {
        self.index.lemma_unique();
        reveal(ids_unique);
        assert forall|l: NonceId, n: u64| #[trigger] self@.txs.contains_key(TxKey::Lane(l, n)) implies self@.nonces.contains_key(
            l,
        ) by {
            assert(self.lanes@.contains_key(l));
        }
    }

    // Reading

    pub fn is_pending(&self, key: &TxKey) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending == self@.subpool(true).contains(*key),
    {
        match key {
            TxKey::Lane(l, nonce) => self.is_lane_tx_pending(*l, *nonce),
            TxKey::Expiring(id) => self.index.get_expiring(id).is_some(),
        }
    }

    fn is_lane_tx_pending(&self, l: NonceId, nonce: u64) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending == self@.subpool(true).contains(TxKey::Lane(l, nonce)),
    {
        assert(self@.txs.contains_key(TxKey::Lane(l, nonce)) || !self@.txs.contains_key(TxKey::Lane(l, nonce)));
        let Some(lane) = self.lanes.get(&l) else {
            return false;
        };
        proof {
            assert(lane_matches(self@, l, *lane));
            lemma_is_pending(self@, l, *lane);
        }
        let (index, found) = lane.find(nonce);
        found && index < lane.pending
    }

    /// The pending transactions for a block at this base fee, best first.
    pub fn best(&self, base_fee: u64) -> (best: Best<T, S>)
        requires
            self.wf(),
        ensures
            best.wf(),
            best@ == self@.candidates(base_fee),
    {
        proof {
            reveal(ids_unique);
            let candidates = self@.candidates(base_fee);
            assert(candidates.txs =~= self.pending@.filter_keys(
                |key: TxKey| tip_of(self.pending@[key], base_fee) is Some,
            ));
            assert forall|key: TxKey| #[trigger] self.pending@.contains_key(key) implies (
            self.pending.ready().contains(key) <==> match key {
                TxKey::Lane(l, n) => self@.nonces.contains_key(l) && self@.nonces[l] == n,
                TxKey::Expiring(_) => true,
            }) by {
                assert(self@.txs.contains_key(key));
                if let TxKey::Lane(l, n) = key {
                    assert(self@.txs.contains_key(TxKey::Lane(l, n)));
                    assert(self.lanes@.contains_key(l));
                }
            }
        }
        if base_fee == self.base_fee {
            Best::new(&self.pending, base_fee, Ghost(self@.nonces))
        } else {
            Best::new(&self.pending.at(Ghost(self.base_fee), base_fee), base_fee, Ghost(self@.nonces))
        }
    }

    /// The pending transactions, or the queued ones.
    pub fn list(&self, pending: bool) -> (txs: Vec<&PooledTx<T>>)
        requires
            self.wf(),
        ensures
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).no_duplicates(),
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).to_set() == self@.subpool(pending),
            forall|i: int| 0 <= i < txs@.len() ==> self@.has(*#[trigger] txs@[i]),
    {
        assert(self@.subpool(pending) =~= part(self@, pending).dom());
        if pending { self.pending.list(Ghost(self.base_fee)) } else { self.queued.list(Ghost(self.base_fee)) }
    }

    pub fn get_by_hash(&self, hash: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.hash == *hash && self@.has(**stored),
                None => !self@.has_hash(*hash),
            },
    {
        self.index.get(hash)
    }

    pub fn get_expiring(&self, slot: &B256) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.key == TxKey::Expiring(*slot) && self@.has(**stored),
                None => !self@.txs.contains_key(TxKey::Expiring(*slot)),
            },
    {
        self.index.get_expiring(slot)
    }

    /// The lane's transaction with this nonce.
    pub fn get(&self, l: NonceId, nonce: u64) -> (stored: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.tx.key == TxKey::Lane(l, nonce) && self@.has(**stored),
                None => !self@.txs.contains_key(TxKey::Lane(l, nonce)),
            },
    {
        assert(self@.txs.contains_key(TxKey::Lane(l, nonce)) || !self@.txs.contains_key(TxKey::Lane(l, nonce)));
        let lane = self.lanes.get(&l)?;
        assert(lane_matches(self@, l, *lane));
        let (index, found) = lane.find(nonce);
        if found { Some(&lane.txs[index].stored) } else { None }
    }

    /// The next nonce of a lane that has transactions.
    pub fn next_nonce(&self, l: &NonceId) -> (nonce: Option<u64>)
        requires
            self.wf(),
        ensures
            nonce == self@.nonces.get(*l),
    {
        assert(self@.nonces.contains_key(*l) <==> self.lanes@.contains_key(*l));
        match self.lanes.get(l) {
            Some(lane) => Some(lane.nonce),
            None => None,
        }
    }

    /// The lane's transactions from this nonce on.
    pub fn lane_from(&self, l: &NonceId, nonce: u64) -> (txs: &[LaneTx<T>])
        requires
            self.wf(),
        ensures
            lists(
                txs@.map_values(|tx: LaneTx<T>| tx.stored),
                self@,
                *l,
                |key: TxKey| self@.txs.contains_key(key) && key->Lane_1 >= nonce,
            ),
    {
        match self.lanes.get(l) {
            Some(lane) => {
                let (index, _) = lane.find(nonce);
                proof {
                    assert(lane_matches(self@, *l, *lane));
                    lemma_lane_from(self@, *l, *lane, nonce, index as int);
                }
                slice_subrange(lane.txs.as_slice(), index, lane.txs.len())
            },
            None => {
                assert(forall|n: u64| !#[trigger] self@.txs.contains_key(TxKey::Lane(*l, n)));
                &[]
            },
        }
    }

    pub fn base_fee(&self) -> (base_fee: u64)
        requires
            self.wf(),
        ensures
            base_fee == self@.base_fee,
    {
        self.base_fee
    }

    pub fn lane_len(&self, l: &NonceId) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.lane(*l).len(),
    {
        match self.lanes.get(l) {
            Some(lane) => {
                proof {
                    assert(lane_matches(self@, *l, *lane));
                    lemma_lane_len(self@, *l, *lane);
                }
                lane.txs.len()
            },
            None => {
                assert(self@.lane(*l) =~= Set::empty()) by {
                    assert forall|n: u64| !#[trigger] self@.txs.contains_key(TxKey::Lane(*l, n)) by {}
                    assert forall|key: TxKey| !#[trigger] self@.lane(*l).contains(key) by {
                        if self@.lane(*l).contains(key) {
                            assert(self@.txs.contains_key(TxKey::Lane(*l, key->Lane_1)));
                        }
                    }
                }
                0
            },
        }
    }

    /// How many transactions are pending, or queued.
    pub fn len(&self, pending: bool) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.subpool(pending).len(),
    {
        assert(self@.subpool(pending) =~= part(self@, pending).dom());
        if pending { self.pending.len() } else { self.queued.len() }
    }

    /// The size in bytes of the pending transactions, or the queued ones.
    pub fn size(&self, pending: bool) -> (size: u128)
        requires
            self.wf(),
        ensures
            size == self@.subpool_size(pending),
    {
        proof {
            let part = part(self@, pending);
            assert(self@.subpool(pending) =~= part.dom());
            lemma_sum_same(part.dom(), size_of(part), |key: TxKey| self@.txs[key].tx.size as nat);
        }
        if pending { self.pending.size() } else { self.queued.size() }
    }

    /// How many transactions name the authority.
    pub fn named_by(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == self@.named_by(*authority).len(),
    {
        self.index.count(authority)
    }
}

fn lower(a: u128, b: u128) -> (lower: u128)
    ensures
        lower == if a < b { a } else { b },
{
    if a < b { a } else { b }
}

/// What was evicted, and the next nonce that the lane of each had.
struct Evicted<T> {
    txs: Vec<Arc<PooledTx<T>>>,
    nonces: Vec<u64>,
}

struct NonceUpdate<T> {
    mined: Vec<Arc<PooledTx<T>>>,
    promoted: Vec<Arc<PooledTx<T>>>,
}

pub open spec fn are_distinct(nonces: Seq<(NonceId, u64)>) -> bool {
    forall|i: int, j: int| 0 <= i < j < nonces.len() ==> (#[trigger] nonces[i]).0 != (#[trigger] nonces[j]).0
}

spec fn nonce_id_of(key: TxKey) -> NonceId {
    match key {
        TxKey::Lane(l, _) => l,
        TxKey::Expiring(slot) => NonceId::Slot(slot),
    }
}

spec fn is_same_at<T>(
    a: Pool<T>,
    b: Pool<T>,
    key: TxKey,
) -> bool {
    &&& a.txs.contains_key(key) == b.txs.contains_key(key)
    &&& a.txs.contains_key(key) ==> a.txs[key] == b.txs[key] && a.is_pending(key) == b.is_pending(key)
}

spec fn is_extended<A>(before: Seq<A>, after: Seq<A>, holds: spec_fn(Seq<A>) -> bool) -> bool {
    &&& before.len() <= after.len()
    &&& after.take(before.len() as int) == before
    &&& holds(after.skip(before.len() as int))
}

spec fn set_lane_nonce<T>(pool: Pool<T>, l: NonceId, nonce: u64) -> Pool<
    T,
> {
    let nonces = if pool.nonces.contains_key(l) { pool.nonces.insert(l, nonce) } else { pool.nonces };
    Pool { nonces, ..pool }.without(
        pool.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(lane, n) && lane == l && n < nonce),
    )
}

/// One nonce of a batch is dealt with.
proof fn lemma_step<T>(
    start: Pool<T>,
    before: Pool<T>,
    after: Pool<T>,
    id: NonceId,
    mined_before: Seq<Arc<PooledTx<T>>>,
    mined: Seq<Arc<PooledTx<T>>>,
    promoted_before: Seq<Arc<PooledTx<T>>>,
    promoted: Seq<Arc<PooledTx<T>>>,
)
    requires
        is_gone(mined_before, start, before),
        lists_promoted(promoted_before, start, before),
        is_extended(mined_before, mined, |more: Seq<Arc<PooledTx<T>>>| is_gone(more, before, after)),
        is_extended(promoted_before, promoted, |more: Seq<Arc<PooledTx<T>>>| lists_promoted(more, before, after)),
        forall|key: TxKey| nonce_id_of(key) == id ==> #[trigger] is_same_at(start, before, key),
        forall|key: TxKey| nonce_id_of(key) != id ==> #[trigger] is_same_at(before, after, key),
    ensures
        is_gone(mined, start, after),
        lists_promoted(promoted, start, after),
{
    let more = mined.skip(mined_before.len() as int);
    let count = mined_before.len() as int;
    assert(mined =~= mined_before + more);
    assert(is_gone(more, before, after));
    let keys = keys_of(mined);
    assert(keys =~= keys_of(mined_before) + keys_of(more));
    lemma_contains_concat(keys_of(mined_before), keys_of(more));
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < count && count <= j < keys.len() implies keys[i] != keys[j] by {
            assert(keys_of(mined_before).contains(keys_of(mined_before)[i]));
            assert(keys_of(more).contains(keys_of(more)[j - count]));
        }
        assert forall|i: int, j: int| count <= i < keys.len() && count <= j < keys.len() && i != j implies keys[i] != keys[j] by {
            assert(keys[i] == keys_of(more)[i - count] && keys[j] == keys_of(more)[j - count]);
        }
        assert forall|i: int, j: int| 0 <= i < count && 0 <= j < count && i != j implies keys[i] != keys[j] by {
            assert(keys[i] == keys_of(mined_before)[i] && keys[j] == keys_of(mined_before)[j]);
        }
    }
    assert forall|i: int| 0 <= i < mined.len() implies start.has(*#[trigger] mined[i]) by {
        if i < count {
            assert(mined[i] == mined_before[i]);
        } else {
            assert(mined[i] == more[i - count]);
            assert(before.has(*more[i - count]));
        }
    }
    assert forall|key: TxKey| #[trigger] keys.contains(key) <==> start.txs.contains_key(key) && !after.txs.contains_key(key) by {
        assert(keys_of(mined_before).contains(key) || !keys_of(mined_before).contains(key));
        assert(keys_of(more).contains(key) || !keys_of(more).contains(key));
        assert(before.txs.contains_key(key) ==> start.txs.contains_key(key));
        assert(after.txs.contains_key(key) ==> before.txs.contains_key(key));
    }
    let more = promoted.skip(promoted_before.len() as int);
    let count = promoted_before.len() as int;
    assert(promoted =~= promoted_before + more);
    assert(lists_promoted(more, before, after));
    let keys = keys_of(promoted);
    let first = keys_of(promoted_before);
    let second = keys_of(more);
    assert(keys =~= first + second);
    lemma_contains_concat(first, second);
    // What was promoted before is of another NonceId, so it is still there.
    assert forall|i: int| 0 <= i < count implies nonce_id_of(#[trigger] first[i]) != id && after.has(*promoted_before[i]) by {
        assert(first.contains(first[i]));
        assert(is_promoted(start, before, first[i]));
        if nonce_id_of(first[i]) == id {
            assert(is_same_at(start, before, first[i]));
        } else {
            assert(is_same_at(before, after, first[i]));
        }
        assert(before.has(*promoted_before[i]));
    }
    assert forall|i: int| 0 <= i < second.len() implies nonce_id_of(#[trigger] second[i]) == id by {
        assert(second.contains(second[i]));
        assert(is_promoted(before, after, second[i]));
        if nonce_id_of(second[i]) != id {
            assert(is_same_at(before, after, second[i]));
        }
    }
    assert forall|i: int| 0 <= i < promoted.len() implies after.has(*#[trigger] promoted[i]) by {
        if i < count {
            assert(promoted[i] == promoted_before[i]);
            assert(nonce_id_of(first[i]) != id);
        } else {
            assert(promoted[i] == more[i - count]);
        }
    }
    assert forall|i: int, j: int| 0 <= i < j < promoted.len() implies is_later(#[trigger] keys[i], #[trigger] keys[j]) by {
        if j < count {
            assert(keys[i] == first[i] && keys[j] == first[j]);
        } else if i >= count {
            assert(keys[i] == second[i - count] && keys[j] == second[j - count]);
        } else {
            assert(nonce_id_of(first[i]) != id && nonce_id_of(second[j - count]) == id);
        }
    }
    assert forall|key: TxKey| #[trigger] keys.contains(key) <==> is_promoted(start, after, key) by {
        assert(first.contains(key) <==> is_promoted(start, before, key));
        assert(second.contains(key) <==> is_promoted(before, after, key));
        if nonce_id_of(key) == id {
            assert(is_same_at(start, before, key));
        } else {
            assert(is_same_at(before, after, key));
        }
    }
}

proof fn lemma_contains_concat<A>(a: Seq<A>, b: Seq<A>)
    ensures
        forall|x: A| #[trigger] (a + b).contains(x) <==> a.contains(x) || b.contains(x),
{
    assert forall|x: A| #[trigger] (a + b).contains(x) <==> a.contains(x) || b.contains(x) by {
        if a.contains(x) {
            assert((a + b)[a.index_of(x)] == x);
        }
        if b.contains(x) {
            assert((a + b)[a.len() + b.index_of(x)] == x);
        }
    }
}

/// Setting a nonce for the expiring nonce transaction, then for the lane, is setting it for both.
proof fn lemma_set_nonce<T>(
    before: Pool<T>,
    mid: Pool<T>,
    after: Pool<T>,
    id: NonceId,
    nonce: u64,
    gone: Seq<Arc<PooledTx<T>>>,
    mined: Seq<Arc<PooledTx<T>>>,
    promoted: Seq<Arc<PooledTx<T>>>,
)
    requires
        forall|l: NonceId| #[trigger] before.nonces.contains_key(l) ==> exists|n: u64| #[trigger]
            before.txs.contains_key(TxKey::Lane(l, n)),
        forall|l: NonceId, n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n)) ==> before.nonces.contains_key(l),
        mid == match id {
            NonceId::Slot(slot) if nonce > 0 => before.without(set![TxKey::Expiring(slot)]),
            _ => before,
        },
        after == set_lane_nonce(mid, id, nonce),
        if gone.len() == 0 {
            forall|slot: B256| nonce > 0 && id == NonceId::Slot(slot) ==> !#[trigger] before.txs.contains_key(TxKey::Expiring(slot))
        } else {
            nonce > 0 && gone.len() == 1 && before.has(*gone[0]) && (gone[0].tx.key matches TxKey::Expiring(slot) && id == NonceId::Slot(slot))
        },
        lists(mined, mid, id, |key: TxKey| mid.txs.contains_key(key) && key->Lane_1 < nonce),
        lists(promoted, after, id, |key: TxKey| is_promoted(mid, after, key)),
    ensures
        after == before.set_nonce(id, nonce),
        is_gone(gone + mined, before, after),
        lists_promoted(promoted, before, after),
        forall|key: TxKey| nonce_id_of(key) != id ==> #[trigger] is_same_at(before, after, key),
{
    let direct = before.set_nonce(id, nonce);
    assert(after.txs =~= direct.txs);
    assert(mid.nonces =~= before.nonces) by {
        assert forall|l: NonceId| #[trigger] before.nonces.contains_key(l) implies mid.nonces.contains_key(l) by {
            let n = choose|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n));
            assert(mid.txs.contains_key(TxKey::Lane(l, n)));
        }
    }
    assert(after.nonces =~= direct.nonces);
    assert forall|key: TxKey| true implies #[trigger] mid.is_pending(key) == before.is_pending(key) by {
        if let TxKey::Lane(l, n) = key {
            assert forall|m: u64| true implies (#[trigger] before.txs.contains_key(TxKey::Lane(l, m))
                <==> mid.txs.contains_key(TxKey::Lane(l, m))) by {}
            if before.is_pending(TxKey::Lane(l, n)) {
                lemma_no_gap(before, l, n);
                assert(mid.is_pending(TxKey::Lane(l, n)));
            }
            if mid.is_pending(TxKey::Lane(l, n)) {
                lemma_no_gap(mid, l, n);
                assert(before.is_pending(TxKey::Lane(l, n)));
            }
        }
    }
    assert forall|key: TxKey| nonce_id_of(key) != id implies #[trigger] is_same_at(before, after, key) by {
        assert(before.txs.contains_key(key) <==> after.txs.contains_key(key));
        if before.txs.contains_key(key) {
            if let TxKey::Lane(l, n) = key {
                assert(before.txs.contains_key(TxKey::Lane(l, n)));
                assert(after.txs.contains_key(TxKey::Lane(l, n)));
                assert(after.nonces.contains_key(l));
                assert(after.nonces[l] == before.nonces[l]);
                assert forall|m: u64| true implies (#[trigger] before.txs.contains_key(TxKey::Lane(l, m))
                    <==> after.txs.contains_key(TxKey::Lane(l, m))) by {}
                if before.is_pending(TxKey::Lane(l, n)) {
                    lemma_no_gap(before, l, n);
                    assert(after.is_pending(TxKey::Lane(l, n)));
                }
                if after.is_pending(TxKey::Lane(l, n)) {
                    lemma_no_gap(after, l, n);
                    assert(before.is_pending(TxKey::Lane(l, n)));
                }
            }
        }
    }
    let all = gone + mined;
    let keys = keys_of(all);
    let nonces = nonces_of(mined);
    assert(keys =~= keys_of(gone) + keys_of(mined));
    lemma_contains_concat(keys_of(gone), keys_of(mined));
    assert forall|i: int| 0 <= i < mined.len() implies #[trigger] keys_of(mined)[i] == TxKey::Lane(id, nonces[i]) by {
        assert(mid.has(*mined[i]));
    }
    assert forall|i: int| 0 <= i < all.len() implies before.has(*#[trigger] all[i]) by {
        if i >= gone.len() {
            assert(all[i] == mined[i - gone.len()]);
            assert(mid.has(*mined[i - gone.len()]));
        } else {
            assert(all[i] == gone[0]);
        }
    }
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < j < keys.len() implies keys[i] != keys[j] by {
            assert(keys[j] == keys_of(mined)[j - gone.len()]);
            if i < gone.len() {
                assert(keys[i] is Expiring);
            } else {
                assert(keys[i] == keys_of(mined)[i - gone.len()]);
                assert(nonces[i - gone.len()] < nonces[j - gone.len()]);
            }
        }
    }
    assert forall|key: TxKey| #[trigger] keys.contains(key) <==> before.txs.contains_key(key) && !after.txs.contains_key(key) by {
        if gone.len() > 0 {
            assert(keys_of(gone)[0] == gone[0].tx.key && gone[0].tx.key is Expiring);
        }
        match key {
            TxKey::Expiring(other) => {
                if keys_of(mined).contains(key) {
                    let i = keys_of(mined).index_of(key);
                    assert(keys_of(mined)[i] == TxKey::Lane(id, nonces[i]));
                }
                if keys_of(gone).contains(key) {
                    let i = keys_of(gone).index_of(key);
                    assert(i == 0);
                }
            },
            TxKey::Lane(l, n) => {
                if keys_of(gone).contains(key) {
                    let i = keys_of(gone).index_of(key);
                    assert(i == 0);
                }
                if keys_of(mined).contains(key) {
                    let i = keys_of(mined).index_of(key);
                    assert(keys_of(mined)[i] == TxKey::Lane(id, nonces[i]));
                    assert(nonces.contains(n));
                }
                if before.txs.contains_key(key) && !after.txs.contains_key(key) {
                    assert(mid.txs.contains_key(TxKey::Lane(l, n)));
                    assert(l == id && n < nonce);
                    assert(nonces.contains(n));
                    let i = nonces.index_of(n);
                    assert(keys_of(mined)[i] == key);
                }
            },
        }
    }
    let keys = keys_of(promoted);
    let nonces = nonces_of(promoted);
    assert forall|i: int| 0 <= i < promoted.len() implies #[trigger] keys[i] == TxKey::Lane(id, nonces[i]) by {
        assert(after.has(*promoted[i]));
    }
    assert forall|i: int, j: int| 0 <= i < j < promoted.len() implies is_later(#[trigger] keys[i], #[trigger] keys[j]) by {
        assert(nonces[i] < nonces[j]);
    }
    assert forall|key: TxKey| #[trigger] keys.contains(key) <==> is_promoted(before, after, key) by {
        if keys.contains(key) {
            let i = keys.index_of(key);
            assert(nonces.contains(nonces[i]));
            assert(is_promoted(mid, after, TxKey::Lane(id, nonces[i])));
        }
        if is_promoted(before, after, key) {
            assert(nonce_id_of(key) == id) by {
                if nonce_id_of(key) != id {
                    assert(is_same_at(before, after, key));
                }
            }
            if let TxKey::Lane(l, n) = key {
                assert(mid.txs.contains_key(TxKey::Lane(l, n)));
                assert(is_promoted(mid, after, TxKey::Lane(id, n)));
                assert(nonces.contains(n));
                assert(keys[nonces.index_of(n)] == key);
            }
        }
    }
}

spec fn is_gone<T>(
    removed: Seq<Arc<PooledTx<T>>>,
    start: Pool<T>,
    now: Pool<T>,
) -> bool {
    &&& keys_of(removed).no_duplicates()
    &&& forall|i: int| 0 <= i < removed.len() ==> start.has(*#[trigger] removed[i])
    &&& forall|key: TxKey| #[trigger] now.txs.contains_key(key) ==> start.txs.contains_key(key)
        && start.txs[key] == now.txs[key]
    &&& forall|key: TxKey| #[trigger] keys_of(removed).contains(key) <==> start.txs.contains_key(key)
        && !now.txs.contains_key(key)
}

#[verifier::spinoff_prover]
proof fn lemma_placed<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    index: int,
    placed: LaneTx<T>,
    replaces: bool,
)
    requires
        whole.wf(),
        lane.wf(),
        whole.nonce <= lane.nonce,
        forall|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n),
        whole.txs.len() > 0 ==> lane_matches(before, l, whole),
        0 <= index <= whole.txs.len(),
        forall|i: int| 0 <= i < index ==> (#[trigger] whole.txs@[i]).nonce < placed.nonce,
        forall|i: int| index <= i < whole.txs.len() ==> (#[trigger] whole.txs@[i]).nonce >= placed.nonce,
        replaces <==> index < whole.txs.len() && whole.txs@[index].nonce == placed.nonce,
        placed.stored.tx.key == TxKey::Lane(l, placed.nonce),
        lane.txs@ == if replaces {
            whole.txs@.update(index, placed)
        } else {
            whole.txs@.insert(index, placed)
        },
        after.txs == before.txs.insert(TxKey::Lane(l, placed.nonce), pooled(placed)),
        after.nonces == before.nonces.insert(l, lane.nonce),
    ensures
        lane_matches(after, l, lane),
        same_other_lanes(before, after, l),
        lane.txs@[index] == placed,
{
    if !replaces {
        assert forall|i: int| index <= i < whole.txs.len() implies (#[trigger] whole.txs@[i]).nonce > placed.nonce by {
            if i > index {
                assert(whole.txs@[index].nonce < whole.txs@[i].nonce);
            }
        }
    }
    lemma_lane_place(whole, lane.txs@, index, placed, replaces, lane.nonce);
    assert forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n) by {
        assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n));
    }
    lemma_placed_values(before, after, l, whole.txs@, lane.txs@, index, placed, replaces);
    assert(is_keyed(l, lane.txs@)) by {
        assert forall|i: int| 0 <= i < lane.txs.len() implies (#[trigger] lane.txs@[i]).stored.tx.key == TxKey::Lane(
            l,
            lane.txs@[i].nonce,
        ) by {
            if i != index {
                assert(lane.txs@[i] == whole.txs@[if replaces || i < index { i } else { i - 1 }]);
            }
        }
    }
}

proof fn lemma_placed_values<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Seq<LaneTx<T>>,
    txs: Seq<LaneTx<T>>,
    index: int,
    placed: LaneTx<T>,
    replaces: bool,
)
    requires
        is_sorted(txs),
        0 <= index < txs.len(),
        txs.len() == whole.len() + if replaces { 0int } else { 1 },
        txs[index] == placed,
        forall|i: int| 0 <= i < txs.len() && i != index ==> #[trigger] txs[i] == whole[if replaces || i < index {
            i
        } else {
            i - 1
        }],
        forall|i: int| 0 <= i < whole.len() ==> before.txs[TxKey::Lane(l, (#[trigger] whole[i]).nonce)] == pooled(
            whole[i],
        ),
        after.txs == before.txs.insert(TxKey::Lane(l, placed.nonce), pooled(placed)),
    ensures
        forall|i: int| 0 <= i < txs.len() ==> after.txs[TxKey::Lane(l, (#[trigger] txs[i]).nonce)] == pooled(txs[i]),
{
    assert forall|i: int| 0 <= i < txs.len() implies after.txs[TxKey::Lane(l, (#[trigger] txs[i]).nonce)]
        == pooled(txs[i]) by {
        if i != index {
            let j = if replaces || i < index { i } else { i - 1 };
            assert(txs[i] == whole[j]);
            assert(before.txs[TxKey::Lane(l, whole[j].nonce)] == pooled(whole[j]));
            if i < index {
                assert(txs[i].nonce < txs[index].nonce);
            } else {
                assert(txs[index].nonce < txs[i].nonce);
            }
        }
    }
}

/// The listed transactions are the lane's.
proof fn lemma_lists<T>(
    pool: Pool<T>,
    l: NonceId,
    txs: Seq<LaneTx<T>>,
    listed: Seq<Arc<PooledTx<T>>>,
    condition: spec_fn(TxKey) -> bool,
)
    requires
        is_keyed(l, txs),
        is_from(listed, txs),
        forall|i: int| 0 <= i < txs.len() ==> pool.txs.contains_key(TxKey::Lane(l, (#[trigger] txs[i]).nonce)),
        forall|i: int| 0 <= i < txs.len() ==> pool.txs[TxKey::Lane(l, (#[trigger] txs[i]).nonce)] == pooled(txs[i]),
        forall|i: int, j: int| 0 <= i < j < listed.len() ==> nonces_of(listed)[i] < nonces_of(listed)[j],
        forall|n: u64| #[trigger] nonces_of(listed).contains(n) <==> condition(TxKey::Lane(l, n)),
    ensures
        lists(listed, pool, l, condition),
{
    assert forall|i: int| 0 <= i < listed.len() implies pool.has(*#[trigger] listed[i]) && listed[i].tx.key == TxKey::Lane(
        l,
        nonces_of(listed)[i],
    ) by {
        let j = choose|j: int| 0 <= j < txs.len() && (#[trigger] txs[j]).stored == listed[i];
        assert(txs[j].stored == listed[i]);
        assert(pool.txs.contains_key(TxKey::Lane(l, txs[j].nonce)));
    }
}

proof fn lemma_lane_from<T>(
    pool: Pool<T>,
    l: NonceId,
    lane: Lane<T>,
    nonce: u64,
    index: int,
)
    requires
        lane_matches(pool, l, lane),
        0 <= index <= lane.txs.len(),
        forall|i: int| 0 <= i < index ==> (#[trigger] lane.txs@[i]).nonce < nonce,
        forall|i: int| index <= i < lane.txs.len() ==> (#[trigger] lane.txs@[i]).nonce >= nonce,
    ensures
        lists(
            lane.txs@.subrange(index, lane.txs.len() as int).map_values(|tx: LaneTx<T>| tx.stored),
            pool,
            l,
            |key: TxKey| pool.txs.contains_key(key) && key->Lane_1 >= nonce,
        ),
{
    let listed = lane.txs@.subrange(index, lane.txs.len() as int).map_values(
        |tx: LaneTx<T>| tx.stored,
    );
    let nonces = nonces_of(listed);
    assert forall|i: int| 0 <= i < listed.len() implies #[trigger] listed[i] == lane.txs@[i + index].stored && nonces[i]
        == lane.txs@[i + index].nonce by {}
    assert forall|i: int, j: int| 0 <= i < j < listed.len() implies nonces[i] < nonces[j] by {
        assert(listed[i] == lane.txs@[i + index].stored && listed[j] == lane.txs@[j + index].stored);
    }
    assert forall|i: int| 0 <= i < lane.txs.len() implies pool.txs.contains_key(
        TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce),
    ) by {
        assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> pool.txs.contains_key(TxKey::Lane(l, n)) && n >= nonce by {
        if nonces.contains(n) {
            let i = nonces.index_of(n);
            assert(listed[i] == lane.txs@[i + index].stored);
            assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[i + index].nonce)));
        }
        if pool.txs.contains_key(TxKey::Lane(l, n)) && n >= nonce {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(listed[i - index] == lane.txs@[i].stored);
            assert(nonces[i - index] == n);
        }
    }
    lemma_lists(
        pool,
        l,
        lane.txs@,
        listed,
        |key: TxKey| pool.txs.contains_key(key) && key->Lane_1 >= nonce,
    );
}

proof fn lemma_promoted<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    index: int,
    replaces: bool,
    promoted: Seq<Arc<PooledTx<T>>>,
)
    requires
        forall|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n),
        whole.wf(),
        whole.txs.len() > 0 ==> lane_matches(before, l, whole),
        lane_matches(after, l, lane),
        0 <= index < lane.txs.len(),
        lane.txs.len() == whole.txs.len() + if replaces { 0int } else { 1 },
        forall|i: int| 0 <= i < lane.txs.len() && i != index ==> #[trigger] lane.txs@[i]
            == whole.txs@[if replaces || i < index { i } else { i - 1 }],
        is_from(promoted, lane.txs@),
        lists_nonces(
            nonces_of(promoted),
            lane.txs@,
            |i: int|
                i != index && i < lane.pending && i >= whole.pending + if !replaces && index < whole.pending {
                    1int
                } else {
                    0
                },
        ),
    ensures
        lists(
            promoted,
            after,
            l,
            |key: TxKey| key != TxKey::Lane(l, lane.txs@[index].nonce) && is_promoted(before, after, key),
        ),
{
    let nonces = nonces_of(promoted);
    lemma_is_pending(after, l, lane);
    if whole.txs.len() > 0 {
        lemma_is_pending(before, l, whole);
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> TxKey::Lane(l, n) != TxKey::Lane(
        l,
        lane.txs@[index].nonce,
    ) && is_promoted(before, after, TxKey::Lane(l, n)) by {
        assert(after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n));
        if has_nonce(lane.txs@, n) {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(after.is_pending(TxKey::Lane(l, lane.txs@[i].nonce)) <==> i < lane.pending);
            if i < index {
                assert(lane.txs@[i].nonce < lane.txs@[index].nonce);
            } else if index < i {
                assert(lane.txs@[index].nonce < lane.txs@[i].nonce);
            }
            assert(nonces.contains(lane.txs@[i].nonce) || !nonces.contains(lane.txs@[i].nonce));
            if i != index {
                let j = if replaces || i < index { i } else { i - 1 };
                assert(lane.txs@[i] == whole.txs@[j]);
                assert(has_nonce(whole.txs@, n));
                assert(before.txs.contains_key(TxKey::Lane(l, n)));
                assert(before.is_pending(TxKey::Lane(l, whole.txs@[j].nonce)) <==> j < whole.pending);
            }
        }
    }
    assert forall|i: int| 0 <= i < lane.txs.len() implies after.txs.contains_key(
        TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce),
    ) by {
        assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
    }
    lemma_lists(
        after,
        l,
        lane.txs@,
        promoted,
        |key: TxKey| key != TxKey::Lane(l, lane.txs@[index].nonce) && is_promoted(before, after, key),
    );
}

/// Adding below a lane's next nonce promotes none of the others.
proof fn lemma_lowered<T>(
    mid: Pool<T>,
    inserted: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    nonce: u64,
    n: u64,
)
    requires
        inserted.txs.dom() == mid.txs.dom().insert(TxKey::Lane(l, nonce)),
        after.txs == inserted.txs,
        mid.txs.contains_key(TxKey::Lane(l, n)) ==> mid.nonces.contains_key(l),
        mid.nonces.contains_key(l) ==> mid.nonces[l] == inserted.nonces[l],
        nonce < inserted.nonces[l],
        after.nonces[l] <= inserted.nonces[l],
        n != nonce,
    ensures
        !is_promoted(mid, inserted, TxKey::Lane(l, n)),
        !is_promoted(mid, after, TxKey::Lane(l, n)),
{
    let key = TxKey::Lane(l, n);
    if mid.txs.contains_key(key) && (inserted.is_pending(key) || after.is_pending(key)) {
        if inserted.is_pending(key) {
            lemma_no_gap(inserted, l, n);
        } else {
            lemma_no_gap(after, l, n);
        }
        assert forall|m: u64| mid.nonces[l] <= m <= n implies #[trigger] mid.txs.contains_key(TxKey::Lane(l, m)) by {
            assert(inserted.txs.contains_key(TxKey::Lane(l, m)));
            assert(after.txs.contains_key(TxKey::Lane(l, m)));
        }
        assert(mid.is_pending(key));
    }
}

spec fn is_within<T>(
    a: Map<TxKey, PooledTx<T>>,
    b: Map<TxKey, PooledTx<T>>,
) -> bool {
    forall|key: TxKey| #[trigger] a.contains_key(key) ==> b.contains_key(key) && a[key] == b[key]
}

proof fn lemma_ids_within<T>(
    from: Map<TxKey, PooledTx<T>>,
    to: Map<TxKey, PooledTx<T>>,
    from_after: Map<TxKey, PooledTx<T>>,
    to_after: Map<TxKey, PooledTx<T>>,
)
    requires
        ids_distinct(from, to),
        is_within(from_after, from),
        is_within(to_after, to),
    ensures
        ids_distinct(from_after, to_after),
{
    reveal(ids_distinct);
}

/// Takes the transactions below this nonce out of the lane.
fn mine<
    T,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
>(
    pending: &mut Subpool<T, false>,
    queued: &mut Subpool<T, true>,
    index: &mut Index<T, AddressHasher, TxHasher>,
    l: NonceId,
    lane: &mut Lane<T>,
    nonce: u64,
    base_fee: u64,
) -> (mined: Vec<Arc<PooledTx<T>>>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        old(index).wf(),
        is_sorted(old(lane).txs@),
        old(lane).pending <= old(lane).txs.len(),
        is_split(old(pending)@, old(queued)@, l, *old(lane)),
        has_range(old(index)@, l, old(lane).txs@, 0, old(lane).txs.len() as int),
        is_noted(*old(pending), l, old(lane).nonce),
    ensures
        is_noted(*final(pending), l, old(lane).nonce),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        final(index).wf(),
        final(lane).nonce == old(lane).nonce,
        mined.len() <= old(lane).txs.len(),
        final(lane).txs@ == old(lane).txs@.skip(mined.len() as int),
        final(lane).pending == if old(lane).pending > mined.len() { old(lane).pending - mined.len() } else { 0 },
        forall|i: int| 0 <= i < mined.len() ==> #[trigger] mined@[i] == old(lane).txs@[i].stored && old(lane).txs@[i].nonce < nonce,
        final(lane).txs.len() > 0 ==> final(lane).txs@[0].nonce >= nonce,
        is_split(final(pending)@, final(queued)@, l, *final(lane)),
        has_range(final(index)@, l, final(lane).txs@, 0, final(lane).txs.len() as int),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
        same_outside(old(index)@, final(index)@, l),
        is_within(final(pending)@, old(pending)@),
        is_within(final(queued)@, old(queued)@),
        is_within(final(index)@, old(index)@),
{
    let mut mined = Vec::new();
    let ghost whole = *lane;
    assert(lane.txs@ =~= whole.txs@.skip(0));
    while lane.txs.len() > 0 && lane.txs[0].nonce < nonce
        invariant
            is_sorted(whole.txs@),
            whole.pending <= whole.txs.len(),
            pending.wf(base_fee),
            queued.wf(base_fee),
            index.wf(),
            is_noted(*pending, l, whole.nonce),
            same_ready_outside(old(pending).ready(), pending.ready(), l),
            lane.nonce == whole.nonce,
            mined.len() <= whole.txs.len(),
            lane.txs@ == whole.txs@.skip(mined.len() as int),
            lane.pending == if whole.pending > mined.len() { whole.pending - mined.len() } else { 0 },
            forall|i: int| 0 <= i < mined.len() ==> #[trigger] mined@[i] == whole.txs@[i].stored && whole.txs@[i].nonce < nonce,
            is_split(pending@, queued@, l, *lane),
            has_range(index@, l, lane.txs@, 0, lane.txs.len() as int),
            same_outside(old(pending)@, pending@, l),
            same_outside(old(queued)@, queued@, l),
            same_outside(old(index)@, index@, l),
            is_within(pending@, old(pending)@),
            is_within(queued@, old(queued)@),
            is_within(index@, old(index)@),
        decreases lane.txs.len(),
    {
        let ghost whole_txs = lane.txs@;
        let ghost count = lane.pending as int;
        let ghost length = lane.txs.len() as int;
        proof {
            lemma_range_remove(pending@, l, lane.txs@, 0, 0, count);
            lemma_range_remove(queued@, l, lane.txs@, 0, count, length);
            lemma_range_remove(index@, l, lane.txs@, 0, 0, length);
            lemma_holds_at(pending@, l, lane.txs@, |i: int| 0 <= i < count);
            lemma_holds_at(queued@, l, lane.txs@, |i: int| count <= i < length);
            lemma_holds_at(index@, l, lane.txs@, |i: int| 0 <= i < length);
            assert(whole.txs@.skip(mined.len() as int).remove(0) =~= whole.txs@.skip(mined.len() + 1));
        }
        let gone = lane.txs.remove(0);
        let ghost key = TxKey::Lane(l, gone.nonce);
        assert(whole_txs[0] == gone);
        index.remove(&gone.stored);
        if lane.pending > 0 {
            assert(queued@.remove(key) =~= queued@);
            pending.remove(&gone.stored, base_fee);
            lane.pending = lane.pending - 1;
        } else {
            assert(pending@.remove(key) =~= pending@);
            queued.remove(&gone.stored, base_fee);
            proof {
                lemma_holds(
                    queued@,
                    l,
                    lane.txs@,
                    |i: int| count - (if 0int < count { 1int } else { 0 }) <= i < length - 1,
                    |i: int| 0 <= i < lane.txs.len(),
                );
            }
        }
        mined.push(gone.stored);
        assert(is_split(pending@, queued@, l, *lane)) by {
            reveal(holds);
        }
        assert(has_range(index@, l, lane.txs@, 0, lane.txs.len() as int)) by {
            reveal(holds);
        }
    }
    mined
}

proof fn lemma_reached_after<T>(whole: Lane<T>, rest: Lane<T>, count: int, i: int)
    requires
        whole.wf(),
        whole.nonce <= rest.nonce,
        0 <= count <= whole.txs.len(),
        rest.txs@ == whole.txs@.skip(count),
        forall|j: int| 0 <= j < count ==> (#[trigger] whole.txs@[j]).nonce < rest.nonce,
        0 <= i < rest.txs.len(),
        i + count < whole.pending,
    ensures
        is_reached(rest.txs@, rest.nonce, i),
{
    assert(is_reached(whole.txs@, whole.nonce, i + count));
    assert forall|n: u64| rest.nonce <= n <= rest.txs@[i].nonce implies #[trigger] has_nonce(rest.txs@, n) by {
        assert(has_nonce(whole.txs@, n));
        let j = choose|j: int| 0 <= j < whole.txs.len() && (#[trigger] whole.txs@[j]).nonce == n;
        assert(rest.txs@[j - count].nonce == n);
    }
}

#[verifier::spinoff_prover]
proof fn lemma_mined<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Lane<T>,
    rest: Lane<T>,
    txs: Map<TxKey, PooledTx<T>>,
    mined: Seq<Arc<PooledTx<T>>>,
)
    requires
        lane_matches(before, l, whole),
        after == set_lane_nonce(before, l, rest.nonce),
        forall|other: NonceId| #[trigger] before.nonces.contains_key(other) ==> exists|n: u64| #[trigger]
            before.txs.contains_key(TxKey::Lane(other, n)),
        mined.len() <= whole.txs.len(),
        rest.txs@ == whole.txs@.skip(mined.len() as int),
        forall|i: int| 0 <= i < mined.len() ==> #[trigger] mined[i] == whole.txs@[i].stored && whole.txs@[i].nonce
            < rest.nonce,
        rest.txs.len() > 0 ==> rest.txs@[0].nonce >= rest.nonce,
        has_range(txs, l, rest.txs@, 0, rest.txs.len() as int),
        same_outside(before.txs, txs, l),
        is_within(txs, before.txs),
    ensures
        is_sorted(rest.txs@),
        after.txs == txs,
        same_other_lanes(before, after, l),
        rest.txs.len() > 0 ==> after.nonces.contains_key(l) && after.nonces[l] == rest.nonce,
        rest.txs.len() == 0 ==> !after.nonces.contains_key(l),
        forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(rest.txs@, n),
        forall|i: int| 0 <= i < rest.txs.len() ==> after.txs[TxKey::Lane(l, (#[trigger] rest.txs@[i]).nonce)]
            == pooled(rest.txs@[i]),
        lists(mined, before, l, |key: TxKey| before.txs.contains_key(key) && key->Lane_1 < rest.nonce),
        forall|j: int| 0 <= j < mined.len() ==> (#[trigger] whole.txs@[j]).nonce < rest.nonce,
{
    let count = mined.len() as int;
    let nonces = nonces_of(mined);
    assert forall|i: int| 0 <= i < rest.txs.len() implies #[trigger] rest.txs@[i] == whole.txs@[i + count] by {}
    assert forall|j: int| 0 <= j < count implies (#[trigger] whole.txs@[j]).nonce < rest.nonce by {
        assert(mined[j] == whole.txs@[j].stored);
    }
    assert forall|i: int| 0 <= i < rest.txs.len() implies (#[trigger] rest.txs@[i]).nonce >= rest.nonce by {
        if i > 0 {
            assert(whole.txs@[count].nonce < whole.txs@[i + count].nonce);
        }
        assert(rest.txs@[0] == whole.txs@[count]);
    }
    lemma_holds_at(txs, l, rest.txs@, |i: int| 0 <= i < rest.txs.len());
    assert forall|n: u64| #[trigger] txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(rest.txs@, n) by {
        reveal(holds);
    }
    assert forall|n: u64| #[trigger] has_nonce(rest.txs@, n) <==> has_nonce(whole.txs@, n) && n >= rest.nonce by {
        if has_nonce(whole.txs@, n) && n >= rest.nonce {
            let j = choose|j: int| 0 <= j < whole.txs.len() && (#[trigger] whole.txs@[j]).nonce == n;
            assert(rest.txs@[j - count].nonce == n);
        }
        if has_nonce(rest.txs@, n) {
            let i = choose|i: int| 0 <= i < rest.txs.len() && (#[trigger] rest.txs@[i]).nonce == n;
            assert(whole.txs@[i + count].nonce == n);
        }
    }
    assert(after.txs =~= txs) by {
        assert forall|key: TxKey| #[trigger] after.txs.contains_key(key) <==> txs.contains_key(key) by {
            if in_lane(key, l) {
                let n = key->Lane_1;
                assert(key == TxKey::Lane(l, n));
                assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n));
                assert(txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(rest.txs@, n));
            }
        }
    }
    assert forall|other: NonceId| #[trigger] before.nonces.contains_key(other) && other != l implies after.nonces.contains_key(
        other,
    ) by {
        let n = choose|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(other, n));
        assert(txs.contains_key(TxKey::Lane(other, n)));
        assert(after.txs.contains_key(TxKey::Lane(other, n)));
    }
    if rest.txs.len() > 0 {
        assert(has_nonce(rest.txs@, rest.txs@[0].nonce));
        assert(after.txs.contains_key(TxKey::Lane(l, rest.txs@[0].nonce)));
    }
    assert forall|i: int| 0 <= i < mined.len() implies #[trigger] nonces[i] == whole.txs@[i].nonce by {
        assert(mined[i] == whole.txs@[i].stored);
    }
    assert forall|i: int, j: int| 0 <= i < j < mined.len() implies nonces[i] < nonces[j] by {
        assert(whole.txs@[i].nonce < whole.txs@[j].nonce);
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> before.txs.contains_key(TxKey::Lane(l, n)) && n < rest.nonce by {
        assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n));
        if nonces.contains(n) {
            let i = nonces.index_of(n);
            assert(whole.txs@[i].nonce == n);
        }
        if has_nonce(whole.txs@, n) && n < rest.nonce {
            let j = choose|j: int| 0 <= j < whole.txs.len() && (#[trigger] whole.txs@[j]).nonce == n;
            if j >= count {
                assert(rest.txs@[j - count].nonce == n);
            }
            assert(nonces[j] == n);
        }
    }
    assert forall|i: int| 0 <= i < whole.txs.len() implies before.txs.contains_key(
        TxKey::Lane(l, (#[trigger] whole.txs@[i]).nonce),
    ) by {
        assert(has_nonce(whole.txs@, whole.txs@[i].nonce));
    }
    assert(is_from(mined, whole.txs@));
    lemma_lists(
        before,
        l,
        whole.txs@,
        mined,
        |key: TxKey| before.txs.contains_key(key) && key->Lane_1 < rest.nonce,
    );
}

proof fn lemma_connected<T>(
    before: Pool<T>,
    after: Pool<T>,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    count: int,
    promoted: Seq<Arc<PooledTx<T>>>,
)
    requires
        lane_matches(before, l, whole),
        lane.txs.len() > 0 ==> lane_matches(after, l, lane),
        forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n),
        0 <= count <= whole.txs.len(),
        lane.txs@ == whole.txs@.skip(count),
        is_from(promoted, lane.txs@),
        lists_nonces(
            nonces_of(promoted),
            lane.txs@,
            |i: int| (if whole.pending > count { whole.pending - count } else { 0 }) <= i < lane.pending,
        ),
    ensures
        lists(promoted, after, l, |key: TxKey| is_promoted(before, after, key)),
{
    let nonces = nonces_of(promoted);
    lemma_is_pending(before, l, whole);
    if lane.txs.len() > 0 {
        lemma_is_pending(after, l, lane);
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> is_promoted(before, after, TxKey::Lane(l, n)) by {
        assert(after.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n));
        if has_nonce(lane.txs@, n) {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(lane.txs@[i] == whole.txs@[i + count]);
            assert(has_nonce(whole.txs@, n));
            assert(before.txs.contains_key(TxKey::Lane(l, n)));
            assert(before.is_pending(TxKey::Lane(l, whole.txs@[i + count].nonce)) <==> i + count < whole.pending);
            assert(after.is_pending(TxKey::Lane(l, lane.txs@[i].nonce)) <==> i < lane.pending);
            assert(nonces.contains(lane.txs@[i].nonce) || !nonces.contains(lane.txs@[i].nonce));
        }
    }
    assert forall|i: int| 0 <= i < lane.txs.len() implies after.txs.contains_key(
        TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce),
    ) by {
        assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
    }
    lemma_lists(after, l, lane.txs@, promoted, |key: TxKey| is_promoted(before, after, key));
}

// Admitting and undoing

/// The pool with a transaction, in place of the one with its key.
spec fn with_stored<T>(pool: Pool<T>, stored: Arc<PooledTx<T>>, next: u64) -> Pool<T> {
    let nonces = match stored.tx.key {
        TxKey::Lane(l, _) => pool.nonces.insert(l, next),
        TxKey::Expiring(_) => pool.nonces,
    };
    Pool { txs: pool.txs.insert(stored.tx.key, *stored), nonces, ..pool }
}

/// No transaction has its id or hash.
spec fn is_new<T>(pool: Pool<T>, stored: PooledTx<T>) -> bool {
    &&& stored.id < pool.next_id
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id != stored.id
        && pool.txs[key].tx.hash != stored.tx.hash
}

spec fn is_admitted<T>(before: Pool<T>, admitted: Pool<T>, stored: PooledTx<T>) -> bool {
    &&& admitted.txs == before.txs.insert(stored.tx.key, stored)
    &&& admitted.nonces == match stored.tx.key {
        TxKey::Lane(l, _) => before.nonces.insert(l, admitted.nonces[l]),
        TxKey::Expiring(_) => before.nonces,
    }
    &&& admitted.base_fee == before.base_fee
    &&& admitted.limits == before.limits
    &&& admitted.next_id == before.next_id + 1
}

/// It is the queued transaction with the highest id among the counted ones.
spec fn is_newest<T>(pool: Pool<T>, counted: Set<TxKey>, newest: Option<TxKey>) -> bool {
    let queued = counted.intersect(pool.subpool(false));
    match newest {
        Some(newest) => queued.contains(newest) && forall|other: TxKey| #[trigger] queued.contains(other)
            ==> pool.txs[other].id <= pool.txs[newest].id,
        None => queued.len() == 0,
    }
}

/// The lanes of the first pool have the nonces they have in the second.
spec fn same_nonces<T>(pool: Pool<T>, other: Pool<T>) -> bool {
    forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) ==> other.nonces.contains_key(l) && pool.nonces[l]
        == other.nonces[l]
}

spec fn knows_nonce<T>(pool: Pool<T>, key: TxKey, nonce: u64) -> bool {
    key matches TxKey::Lane(l, _) ==> pool.nonces.contains_key(l) && pool.nonces[l] == nonce
}

/// The evicted transactions are all that is missing.
spec fn is_trimmed<T>(start: Pool<T>, now: Pool<T>, evicted: Evicted<T>) -> bool {
    &&& is_gone(evicted.txs@, start, now)
    &&& evicted.nonces.len() == evicted.txs.len()
    &&& forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
        start,
        (#[trigger] evicted.txs@[i]).tx.key,
        evicted.nonces@[i],
    )
    &&& same_nonces(now, start)
    &&& now.base_fee == start.base_fee
    &&& now.limits == start.limits
    &&& now.next_id == start.next_id
}

spec fn is_partial<T>(goal: Pool<T>, now: Pool<T>, evicted: Evicted<T>) -> bool {
    is_trimmed(goal, now, evicted)
}

proof fn lemma_same_pending<T>(a: Pool<T>, b: Pool<T>)
    requires
        a.txs == b.txs,
        a.nonces == b.nonces,
    ensures
        forall|key: TxKey| #[trigger] a.is_pending(key) == b.is_pending(key),
        forall|pending: bool, key: TxKey| #[trigger] a.subpool(pending).contains(key) == b.subpool(pending).contains(key),
{
    assert forall|key: TxKey| #[trigger] a.is_pending(key) == b.is_pending(key) by {
        if let TxKey::Lane(l, nonce) = key {
            if a.is_pending(TxKey::Lane(l, nonce)) {
                lemma_no_gap(a, l, nonce);
                assert(b.is_pending(TxKey::Lane(l, nonce)));
            }
            if b.is_pending(TxKey::Lane(l, nonce)) {
                lemma_no_gap(b, l, nonce);
                assert(a.is_pending(TxKey::Lane(l, nonce)));
            }
        }
    }
}

/// There are fewer transactions than ids, so no count overflows.
proof fn lemma_ids_counted<T>(pool: Pool<T>, unused: u64)
    requires
        ids_unique(pool),
        unused < pool.next_id <= usize::MAX,
        forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id != unused,
    ensures
        pool.txs.dom().len() < usize::MAX,
        forall|a: Address| #[trigger] named_by(pool.txs, a).len() < usize::MAX,
{
    reveal(ids_unique);
    let keys = pool.txs.dom();
    let ids = keys.map(|key: TxKey| pool.txs[key].id as int);
    let all = vstd::set_lib::set_int_range(0, pool.next_id as int);
    vstd::set_lib::lemma_int_range(0, pool.next_id as int);
    assert(ids.subset_of(all.remove(unused as int)));
    vstd::set_lib::lemma_len_subset(ids, all.remove(unused as int));
    vstd::set_lib::lemma_map_size(keys, ids, |key: TxKey| pool.txs[key].id as int);
    assert forall|a: Address| #[trigger] named_by(pool.txs, a).len() < usize::MAX by {
        vstd::set_lib::lemma_len_subset(named_by(pool.txs, a), keys);
    }
}

proof fn lemma_named_less<T>(txs: Map<TxKey, PooledTx<T>>, key: TxKey)
    ensures
        forall|a: Address| #[trigger] named_by(txs.remove(key), a).len() <= named_by(txs, a).len(),
{
    assert forall|a: Address| #[trigger] named_by(txs.remove(key), a).len() <= named_by(txs, a).len() by {
        assert(named_by(txs.remove(key), a).subset_of(named_by(txs, a)));
        vstd::set_lib::lemma_len_subset(named_by(txs.remove(key), a), named_by(txs, a));
    }
}

/// If the first authorities can't be brought within the limit, neither can all.
proof fn lemma_trim_fails<T>(pool: Pool<T>, new: &Tx<T>, count: nat)
    requires
        count <= 4,
        pool.trim_authorities(*new, count) is Err,
    ensures
        pool.trim_authorities(*new, 4) == pool.trim_authorities(*new, count),
    decreases 4 - count,
{
    if count < 4 {
        assert(pool.trim_authorities(*new, count + 1) == pool.trim_authorities(*new, count));
        lemma_trim_fails(pool, new, count + 1);
    }
}

proof fn lemma_gone_push<T>(
    start: Pool<T>,
    before: Pool<T>,
    after: Pool<T>,
    listed: Seq<Arc<PooledTx<T>>>,
    gone: Arc<PooledTx<T>>,
)
    requires
        is_gone(listed, start, before),
        before.has(*gone),
        after.txs == before.txs.remove(gone.tx.key),
    ensures
        is_gone(listed.push(gone), start, after),
{
    let previous = keys_of(listed);
    let keys = keys_of(listed.push(gone));
    let key = gone.tx.key;
    assert(keys =~= previous.push(key));
    assert(!previous.contains(key));
    assert(keys.no_duplicates()) by {
        assert forall|i: int| 0 <= i < previous.len() implies keys[i] != key by {
            assert(previous.contains(previous[i]));
        }
    }
    assert forall|other: TxKey| #[trigger] keys.contains(other) <==> start.txs.contains_key(other)
        && !after.txs.contains_key(other) by {
        assert(previous.contains(other) || !previous.contains(other));
        if other == key {
            assert(keys[previous.len() as int] == key);
        } else if previous.contains(other) {
            assert(keys[previous.index_of(other)] == other);
        }
    }
}

/// Without the new transaction, what is missing is what was evicted and what it replaced.
proof fn lemma_undo_start<T>(
    before: Pool<T>,
    admitted: Pool<T>,
    trimmed: Pool<T>,
    now: Pool<T>,
    goal: Pool<T>,
    key: TxKey,
    listed: Seq<Arc<PooledTx<T>>>,
    evicted: Evicted<T>,
    replaced: Option<Arc<PooledTx<T>>>,
)
    requires
        is_consistent(before),
        admitted.txs.contains_key(key),
        is_admitted(before, admitted, admitted.txs[key]),
        admitted.txs[key].tx.key == key,
        trimmed.txs.contains_key(key),
        is_gone(listed, admitted, trimmed),
        same_nonces(trimmed, admitted),
        now == trimmed.without(set![key]),
        trimmed.base_fee == before.base_fee,
        trimmed.limits == before.limits,
        trimmed.next_id == admitted.next_id,
        goal == (Pool {
            nonces: match key {
                TxKey::Lane(l, _) if before.nonces.contains_key(l) => before.nonces.insert(l, admitted.nonces[l]),
                _ => before.nonces,
            },
            next_id: admitted.next_id,
            ..before
        }),
        is_removed(before, key, replaced),
        evicted.txs@ == match replaced {
            Some(replaced) => listed.push(replaced),
            None => listed,
        },
        evicted.nonces.len() == evicted.txs.len(),
        forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
            admitted,
            (#[trigger] evicted.txs@[i]).tx.key,
            evicted.nonces@[i],
        ),
    ensures
        is_partial(goal, now, evicted),
{
    let previous = keys_of(listed);
    let keys = keys_of(evicted.txs@);
    assert(now.txs =~= trimmed.txs.remove(key));
    assert(!previous.contains(key));
    match replaced {
        Some(replaced) => {
            assert(keys =~= previous.push(key));
            assert(keys[previous.len() as int] == key);
        },
        None => assert(keys =~= previous),
    }
    assert(keys.no_duplicates()) by {
        assert forall|i: int| 0 <= i < previous.len() implies keys[i] != key by {
            assert(previous.contains(previous[i]));
        }
    }
    assert forall|other: TxKey| #[trigger] keys.contains(other) <==> goal.txs.contains_key(other)
        && !now.txs.contains_key(other) by {
        assert(previous.contains(other) || !previous.contains(other));
        if other != key && previous.contains(other) {
            assert(keys[previous.index_of(other)] == other);
        }
    }
    assert forall|i: int| 0 <= i < evicted.txs.len() implies goal.has(*#[trigger] evicted.txs@[i]) && knows_nonce(
        goal,
        evicted.txs@[i].tx.key,
        evicted.nonces@[i],
    ) by {
        let other = evicted.txs@[i];
        if i < listed.len() {
            assert(other == listed[i]);
            assert(previous[i] == other.tx.key);
            assert(previous.contains(other.tx.key));
            assert(admitted.has(*other));
        }
        if let TxKey::Lane(l, n) = other.tx.key {
            assert(before.txs.contains_key(TxKey::Lane(l, n)));
        }
    }
    assert(same_nonces(now, goal)) by {
        assert forall|l: NonceId| #[trigger] now.nonces.contains_key(l) implies goal.nonces.contains_key(l)
            && goal.nonces[l] == now.nonces[l] by {
            let n = choose|n: u64| #[trigger] now.txs.contains_key(TxKey::Lane(l, n));
            assert(admitted.txs.contains_key(TxKey::Lane(l, n)));
            assert(before.txs.contains_key(TxKey::Lane(l, n)));
            assert(before.nonces.contains_key(l));
            assert(trimmed.nonces.contains_key(l));
            assert(admitted.nonces.contains_key(l) && admitted.nonces[l] == trimmed.nonces[l]);
        }
    }
}

proof fn lemma_put_back<T>(
    goal: Pool<T>,
    before: Pool<T>,
    after: Pool<T>,
    evicted: Evicted<T>,
    stored: Arc<PooledTx<T>>,
    nonce: u64,
)
    requires
        is_gone(evicted.txs@.push(stored), goal, before),
        evicted.nonces.len() == evicted.txs.len(),
        forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
            goal,
            (#[trigger] evicted.txs@[i]).tx.key,
            evicted.nonces@[i],
        ),
        knows_nonce(goal, stored.tx.key, nonce),
        same_nonces(before, goal),
        before.base_fee == goal.base_fee && before.limits == goal.limits && before.next_id == goal.next_id,
        after == with_stored(before, stored, nonce),
    ensures
        is_partial(goal, after, evicted),
{
    let missing = evicted.txs@.push(stored);
    let all = keys_of(missing);
    let keys = keys_of(evicted.txs@);
    let key = stored.tx.key;
    assert(all =~= keys.push(key));
    assert(all[keys.len() as int] == key);
    assert(missing[keys.len() as int] == stored);
    assert(goal.has(*stored));
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < keys.len() && 0 <= j < keys.len() && i != j implies keys[i] != keys[j] by {
            assert(all[i] != all[j]);
        }
    }
    assert forall|i: int| 0 <= i < evicted.txs.len() implies goal.has(*#[trigger] evicted.txs@[i]) by {
        assert(missing[i] == evicted.txs@[i]);
    }
    assert forall|other: TxKey| #[trigger] keys.contains(other) <==> goal.txs.contains_key(other)
        && !after.txs.contains_key(other) by {
        assert(all.contains(other) || !all.contains(other));
        if keys.contains(other) {
            let i = keys.index_of(other);
            assert(all[i] == other && all[i] != all[keys.len() as int]);
        }
        if all.contains(other) && other != key {
            let i = all.index_of(other);
            assert(keys[i] == other);
        }
    }
}

/// Once nothing is missing, the pool is back.
proof fn lemma_put_back_all<T>(goal: Pool<T>, now: Pool<T>, missing: Seq<Arc<PooledTx<T>>>)
    requires
        is_gone(missing, goal, now),
        missing.len() == 0,
    ensures
        now.txs == goal.txs,
{
    assert forall|key: TxKey| #[trigger] goal.txs.contains_key(key) implies now.txs.contains_key(key) by {
        assert(!keys_of(missing).contains(key));
    }
    assert(now.txs =~= goal.txs);
}

} // verus!
