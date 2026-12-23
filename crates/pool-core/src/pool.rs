//! The pool: every transaction indexed by lane, by rank and by authority.

#[cfg(verus_keep_ghost)]
use crate::{authorities::*, lemmas::*, properties::*};
use crate::{best::*, index::*, lane::*, moves::*, spec::*, subpool::*};
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash},
    sync::Arc,
};
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;
use vstd::{prelude::*, slice::slice_subrange};

verus! {

broadcast use group_hash_axioms;

#[verifier::reject_recursive_types(SequenceId)]
#[verifier::reject_recursive_types(S)]
#[verifier::reject_recursive_types(AddressHasher)]
#[verifier::reject_recursive_types(TxHasher)]
pub struct PoolCore<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    lanes: HashMap<SequenceId, Lane<SequenceId, Address, T>, S>,
    pending: Subpool<SequenceId, Address, T>,
    queued: Subpool<SequenceId, Address, T>,
    index: Index<SequenceId, Address, T, S, AddressHasher, TxHasher>,
    base_fee: u64,
    next_id: u64,
    limits: Limits,
    model: Ghost<Pool<SequenceId, Address, T>>,
}

// The invariant

spec fn part<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    pending: bool,
) -> Map<TxKey<SequenceId>, PooledTx<Address, T>> {
    pool.txs.restrict(pool.subpool(pending))
}

/// The transactions that can execute right away, which are all pending.
spec fn ready<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> Set<TxKey<SequenceId>> {
    pool.txs.dom().filter(
        |key: TxKey<SequenceId>|
            match key {
                TxKey::Lane(l, nonce) => pool.nonces[l] == nonce,
                TxKey::Unordered(_) => true,
            },
    )
}

spec fn lane_matches<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, lane: Lane<SequenceId, Address, T>) -> bool {
    &&& lane.wf()
    &&& lane.txs.len() > 0
    &&& is_keyed(l, lane.txs@)
    &&& pool.nonces.contains_key(l)
    &&& pool.nonces[l] == lane.nonce
    &&& forall|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(lane.txs@, n)
    &&& forall|i: int| 0 <= i < lane.txs.len() ==> pool.txs[TxKey::Lane(l, (#[trigger] lane.txs@[i]).nonce)]
        == pooled(lane.txs@[i])
}

spec fn lanes_match<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lanes: Map<SequenceId, Lane<SequenceId, Address, T>>,
) -> bool {
    &&& forall|l: SequenceId| #[trigger] pool.nonces.contains_key(l) <==> lanes.contains_key(l)
    &&& forall|l: SequenceId| #[trigger] lanes.contains_key(l) ==> lane_matches(pool, l, lanes[l])
    &&& forall|l: SequenceId, n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) ==> lanes.contains_key(l)
}

#[verifier::opaque]
spec fn ids_unique<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>) -> bool {
    &&& forall|key: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id < pool.next_id
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
}

impl<SequenceId, Address, T, S, AddressHasher, TxHasher> View for PoolCore<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    type V = Pool<SequenceId, Address, T>;

    closed spec fn view(&self) -> Self::V {
        self.model@
    }
}

impl<
    SequenceId: Copy + Eq + Hash,
    Address: Copy + Eq + Hash,
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> PoolCore<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<SequenceId>()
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
    }
}

/// This is what the pool had under the key.
pub open spec fn is_removed<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
    removed: Option<Arc<Stored<SequenceId, Address, T>>>,
) -> bool {
    match removed {
        Some(stored) => stored.key == key && before.has(*stored),
        None => !before.txs.contains_key(key),
    }
}

spec fn same_other_lanes<SequenceId, Address, T>(
    a: Pool<SequenceId, Address, T>,
    b: Pool<SequenceId, Address, T>,
    l: SequenceId,
) -> bool {
    &&& same_outside(a.txs, b.txs, l)
    &&& forall|other: SequenceId|
        #![trigger a.nonces.contains_key(other)]
        #![trigger b.nonces.contains_key(other)]
        other != l ==> (a.nonces.contains_key(other) <==> b.nonces.contains_key(other)) && (a.nonces.contains_key(
            other,
        ) ==> a.nonces[other] == b.nonces[other])
}

proof fn lemma_lanes_used<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, lanes: Map<SequenceId, Lane<SequenceId, Address, T>>)
    requires
        lanes_match(pool, lanes),
    ensures
        forall|l: SequenceId| #[trigger] pool.nonces.contains_key(l) ==> exists|n: u64| #[trigger]
            pool.txs.contains_key(TxKey::Lane(l, n)),
{
    assert forall|l: SequenceId| #[trigger] pool.nonces.contains_key(l) implies exists|n: u64| #[trigger]
        pool.txs.contains_key(TxKey::Lane(l, n)) by {
        assert(lanes.contains_key(l));
        assert(has_nonce(lanes[l].txs@, lanes[l].txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(l, lanes[l].txs@[0].nonce)));
    }
}

proof fn lemma_no_gap<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, nonce: u64)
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

proof fn lemma_is_pending<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, lane: Lane<SequenceId, Address, T>)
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
proof fn lemma_settled<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    lanes: Map<SequenceId, Lane<SequenceId, Address, T>>,
    l: SequenceId,
    lane: Option<Lane<SequenceId, Address, T>>,
    noted: Subpool<SequenceId, Address, T>,
    pending: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    queued: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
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
    assert forall|other: SequenceId| #[trigger] lanes_after.contains_key(other) implies lane_matches(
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
    assert forall|l: SequenceId| #[trigger] after.nonces.contains_key(l) <==> lanes_after.contains_key(l) by {
        assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
    }
    assert forall|other: SequenceId, n: u64| #[trigger] after.txs.contains_key(
        TxKey::Lane(other, n),
    ) implies lanes_after.contains_key(other) by {
        if other != l {
            assert(before.txs.contains_key(TxKey::Lane(other, n)));
        }
    }
    assert forall|key: TxKey<SequenceId>| !in_lane(key, l) && #[trigger] before.txs.contains_key(key) implies before.is_pending(key)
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
    assert forall|which: bool, key: TxKey<SequenceId>| #[trigger] part(after, which).contains_key(key) <==> (if which {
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
    assert forall|which: bool, key: TxKey<SequenceId>| #[trigger] part(after, which).contains_key(key) implies part(after, which)[key]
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
    assert(queued =~= part(after, false));
    assert forall|key: TxKey<SequenceId>| #[trigger] noted.ready().contains(key) <==> ready(after).contains(key) by {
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
proof fn lemma_noted<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    l: SequenceId,
    lane: Lane<SequenceId, Address, T>,
    pending: Subpool<SequenceId, Address, T>,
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
proof fn lemma_lanes_kept<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    lanes: Map<SequenceId, Lane<SequenceId, Address, T>>,
)
    requires
        lanes_match(before, lanes),
        after.nonces == before.nonces,
        forall|l: SequenceId, n: u64|
            #![trigger before.txs.contains_key(TxKey::Lane(l, n))]
            #![trigger after.txs.contains_key(TxKey::Lane(l, n))]
            (before.txs.contains_key(TxKey::Lane(l, n)) <==> after.txs.contains_key(TxKey::Lane(l, n)))
                && (before.txs.contains_key(TxKey::Lane(l, n)) ==> before.txs[TxKey::Lane(l, n)]
                == after.txs[TxKey::Lane(l, n)]),
    ensures
        lanes_match(after, lanes),
        forall|key: TxKey<SequenceId>|
            #![trigger before.is_pending(key)]
            #![trigger after.is_pending(key)]
            before.is_pending(key) == after.is_pending(key),
{
    assert forall|key: TxKey<SequenceId>| true implies #[trigger] before.is_pending(key) == after.is_pending(key) by {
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
    assert forall|l: SequenceId| #[trigger] lanes.contains_key(l) implies lane_matches(after, l, lanes[l]) by {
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
proof fn lemma_without<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lanes: Map<SequenceId, Lane<SequenceId, Address, T>>,
    l: SequenceId,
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
    assert forall|other: SequenceId| #[trigger] pool.nonces.contains_key(other) && other != l implies after.nonces.contains_key(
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
proof fn lemma_without_absent<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    lanes: Map<SequenceId, Lane<SequenceId, Address, T>>,
    key: TxKey<SequenceId>,
)
    requires
        lanes_match(pool, lanes),
        !pool.txs.contains_key(key),
    ensures
        pool.without(set![key]) == pool,
{
    let after = pool.without(set![key]);
    assert(after.txs =~= pool.txs);
    assert forall|l: SequenceId| #[trigger] pool.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
        let lane = lanes[l];
        assert(lane_matches(pool, l, lane));
        assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
    }
    assert(after.nonces =~= pool.nonces);
}

proof fn lemma_parts_distinct<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>)
    requires
        ids_unique(pool),
    ensures
        ids_distinct(part(pool, true), part(pool, false)),
        ids_distinct(part(pool, false), part(pool, true)),
{
    reveal(ids_unique);
    reveal(ids_distinct);
}

proof fn lemma_taken<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Lane<SequenceId, Address, T>,
    lane: Lane<SequenceId, Address, T>,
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

proof fn lemma_lane_len<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, lane: Lane<SequenceId, Address, T>)
    requires
        lane_matches(pool, l, lane),
    ensures
        pool.lane(l).len() == lane.txs.len(),
{
    let keys = lane.txs@.map_values(|entry: LaneTx<SequenceId, Address, T>| TxKey::Lane(l, entry.nonce));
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
        assert forall|key: TxKey<SequenceId>| #[trigger] pool.lane(l).contains(key) implies keys.to_set().contains(key) by {
            let n = key->Lane_1;
            assert(pool.txs.contains_key(TxKey::Lane(l, n)));
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(keys[i] == key);
        }
        assert forall|key: TxKey<SequenceId>| #[trigger] keys.to_set().contains(key) implies pool.lane(l).contains(key) by {
            let i = keys.index_of(key);
            assert(has_nonce(lane.txs@, lane.txs@[i].nonce));
            assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[i].nonce)));
        }
    }
    keys.unique_seq_to_set();
}

proof fn lemma_lane_end<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, lane: Lane<SequenceId, Address, T>)
    requires
        lane_matches(pool, l, lane),
    ensures
        pool.lane_end(l) == lane.txs@[lane.txs.len() - 1].nonce,
{
    let end = lane.txs@[lane.txs.len() - 1].nonce;
    assert(pool.is_lane_end(l, end)) by {
        assert(has_nonce(lane.txs@, end));
        assert forall|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) implies n <= end by {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            if i < lane.txs.len() - 1 {
                assert(lane.txs@[i].nonce < end);
            }
        }
    }
    let other = pool.lane_end(l);
    assert(pool.is_lane_end(l, other));
    assert(pool.txs.contains_key(TxKey::Lane(l, other)));
    assert(pool.txs.contains_key(TxKey::Lane(l, end)));
}

/// The index of the first blocking authority is the specified one.
proof fn lemma_blocking<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    room: Pool<SequenceId, Address, T>,
    tx: Tx<Address, T>,
    key: TxKey<SequenceId>,
    freed: Option<&Tx<Address, T>>,
    index: Option<usize>,
)
    requires
        match freed {
            Some(freed) => pool.txs.contains_key(key) && pool.txs[key].tx == *freed && room.txs == pool.txs.remove(key),
            None => room.txs == pool.txs,
        },
        match index {
            Some(i) => i < 4 && blocks_without(pool.txs, tx, freed, room.limits.max_txs_per_authority, i as int) && forall|
                j: int,
            |
                0 <= j < i ==> !blocks_without(pool.txs, tx, freed, room.limits.max_txs_per_authority, j),
            None => forall|j: int| 0 <= j < 4 ==> !blocks_without(pool.txs, tx, freed, room.limits.max_txs_per_authority, j),
        },
    ensures
        room.is_blocked(tx) <==> index is Some,
        index matches Some(i) ==> tx.authorities[i as int] == Some(room.first_blocking(tx)),
        index is None ==> forall|a: Address| #[trigger] names(tx, a) ==> named_by(room.txs, a).len()
            < room.limits.max_txs_per_authority,
{
    let max = room.limits.max_txs_per_authority;
    assert forall|j: int| 0 <= j < 4 && #[trigger] tx.authorities[j] is Some implies room.blocks(
        tx,
        tx.authorities[j]->0,
    ) == blocks_without(pool.txs, tx, freed, max, j) by {
        let a = tx.authorities[j]->0;
        assert(tx.authorities@[j] == Some(a));
        assert(room.named_by(a) =~= named_by(room.txs, a));
        if freed is Some {
            lemma_named_by_remove(pool.txs, key, a);
        }
    }
    assert forall|a: Address| #[trigger] names(tx, a) implies exists|j: int| 0 <= j < 4 && #[trigger] tx.authorities[j] == Some(a) by {
        let j = tx.authorities@.index_of(Some(a));
        assert(tx.authorities[j] == Some(a));
    }
    match index {
        Some(i) => {
            let i = i as int;
            assert(tx.authorities[i] is Some);
            assert(room.blocks(tx, tx.authorities[i]->0));
            assert(room.is_first_blocking(tx, i));
            let first = choose|i: int| room.is_first_blocking(tx, i);
            assert(room.is_first_blocking(tx, first));
            assert(tx.authorities[first] is Some);
        },
        None => {
            assert forall|a: Address| #[trigger] names(tx, a) implies named_by(room.txs, a).len() < max && !room.blocks(
                tx,
                a,
            ) by {
                let j = choose|j: int| 0 <= j < 4 && #[trigger] tx.authorities[j] == Some(a);
                assert(!blocks_without(pool.txs, tx, freed, max, j));
                assert(room.named_by(a) =~= named_by(room.txs, a));
            }
            assert forall|a: Address| !#[trigger] room.blocks(tx, a) by {
                assert(names(tx, a) || !names(tx, a));
            }
        },
    }
}

/// The names a pooled transaction counts against are counted.
proof fn lemma_counted<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    key: TxKey<SequenceId>,
    tx: Tx<Address, T>,
)
    requires
        txs.contains_key(key),
        txs[key].tx == tx,
    ensures
        forall|a: Address| #[trigger] names(tx, a) ==> named_by(txs, a).len() > 0,
{
    assert forall|a: Address| #[trigger] names(tx, a) implies named_by(txs, a).len() > 0 by {
        assert(named_by(txs, a).contains(key));
    }
}

impl<
    SequenceId: Copy + Eq + Hash,
    Address: Copy + Eq + Hash,
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
> PoolCore<SequenceId, Address, T, S, AddressHasher, TxHasher> {
    pub fn new(limits: Limits) -> (pool: Self)
        requires
            is_lawful_key::<SequenceId>(),
            is_lawful_key::<Address>(),
            is_lawful_key::<TxHash>(),
            builds_valid_hashers::<S>(),
            builds_valid_hashers::<AddressHasher>(),
            builds_valid_hashers::<TxHasher>(),
        ensures
            pool.wf(),
            pool@ == Pool::<SequenceId, Address, T>::empty(limits),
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

    /// Takes out the transactions with these hashes, which can leave later ones of their lanes queued.
    pub fn remove(&mut self, hashes: &[TxHash]) -> (removed: Removed<SequenceId, Address, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(hashes@.to_set()),
            ({
                let kept = old(self)@.without(old(self)@.keys_of_hashes(hashes@.to_set()));
                &&& lists_removed(removed.removed@, old(self)@, kept)
                &&& lists_removed(removed.evicted@, kept, final(self)@)
            }),
    {
        let mut removed = Vec::with_capacity(hashes.len());
        let ghost start = self@;
        let mut i = 0;
        proof {
            assert(start.without(start.keys_of_hashes(hashes@.take(0).to_set())).txs =~= start.txs);
            lemma_lanes_used(start, self.lanes@);
            assert(start.without(start.keys_of_hashes(hashes@.take(0).to_set())).nonces =~= start.nonces);
        }
        while i < hashes.len()
            invariant
                self.wf(),
                i <= hashes.len(),
                self@ == start.without(start.keys_of_hashes(hashes@.take(i as int).to_set())),
                is_gone(removed@, start, self@),
            decreases hashes.len() - i,
        {
            proof {
                self.index.lemma_unique();
            }
            let ghost before = self@;
            let ghost previous = keys_of(removed@);
            let ghost keys = start.keys_of_hashes(hashes@.take(i as int).to_set());
            let ghost more = start.keys_of_hashes(hashes@.take(i + 1).to_set());
            proof {
                assert(hashes@.take(i + 1) =~= hashes@.take(i as int).push(hashes@[i as int]));
                assert forall|h: TxHash| #[trigger] hashes@.take(i + 1).to_set().contains(h) <==> hashes@.take(i as int).to_set().contains(h)
                    || h == hashes@[i as int] by {
                    let a = hashes@.take(i as int);
                    let b = hashes@.take(i + 1);
                    if a.contains(h) {
                        assert(b[a.index_of(h)] == h);
                    }
                    if b.contains(h) && h != hashes@[i as int] {
                        assert(a[b.index_of(h)] == h);
                    }
                    assert(b[i as int] == hashes@[i as int]);
                }
                assert forall|k: TxKey<SequenceId>| #[trigger] more.contains(k) <==> keys.contains(k)
                    || start.txs.contains_key(k) && start.txs[k].tx.hash == hashes@[i as int] by {
                    assert(hashes@.take(i + 1).to_set().contains(start.txs[k].tx.hash) || true);
                }
            }
            if let Some(stored) = self.index.get(&hashes[i]) {
                let key = stored.key;
                if let Some(stored) = self.take(key) {
                    removed.push(stored);
                }
                proof {
                    assert forall|k: TxKey<SequenceId>| #[trigger] more.contains(k) implies keys.insert(key).contains(k) by {
                        if !keys.contains(k) {
                            assert(before.txs.contains_key(k));
                            assert(before.txs[k].tx.hash == before.txs[key].tx.hash);
                        }
                    }
                    assert(more =~= keys.insert(key));
                    lemma_without_twice(start, keys, key);
                    let now = keys_of(removed@);
                    assert(now =~= previous.push(key));
                    assert(!previous.contains(key));
                    assert(now.no_duplicates()) by {
                        assert forall|j: int| 0 <= j < previous.len() implies now[j] != key by {
                            assert(previous.contains(previous[j]));
                        }
                    }
                    assert forall|k: TxKey<SequenceId>| #[trigger] now.contains(k) <==> start.txs.contains_key(k)
                        && !self@.txs.contains_key(k) by {
                        assert(previous.contains(k) || !previous.contains(k));
                        if k == key {
                            assert(now[previous.len() as int] == key);
                        } else if previous.contains(k) {
                            assert(now[previous.index_of(k)] == k);
                        }
                    }
                }
            } else {
                assert forall|k: TxKey<SequenceId>| #[trigger] more.contains(k) implies keys.contains(k) by {
                    if !keys.contains(k) {
                        assert(before.txs.contains_key(k));
                    }
                }
                assert(more =~= keys);
            }
            i = i + 1;
        }
        assert(hashes@.take(hashes.len() as int) =~= hashes@);
        let evicted = self.discard();
        Removed { removed, evicted }
    }

    fn take(&mut self, key: TxKey<SequenceId>) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![key]),
            is_removed(old(self)@, key, removed),
    {
        match key {
            TxKey::Lane(l, nonce) => self.remove_from_lane(l, nonce),
            TxKey::Unordered(id) => self.remove_unordered(id),
        }
    }

    fn remove_unordered(&mut self, id: SequenceId) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(set![TxKey::Unordered(id)]),
            is_removed(old(self)@, TxKey::Unordered(id), removed),
    {
        let ghost key = TxKey::<SequenceId>::Unordered(id);
        let ghost before = self@;
        let ghost after = before.without(set![key]);
        proof {
            assert(before.txs.contains_key(TxKey::Unordered(id)) <==> part(before, true).contains_key(key));
        }
        let Some(stored) = self.index.remove_unordered(&id) else {
            proof {
                lemma_without_absent(before, self.lanes@, key);
            }
            return None;
        };
        self.pending.remove(&stored, self.base_fee);
        proof {
            assert(after.txs =~= before.txs.remove(key));
            assert forall|l: SequenceId| #[trigger] before.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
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

    fn remove_from_lane(&mut self, l: SequenceId, nonce: u64) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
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

    /// What is displaced by the transaction and the lane's next nonce, if it can be added.
    fn admit(
        &self,
        l: SequenceId,
        nonce: u64,
        tx: &Tx<Address, T>,
        state_nonce: u64,
    ) -> (admitted: Result<(Option<u64>, u64), Reject<Address>>)
        requires
            self.wf(),
        ensures
            match admitted {
                Ok((displaced, next)) => {
                    let room = self@.make_room(l, displaced, self@.next_nonce(l, nonce, state_nonce));
                    &&& displaced == self@.displaced(l, nonce, *tx, state_nonce)
                    &&& next == if self@.nonces.contains_key(l) && self@.nonces[l] > state_nonce {
                        self@.nonces[l]
                    } else {
                        state_nonce
                    }
                    &&& self@.accept(l, nonce, *tx, state_nonce) == Ok::<_, Reject<Address>>(
                        room.with(TxKey::Lane(l, nonce), *tx),
                    )
                    &&& self.next_id < u64::MAX
                    &&& !self@.has_hash(tx.hash)
                    &&& forall|a: Address| #[trigger] names(*tx, a) ==> named_by(room.txs, a).len() < usize::MAX
                },
                Err(reject) => self@.accept(l, nonce, *tx, state_nonce) == Err::<Pool<SequenceId, Address, T>, _>(
                    reject,
                ),
            },
    {
        if self.index.get(&tx.hash).is_some() {
            return Err(Reject::AlreadyImported);
        }
        if nonce < state_nonce {
            return Err(Reject::StaleNonce);
        }
        let ghost pool = self@;
        let ghost key = TxKey::Lane(l, nonce);
        let lane = self.lanes.get(&l);
        let mut next = state_nonce;
        let mut index = 0;
        let mut replaces = false;
        let mut count = 0;
        proof {
            assert(pool.txs.contains_key(TxKey::Lane(l, nonce)) ==> self.lanes@.contains_key(l));
            assert(pool.nonces.contains_key(l) <==> self.lanes@.contains_key(l));
            if lane is None {
                assert(pool.lane(l) =~= Set::empty()) by {
                    assert forall|key: TxKey<SequenceId>| !#[trigger] pool.lane(l).contains(key) by {
                        if pool.lane(l).contains(key) {
                            assert(pool.txs.contains_key(TxKey::Lane(l, key->Lane_1)));
                        }
                    }
                }
            }
        }
        if let Some(lane) = lane {
            proof {
                assert(lane_matches(pool, l, *lane));
                lemma_lane_len(pool, l, *lane);
                lemma_lane_end(pool, l, *lane);
            }
            if lane.nonce > next {
                next = lane.nonce;
            }
            count = lane.txs.len();
            let found = lane.find(nonce);
            index = found.0;
            replaces = found.1;
        }
        if nonce > state_nonce && count >= self.limits.max_txs_per_lane {
            return Err(Reject::LaneFull);
        }
        let replaced = match lane {
            Some(lane) if replaces => Some(&lane.txs[index].stored.pooled.tx),
            _ => None,
        };
        proof {
            if replaces {
                let lane = lane->0;
                assert(pool.txs[TxKey::Lane(l, lane.txs@[index as int].nonce)] == pooled(lane.txs@[index as int]));
                assert(has_nonce(lane.txs@, nonce));
            }
            assert(pool.txs.contains_key(TxKey::Lane(l, nonce)) <==> replaces);
        }
        if let Some(replaced) = replaced {
            if self.is_underpriced(tx, replaced) {
                return Err(Reject::Underpriced);
            }
        }
        let mut displaced = if replaces { Some(nonce) } else { None };
        proof {
            if let Some(lane) = lane {
                lemma_without(pool, self.lanes@, l, nonce);
                if replaces {
                    assert(pool.txs[TxKey::Lane(l, lane.txs@[index as int].nonce)] == pooled(lane.txs@[index as int]));
                    assert(has_nonce(lane.txs@, nonce));
                    assert(pool.txs.contains_key(TxKey::Lane(l, nonce)));
                    assert(pool.txs[key].tx == *replaced->0);
                    lemma_counted(pool.txs, key, *replaced->0);
                }
            }
        }
        let blocked = self.index.first_blocking(tx, replaced, self.limits.max_txs_per_authority);
        let ghost known = pool.next_nonce(l, nonce, state_nonce);
        let ghost room = pool.make_room(l, displaced, known);
        proof {
            lemma_blocking(pool, room, *tx, key, replaced, blocked);
            lemma_blocking(
                pool,
                if replaces {
                    pool.without(set![key])
                } else {
                    pool
                },
                *tx,
                key,
                replaced,
                blocked,
            );
        }
        if let Some(blocked) = blocked {
            if let Some(lane) = lane {
                proof {
                    lemma_fills_gap(pool, l, *lane, nonce, index as int, replaces);
                }
                if nonce == state_nonce && !replaces && index == 0 && lane.pending == 0 {
                    let end = &lane.txs[lane.txs.len() - 1];
                    let ghost end_key = TxKey::Lane(l, end.nonce);
                    proof {
                        assert(has_nonce(lane.txs@, end.nonce));
                        assert(pool.txs.contains_key(TxKey::Lane(l, end.nonce)));
                        assert(pool.txs[TxKey::Lane(l, lane.txs@[lane.txs.len() - 1].nonce)] == pooled(
                            lane.txs@[lane.txs.len() - 1],
                        ));
                        lemma_counted(pool.txs, end_key, pooled(*end).tx);
                        lemma_without(pool, self.lanes@, l, end.nonce);
                    }
                    let still_blocked = self.index.first_blocking(
                        tx,
                        Some(&end.stored.pooled.tx),
                        self.limits.max_txs_per_authority,
                    );
                    proof {
                        lemma_blocking(
                            pool,
                            pool.without(set![end_key]),
                            *tx,
                            end_key,
                            Some(&end.stored.pooled.tx),
                            still_blocked,
                        );
                        lemma_blocking(
                            pool,
                            pool.make_room(l, Some(end.nonce), known),
                            *tx,
                            end_key,
                            Some(&end.stored.pooled.tx),
                            still_blocked,
                        );
                    }
                    if still_blocked.is_none() {
                        displaced = Some(end.nonce);
                    }
                }
            }
            if replaces || displaced.is_none() {
                assert(displaced == pool.displaced(l, nonce, *tx, state_nonce));
                return Err(Reject::AuthorityFull(tx.authorities[blocked].unwrap()));
            }
        }
        assert(displaced == pool.displaced(l, nonce, *tx, state_nonce));
        if self.next_id == u64::MAX {
            return Err(Reject::OutOfIds);
        }
        Ok((displaced, next))
    }

    fn is_underpriced(&self, tx: &Tx<Address, T>, replaced: &Tx<Address, T>) -> (underpriced: bool)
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

    fn insert(&mut self, l: SequenceId, nonce: u64, next: u64, tx: Tx<Address, T>) -> (added: Added<SequenceId, Address, T>)
        requires
            old(self).wf(),
            old(self)@.next_id < u64::MAX,
            old(self)@.nonces.contains_key(l) ==> old(self)@.nonces[l] <= next,
            !old(self)@.has_hash(tx.hash),
            forall|a: Address| #[trigger] names(tx, a) ==> named_by(
                old(self)@.txs.remove(TxKey::Lane(l, nonce)),
                a,
            ).len() < usize::MAX,
        ensures
            final(self).wf(),
            final(self)@ == (Pool { nonces: old(self)@.nonces.insert(l, next), ..old(self)@ }).with(
                TxKey::Lane(l, nonce),
                tx,
            ),
            added.stored.key == TxKey::Lane(l, nonce),
            final(self)@.has(*added.stored),
            added.pending == final(self)@.is_pending(TxKey::Lane(l, nonce)),
            is_removed(old(self)@, TxKey::Lane(l, nonce), added.displaced),
            lists(
                added.promoted@,
                final(self)@,
                l,
                |key: TxKey<SequenceId>| key != TxKey::Lane(l, nonce) && is_promoted(old(self)@, final(self)@, key),
            ),
    {
        let key = TxKey::Lane(l, nonce);
        let id = self.next_id;
        let ghost before = self@;
        let ghost after = (Pool { nonces: before.nonces.insert(l, next), ..before }).with(key, tx);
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
            assert(ids_below(self.pending@, id) && ids_below(self.queued@, id)) by {
                reveal(ids_unique);
            }
        }
        let (index, replaces) = lane.find(nonce);
        let mut displaced = None;
        proof {
            assert(before.txs.contains_key(TxKey::Lane(l, nonce)) <==> replaces);
        }
        if replaces {
            proof {
                assert(before.txs[TxKey::Lane(l, whole.txs@[index as int].nonce)] == pooled(whole.txs@[index as int]));
            }
            let replaced = &lane.txs[index].stored;
            self.index.remove(replaced);
            displaced = Some(replaced.clone());
        } else {
            assert(before.txs.remove(key) =~= before.txs);
        }
        let stored = Arc::new(Stored { key, pooled: PooledTx { tx, id } });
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
        self.next_id = id + 1;
        assert(self.lanes@ =~= lanes.insert(l, lane));
        Added { stored, pending, displaced, promoted, evicted: Vec::new() }
    }

    /// Adds a transaction of a lane, or replaces the one with its nonce.
    pub fn add(
        &mut self,
        lane: SequenceId,
        nonce: u64,
        tx: Tx<Address, T>,
        state_nonce: u64,
    ) -> (result: Result<Added<SequenceId, Address, T>, Reject<Address>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self)@.add(lane, nonce, tx, state_nonce) == match result {
                Ok(_) => Ok(final(self)@),
                Err(reject) => Err(reject),
            },
            result is Err ==> final(self)@ == old(self)@,
            result matches Ok(added) ==> {
                let key = TxKey::Lane(lane, nonce);
                let accepted = old(self)@.accept(lane, nonce, tx, state_nonce)->Ok_0;
                &&& added.stored.key == key && accepted.has(*added.stored)
                &&& added.pending == accepted.is_pending(key)
                &&& match old(self)@.displaced(lane, nonce, tx, state_nonce) {
                    Some(n) => is_removed(old(self)@, TxKey::Lane(lane, n), added.displaced),
                    None => added.displaced is None,
                }
                &&& lists(
                    added.promoted@,
                    accepted,
                    lane,
                    |other: TxKey<SequenceId>| other != key && is_promoted(old(self)@, accepted, other),
                )
                &&& lists_removed(added.evicted@, accepted, final(self)@)
            },
    {
        let mut added = self.accept(lane, nonce, tx, state_nonce)?;
        added.evicted = self.discard();
        Ok(added)
    }

    fn accept(
        &mut self,
        lane: SequenceId,
        nonce: u64,
        tx: Tx<Address, T>,
        state_nonce: u64,
    ) -> (result: Result<Added<SequenceId, Address, T>, Reject<Address>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match result {
                Ok(added) => {
                    let key = TxKey::Lane(lane, nonce);
                    &&& old(self)@.accept(lane, nonce, tx, state_nonce) == Ok::<_, Reject<Address>>(
                        final(self)@,
                    )
                    &&& added.stored.key == key && final(self)@.has(*added.stored)
                    &&& added.pending == final(self)@.is_pending(key)
                    &&& match old(self)@.displaced(lane, nonce, tx, state_nonce) {
                        Some(n) => is_removed(old(self)@, TxKey::Lane(lane, n), added.displaced),
                        None => added.displaced is None,
                    }
                    &&& lists(
                        added.promoted@,
                        final(self)@,
                        lane,
                        |other: TxKey<SequenceId>| other != key && is_promoted(old(self)@, final(self)@, other),
                    )
                },
                Err(reject) => {
                    &&& old(self)@.accept(lane, nonce, tx, state_nonce) == Err::<Pool<SequenceId, Address, T>, _>(
                        reject,
                    )
                    &&& final(self)@ == old(self)@
                },
            },
    {
        let ghost before = self@;
        let ghost lanes = self.lanes@;
        let ghost key = TxKey::Lane(lane, nonce);
        let (displaced, next) = match self.admit(lane, nonce, &tx, state_nonce) {
            Ok(admitted) => admitted,
            Err(reject) => {
                return Err(reject);
            },
        };
        let ghost room = before.make_room(lane, displaced, before.next_nonce(lane, nonce, state_nonce));
        let mut evicted = None;
        proof {
            assert(before.txs.contains_key(TxKey::Lane(lane, nonce)) ==> lanes.contains_key(lane));
            assert(before.nonces.contains_key(lane) <==> lanes.contains_key(lane));
            if lanes.contains_key(lane) {
                lemma_without(before, lanes, lane, nonce);
            }
        }
        if let Some(end) = displaced {
            if end != nonce {
                assert(before.fills_gap(lane, nonce));
                proof {
                    lemma_without(before, lanes, lane, end);
                }
                evicted = self.remove_from_lane(lane, end);
            }
        }
        let ghost mid = self@;
        proof {
            assert(room.txs.remove(key) =~= mid.txs.remove(key));
            assert forall|a: Address| #[trigger] names(tx, a) implies named_by(mid.txs.remove(key), a).len() < usize::MAX by {
                if mid.txs.contains_key(key) {
                    assert(room.txs =~= mid.txs.remove(key));
                } else {
                    assert(room.txs =~= mid.txs.remove(key));
                }
            }
        }
        let mut added = self.insert(lane, nonce, next, tx);
        let ghost inserted = self@;
        if nonce < next {
            self.lower(lane, state_nonce);
            added.pending = self.is_lane_tx_pending(lane, nonce);
            proof {
                assert(added.pending == self@.is_pending(key)) by {
                    assert(self@.txs.contains_key(key));
                }
                assert forall|n: u64| n != nonce implies !(#[trigger] is_promoted(mid, inserted, TxKey::Lane(lane, n)))
                    && !is_promoted(mid, self@, TxKey::Lane(lane, n)) by {
                    lemma_lowered(mid, inserted, self@, lane, nonce, n);
                }
            }
        }
        proof {
            assert(self@.txs =~= room.with(key, tx).txs);
            assert(self@.nonces =~= room.nonces);
            assert(self@ == room.with(key, tx));
            assert forall|n: u64| true implies #[trigger] is_promoted(mid, self@, TxKey::Lane(lane, n)) == is_promoted(
                before,
                self@,
                TxKey::Lane(lane, n),
            ) || TxKey::Lane(lane, n) == key by {
                if mid != before {
                    lemma_still_queued(before, mid, self@, lane, displaced->0, nonce, n);
                }
            }
        }
        if evicted.is_some() {
            added.displaced = evicted;
        }
        Ok(added)
    }

    /// Sets the lane back to an earlier nonce.
    fn lower(&mut self, l: SequenceId, nonce: u64)
        requires
            old(self).wf(),
            old(self)@.nonces.contains_key(l),
            nonce <= old(self)@.nonces[l],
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

    /// Adds a transaction that executes in any order.
    pub fn add_unordered(&mut self, id: SequenceId, tx: Tx<Address, T>) -> (result: Result<
        Added<SequenceId, Address, T>,
        Reject<Address>,
    >)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self)@.add_unordered(id, tx) == match result {
                Ok(_) => Ok(final(self)@),
                Err(reject) => Err(reject),
            },
            result is Err ==> final(self)@ == old(self)@,
            result matches Ok(added) ==> {
                let accepted = old(self)@.accept_unordered(id, tx)->Ok_0;
                &&& added.stored.key == TxKey::Unordered(id) && accepted.has(*added.stored)
                &&& added.pending && added.displaced is None && added.promoted@.len() == 0
                &&& lists_removed(added.evicted@, accepted, final(self)@)
            },
    {
        let stored = self.accept_unordered(id, tx)?;
        let evicted = self.discard();
        Ok(Added { stored, pending: true, displaced: None, promoted: Vec::new(), evicted })
    }

    fn accept_unordered(&mut self, sequence: SequenceId, tx: Tx<Address, T>) -> (result: Result<
        Arc<Stored<SequenceId, Address, T>>,
        Reject<Address>,
    >)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self)@.accept_unordered(sequence, tx) == match result {
                Ok(_) => Ok(final(self)@),
                Err(reject) => Err(reject),
            },
            result is Err ==> final(self)@ == old(self)@,
            result matches Ok(stored) ==> stored.key == TxKey::Unordered(sequence) && final(self)@.has(*stored),
    {
        let id = self.next_id;
        let key = TxKey::Unordered(sequence);
        let ghost before = self@;
        let ghost after = before.with(key, tx);
        if self.index.get(&tx.hash).is_some() || self.index.get_unordered(&sequence).is_some() {
            return Err(Reject::AlreadyImported);
        }
        let blocked = self.index.first_blocking(&tx, None, self.limits.max_txs_per_authority);
        proof {
            lemma_blocking(before, before, tx, key, None, blocked);
        }
        if let Some(blocked) = blocked {
            return Err(Reject::AuthorityFull(tx.authorities[blocked].unwrap()));
        }
        if id == u64::MAX {
            return Err(Reject::OutOfIds);
        }
        proof {
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            assert(forall|other: TxKey<SequenceId>| #[trigger] self.pending@.contains_key(other) ==> self.pending@[other].id
                != id) by {
                reveal(ids_unique);
            }
        }
        let stored = Arc::new(Stored { key, pooled: PooledTx { tx, id } });
        self.index.insert(&stored);
        self.pending.insert(&stored, true, self.base_fee);
        self.next_id = id + 1;
        proof {
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true).insert(key, PooledTx { tx, id }));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before).insert(key));
            self.model@ = after;
        }
        Ok(stored)
    }

    /// Follows the chain: drops what is executed or outdated and moves what that connects or
    /// strands. What the result lists is only proved if no sequence is given twice.
    pub fn update(&mut self, nonces: Vec<(SequenceId, u64)>) -> (updated: Updated<SequenceId, Address, T>)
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
                distinct ==> forall|key: TxKey<SequenceId>| (forall|j: int| 0 <= j < i ==> (#[trigger] nonces@[j]).0 != sequence_of(key))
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
                    assert forall|key: TxKey<SequenceId>| sequence_of(key) == id implies #[trigger] is_same_at(start, before, key) by {
                        assert forall|j: int| 0 <= j < i implies (#[trigger] nonces@[j]).0 != sequence_of(key) by {
                            assert(nonces@[i as int].0 == id);
                        }
                    }
                    lemma_step(start, before, self@, id, mined_before, mined@, promoted_before, promoted@);
                    assert forall|key: TxKey<SequenceId>| (forall|j: int| 0 <= j < i + 1 ==> (#[trigger] nonces@[j]).0 != sequence_of(key))
                    implies #[trigger] is_same_at(start, self@, key) by {
                        assert(nonces@[i as int].0 != sequence_of(key));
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
        let evicted = self.discard();
        Updated { mined, promoted, evicted }
    }

    /// Adds what it takes out to mined, and what becomes pending to promoted.
    fn set_nonce(
        &mut self,
        id: SequenceId,
        nonce: u64,
        mined: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
        promoted: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
    )
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_nonce(id, nonce),
            is_extended(old(mined)@, final(mined)@, |more: Seq<Arc<Stored<SequenceId, Address, T>>>| is_gone(more, old(self)@, final(self)@)),
            is_extended(old(promoted)@, final(promoted)@, |more: Seq<Arc<Stored<SequenceId, Address, T>>>| lists_promoted(more, old(self)@, final(self)@)),
            forall|key: TxKey<SequenceId>| sequence_of(key) != id ==> #[trigger] is_same_at(old(self)@, final(self)@, key),
    {
        let ghost before = self@;
        let ghost mut gone = Seq::<Arc<Stored<SequenceId, Address, T>>>::empty();
        if nonce > 0 {
            if let Some(stored) = self.remove_unordered(id) {
                proof {
                    gone = seq![stored];
                }
                mined.push(stored);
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
    fn set_lane_nonce(&mut self, l: SequenceId, nonce: u64) -> (update: NonceUpdate<SequenceId, Address, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == set_lane_nonce(old(self)@, l, nonce),
            lists(update.mined@, old(self)@, l, |key: TxKey<SequenceId>| old(self)@.txs.contains_key(key) && key->Lane_1 < nonce),
            lists(update.promoted@, final(self)@, l, |key: TxKey<SequenceId>| is_promoted(old(self)@, final(self)@, key)),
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
                assert forall|key: TxKey<SequenceId>| #[trigger] before.txs.contains_key(key) implies !in_lane(key, l) by {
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
            self.pending = self.pending.at(Ghost(self.base_fee), base_fee);
            self.queued = self.queued.at(Ghost(self.base_fee), base_fee);
            self.base_fee = base_fee;
        }
        self.model = Ghost(after);
    }

    /// Evicts until both subpools are within their limits, queued transactions first.
    fn discard(&mut self) -> (evicted: Vec<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.discard(),
            lists_removed(evicted@, old(self)@, final(self)@),
    {
        let mut evicted = Vec::new();
        self.trim(false, &mut evicted, Ghost(self@));
        self.trim(true, &mut evicted, Ghost(old(self)@));
        evicted
    }

    /// Adds to evicted, which holds what is gone since start.
    fn trim(
        &mut self,
        pending: bool,
        evicted: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
        Ghost(start): Ghost<Pool<SequenceId, Address, T>>,
    )
        requires
            old(self).wf(),
            is_gone(old(evicted)@, start, old(self)@),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.trim(pending),
            is_gone(final(evicted)@, start, final(self)@),
    {
        while self.is_over(pending)
            invariant
                self.wf(),
                self@.trim(pending) == old(self)@.trim(pending),
                is_gone(evicted@, start, self@),
            ensures
                !self@.is_over(pending),
            decreases self@.txs.len(),
        {
            let subpool = if pending { &self.pending } else { &self.queued };
            let Some(lowest) = subpool.lowest(Ghost(self.base_fee)) else {
                proof {
                    assert(self@.subpool(pending) =~= part(self@, pending).dom());
                    assert(self@.subpool(pending).len() == 0);
                }
                break ;
            };
            let victim = match lowest {
                TxKey::Lane(l, _) if pending => self.last_pending(l, Ghost(lowest->Lane_1)),
                _ => lowest,
            };
            proof {
                assert(self@.is_lowest(lowest, pending)) by {
                    assert forall|other: TxKey<SequenceId>| #[trigger] self@.subpool(pending).contains(other) && other
                        != lowest implies ranks_below(self@.txs[lowest], self@.txs[other], self@.base_fee) by {
                        assert(part(self@, pending).contains_key(other));
                    }
                }
                lemma_victim(self@, lowest, victim, pending);
                assert(self@.without(set![victim]).txs.dom() =~= self@.txs.dom().remove(victim));
                assert(self@.trim(pending) == self@.without(set![victim]).trim(pending));
            }
            let ghost previous = keys_of(evicted@);
            let ghost txs = self@.txs;
            let gone = self.take(victim);
            if let Some(gone) = gone {
                evicted.push(gone);
            }
            proof {
                let keys = keys_of(evicted@);
                assert(self@.txs =~= txs.remove(victim));
                assert(keys =~= previous.push(victim));
                assert(!previous.contains(victim));
                assert(keys.no_duplicates()) by {
                    assert forall|i: int| 0 <= i < previous.len() implies keys[i] != victim by {
                        assert(previous.contains(previous[i]));
                    }
                }
                assert forall|key: TxKey<SequenceId>| #[trigger] keys.contains(key) <==> start.txs.contains_key(key)
                    && !self@.txs.contains_key(key) by {
                    assert(previous.contains(key) || !previous.contains(key));
                    if key == victim {
                        assert(keys[previous.len() as int] == victim);
                    } else if previous.contains(key) {
                        assert(keys[previous.index_of(key)] == key);
                    }
                }
            }
        }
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

    /// The last pending transaction of the lane, given that it has one.
    fn last_pending(&self, l: SequenceId, Ghost(nonce): Ghost<u64>) -> (last: TxKey<SequenceId>)
        requires
            self.wf(),
            self@.subpool(true).contains(TxKey::Lane(l, nonce)),
        ensures
            last matches TxKey::Lane(lane, n) && lane == l && self@.is_last_pending(l, n),
    {
        assert(self@.txs.contains_key(TxKey::Lane(l, nonce)));
        let lane = self.lanes.get(&l).unwrap();
        proof {
            assert(lane_matches(self@, l, *lane));
            lemma_is_pending(self@, l, *lane);
            assert forall|n: u64| #[trigger] self@.subpool(true).contains(TxKey::Lane(l, n)) implies exists|i: int|
                0 <= i < lane.pending && (#[trigger] lane.txs@[i]).nonce == n by {
                assert(self@.txs.contains_key(TxKey::Lane(l, n)));
                assert(has_nonce(lane.txs@, n));
            }
        }
        let last = lane.txs[lane.pending - 1].nonce;
        assert(has_nonce(lane.txs@, last));
        assert(self@.txs.contains_key(TxKey::Lane(l, last)));
        TxKey::Lane(l, last)
    }

    pub proof fn is_consistent(self)
        requires
            self.wf(),
        ensures
            is_consistent(self@),
    {
        self.index.lemma_unique();
        reveal(ids_unique);
        assert forall|l: SequenceId, n: u64| #[trigger] self@.txs.contains_key(TxKey::Lane(l, n)) implies self@.nonces.contains_key(
            l,
        ) by {
            assert(self.lanes@.contains_key(l));
        }
    }

    // Reading

    pub fn is_pending(&self, key: &TxKey<SequenceId>) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending == self@.subpool(true).contains(*key),
    {
        match key {
            TxKey::Lane(l, nonce) => self.is_lane_tx_pending(*l, *nonce),
            TxKey::Unordered(id) => self.index.get_unordered(id).is_some(),
        }
    }

    fn is_lane_tx_pending(&self, l: SequenceId, nonce: u64) -> (pending: bool)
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
    pub fn best(&self, base_fee: u64) -> (best: Best<SequenceId, Address, T, S>)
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
                |key: TxKey<SequenceId>| tip_of(self.pending@[key], base_fee) is Some,
            ));
            assert forall|key: TxKey<SequenceId>| #[trigger] self.pending@.contains_key(key) implies (
            self.pending.ready().contains(key) <==> match key {
                TxKey::Lane(l, n) => self@.nonces.contains_key(l) && self@.nonces[l] == n,
                TxKey::Unordered(_) => true,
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
    pub fn list(&self, pending: bool) -> (txs: Vec<&Stored<SequenceId, Address, T>>)
        requires
            self.wf(),
        ensures
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).no_duplicates(),
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).to_set() == self@.subpool(pending),
            forall|i: int| 0 <= i < txs@.len() ==> self@.has(*#[trigger] txs@[i]),
    {
        assert(self@.subpool(pending) =~= part(self@, pending).dom());
        if pending { self.pending.list(Ghost(self.base_fee)) } else { self.queued.list(Ghost(self.base_fee)) }
    }

    pub fn get_by_hash(&self, hash: &TxHash) -> (stored: Option<&Arc<Stored<SequenceId, Address, T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.pooled.tx.hash == *hash && self@.has(**stored),
                None => !self@.has_hash(*hash),
            },
    {
        self.index.get(hash)
    }

    pub fn get_unordered(&self, id: &SequenceId) -> (stored: Option<&Arc<Stored<SequenceId, Address, T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.key == TxKey::Unordered(*id) && self@.has(**stored),
                None => !self@.txs.contains_key(TxKey::Unordered(*id)),
            },
    {
        self.index.get_unordered(id)
    }

    /// The lane's transaction with this nonce.
    pub fn get(&self, l: SequenceId, nonce: u64) -> (stored: Option<&Arc<Stored<SequenceId, Address, T>>>)
        requires
            self.wf(),
        ensures
            match stored {
                Some(stored) => stored.key == TxKey::Lane(l, nonce) && self@.has(**stored),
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
    pub fn next_nonce(&self, l: &SequenceId) -> (nonce: Option<u64>)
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
    pub fn lane_from(&self, l: &SequenceId, nonce: u64) -> (txs: &[LaneTx<SequenceId, Address, T>])
        requires
            self.wf(),
        ensures
            lists(
                txs@.map_values(|tx: LaneTx<SequenceId, Address, T>| tx.stored),
                self@,
                *l,
                |key: TxKey<SequenceId>| self@.txs.contains_key(key) && key->Lane_1 >= nonce,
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

    pub fn lane_len(&self, l: &SequenceId) -> (len: usize)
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
                    assert forall|key: TxKey<SequenceId>| !#[trigger] self@.lane(*l).contains(key) by {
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
            lemma_sum_same(part.dom(), size_of(part), |key: TxKey<SequenceId>| self@.txs[key].tx.size as nat);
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

struct NonceUpdate<SequenceId, Address, T> {
    mined: Vec<Arc<Stored<SequenceId, Address, T>>>,
    promoted: Vec<Arc<Stored<SequenceId, Address, T>>>,
}

pub open spec fn are_distinct<SequenceId>(nonces: Seq<(SequenceId, u64)>) -> bool {
    forall|i: int, j: int| 0 <= i < j < nonces.len() ==> (#[trigger] nonces[i]).0 != (#[trigger] nonces[j]).0
}

spec fn sequence_of<SequenceId>(key: TxKey<SequenceId>) -> SequenceId {
    match key {
        TxKey::Lane(l, _) => l,
        TxKey::Unordered(id) => id,
    }
}

spec fn is_same_at<SequenceId, Address, T>(
    a: Pool<SequenceId, Address, T>,
    b: Pool<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
) -> bool {
    &&& a.txs.contains_key(key) == b.txs.contains_key(key)
    &&& a.txs.contains_key(key) ==> a.txs[key] == b.txs[key] && a.is_pending(key) == b.is_pending(key)
}

spec fn is_extended<A>(before: Seq<A>, after: Seq<A>, holds: spec_fn(Seq<A>) -> bool) -> bool {
    &&& before.len() <= after.len()
    &&& after.take(before.len() as int) == before
    &&& holds(after.skip(before.len() as int))
}

spec fn set_lane_nonce<SequenceId, Address, T>(pool: Pool<SequenceId, Address, T>, l: SequenceId, nonce: u64) -> Pool<
    SequenceId,
    Address,
    T,
> {
    let nonces = if pool.nonces.contains_key(l) { pool.nonces.insert(l, nonce) } else { pool.nonces };
    Pool { nonces, ..pool }.without(
        pool.txs.dom().filter(|key: TxKey<SequenceId>| key matches TxKey::Lane(lane, n) && lane == l && n < nonce),
    )
}

/// One nonce of a batch is dealt with.
proof fn lemma_step<SequenceId, Address, T>(
    start: Pool<SequenceId, Address, T>,
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    id: SequenceId,
    mined_before: Seq<Arc<Stored<SequenceId, Address, T>>>,
    mined: Seq<Arc<Stored<SequenceId, Address, T>>>,
    promoted_before: Seq<Arc<Stored<SequenceId, Address, T>>>,
    promoted: Seq<Arc<Stored<SequenceId, Address, T>>>,
)
    requires
        is_gone(mined_before, start, before),
        lists_promoted(promoted_before, start, before),
        is_extended(mined_before, mined, |more: Seq<Arc<Stored<SequenceId, Address, T>>>| is_gone(more, before, after)),
        is_extended(promoted_before, promoted, |more: Seq<Arc<Stored<SequenceId, Address, T>>>| lists_promoted(more, before, after)),
        forall|key: TxKey<SequenceId>| sequence_of(key) == id ==> #[trigger] is_same_at(start, before, key),
        forall|key: TxKey<SequenceId>| sequence_of(key) != id ==> #[trigger] is_same_at(before, after, key),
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
    assert forall|key: TxKey<SequenceId>| #[trigger] keys.contains(key) <==> start.txs.contains_key(key) && !after.txs.contains_key(key) by {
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
    // What was promoted before is of another sequence, so it is still there.
    assert forall|i: int| 0 <= i < count implies sequence_of(#[trigger] first[i]) != id && after.has(*promoted_before[i]) by {
        assert(first.contains(first[i]));
        assert(is_promoted(start, before, first[i]));
        if sequence_of(first[i]) == id {
            assert(is_same_at(start, before, first[i]));
        } else {
            assert(is_same_at(before, after, first[i]));
        }
        assert(before.has(*promoted_before[i]));
    }
    assert forall|i: int| 0 <= i < second.len() implies sequence_of(#[trigger] second[i]) == id by {
        assert(second.contains(second[i]));
        assert(is_promoted(before, after, second[i]));
        if sequence_of(second[i]) != id {
            assert(is_same_at(before, after, second[i]));
        }
    }
    assert forall|i: int| 0 <= i < promoted.len() implies after.has(*#[trigger] promoted[i]) by {
        if i < count {
            assert(promoted[i] == promoted_before[i]);
            assert(sequence_of(first[i]) != id);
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
            assert(sequence_of(first[i]) != id && sequence_of(second[j - count]) == id);
        }
    }
    assert forall|key: TxKey<SequenceId>| #[trigger] keys.contains(key) <==> is_promoted(start, after, key) by {
        assert(first.contains(key) <==> is_promoted(start, before, key));
        assert(second.contains(key) <==> is_promoted(before, after, key));
        if sequence_of(key) == id {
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

/// Setting a nonce for the unordered transaction, then for the lane, is setting it for both.
proof fn lemma_set_nonce<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    mid: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    id: SequenceId,
    nonce: u64,
    gone: Seq<Arc<Stored<SequenceId, Address, T>>>,
    mined: Seq<Arc<Stored<SequenceId, Address, T>>>,
    promoted: Seq<Arc<Stored<SequenceId, Address, T>>>,
)
    requires
        forall|l: SequenceId| #[trigger] before.nonces.contains_key(l) ==> exists|n: u64| #[trigger]
            before.txs.contains_key(TxKey::Lane(l, n)),
        forall|l: SequenceId, n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n)) ==> before.nonces.contains_key(l),
        mid == if nonce > 0 { before.without(set![TxKey::Unordered(id)]) } else { before },
        after == set_lane_nonce(mid, id, nonce),
        if gone.len() == 0 {
            nonce > 0 ==> !before.txs.contains_key(TxKey::Unordered(id))
        } else {
            nonce > 0 && gone.len() == 1 && gone[0].key == TxKey::<SequenceId>::Unordered(id) && before.has(*gone[0])
        },
        lists(mined, mid, id, |key: TxKey<SequenceId>| mid.txs.contains_key(key) && key->Lane_1 < nonce),
        lists(promoted, after, id, |key: TxKey<SequenceId>| is_promoted(mid, after, key)),
    ensures
        after == before.set_nonce(id, nonce),
        is_gone(gone + mined, before, after),
        lists_promoted(promoted, before, after),
        forall|key: TxKey<SequenceId>| sequence_of(key) != id ==> #[trigger] is_same_at(before, after, key),
{
    let direct = before.set_nonce(id, nonce);
    assert(after.txs =~= direct.txs);
    assert(mid.nonces =~= before.nonces) by {
        assert forall|l: SequenceId| #[trigger] before.nonces.contains_key(l) implies mid.nonces.contains_key(l) by {
            let n = choose|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n));
            assert(mid.txs.contains_key(TxKey::Lane(l, n)));
        }
    }
    assert(after.nonces =~= direct.nonces);
    assert forall|key: TxKey<SequenceId>| true implies #[trigger] mid.is_pending(key) == before.is_pending(key) by {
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
    assert forall|key: TxKey<SequenceId>| sequence_of(key) != id implies #[trigger] is_same_at(before, after, key) by {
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
                assert(keys[i] == TxKey::<SequenceId>::Unordered(id));
            } else {
                assert(keys[i] == keys_of(mined)[i - gone.len()]);
                assert(nonces[i - gone.len()] < nonces[j - gone.len()]);
            }
        }
    }
    assert forall|key: TxKey<SequenceId>| #[trigger] keys.contains(key) <==> before.txs.contains_key(key) && !after.txs.contains_key(key) by {
        if gone.len() > 0 {
            assert(keys_of(gone)[0] == TxKey::<SequenceId>::Unordered(id));
        }
        match key {
            TxKey::Unordered(other) => {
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
    assert forall|key: TxKey<SequenceId>| #[trigger] keys.contains(key) <==> is_promoted(before, after, key) by {
        if keys.contains(key) {
            let i = keys.index_of(key);
            assert(nonces.contains(nonces[i]));
            assert(is_promoted(mid, after, TxKey::Lane(id, nonces[i])));
        }
        if is_promoted(before, after, key) {
            assert(sequence_of(key) == id) by {
                if sequence_of(key) != id {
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

proof fn lemma_without_twice<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    keys: Set<TxKey<SequenceId>>,
    key: TxKey<SequenceId>,
)
    ensures
        pool.without(keys).without(set![key]) == pool.without(keys.insert(key)),
{
    let first = pool.without(keys);
    let twice = first.without(set![key]);
    let once = pool.without(keys.insert(key));
    assert(twice.txs =~= once.txs);
    assert forall|l: SequenceId| #[trigger] twice.nonces.contains_key(l) <==> once.nonces.contains_key(l) by {
        if once.nonces.contains_key(l) {
            let n = choose|n: u64| #[trigger] once.txs.contains_key(TxKey::Lane(l, n));
            assert(first.txs.contains_key(TxKey::Lane(l, n)));
            assert(twice.txs.contains_key(TxKey::Lane(l, n)));
        }
        if twice.nonces.contains_key(l) {
            let n = choose|n: u64| #[trigger] twice.txs.contains_key(TxKey::Lane(l, n));
            assert(once.txs.contains_key(TxKey::Lane(l, n)));
        }
    }
    assert(twice.nonces =~= once.nonces);
}

spec fn is_gone<SequenceId, Address, T>(
    removed: Seq<Arc<Stored<SequenceId, Address, T>>>,
    start: Pool<SequenceId, Address, T>,
    now: Pool<SequenceId, Address, T>,
) -> bool {
    &&& keys_of(removed).no_duplicates()
    &&& forall|i: int| 0 <= i < removed.len() ==> start.has(*#[trigger] removed[i])
    &&& forall|key: TxKey<SequenceId>| #[trigger] now.txs.contains_key(key) ==> start.txs.contains_key(key)
        && start.txs[key] == now.txs[key]
    &&& forall|key: TxKey<SequenceId>| #[trigger] keys_of(removed).contains(key) <==> start.txs.contains_key(key)
        && !now.txs.contains_key(key)
}

#[verifier::spinoff_prover]
proof fn lemma_placed<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Lane<SequenceId, Address, T>,
    lane: Lane<SequenceId, Address, T>,
    index: int,
    placed: LaneTx<SequenceId, Address, T>,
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
        placed.stored.key == TxKey::Lane(l, placed.nonce),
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
        assert forall|i: int| 0 <= i < lane.txs.len() implies (#[trigger] lane.txs@[i]).stored.key == TxKey::Lane(
            l,
            lane.txs@[i].nonce,
        ) by {
            if i != index {
                assert(lane.txs@[i] == whole.txs@[if replaces || i < index { i } else { i - 1 }]);
            }
        }
    }
}

proof fn lemma_placed_values<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Seq<LaneTx<SequenceId, Address, T>>,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    index: int,
    placed: LaneTx<SequenceId, Address, T>,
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
proof fn lemma_lists<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    listed: Seq<Arc<Stored<SequenceId, Address, T>>>,
    condition: spec_fn(TxKey<SequenceId>) -> bool,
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
    assert forall|i: int| 0 <= i < listed.len() implies pool.has(*#[trigger] listed[i]) && listed[i].key == TxKey::Lane(
        l,
        nonces_of(listed)[i],
    ) by {
        let j = choose|j: int| 0 <= j < txs.len() && (#[trigger] txs[j]).stored == listed[i];
        assert(txs[j].stored == listed[i]);
        assert(pool.txs.contains_key(TxKey::Lane(l, txs[j].nonce)));
    }
}

proof fn lemma_lane_from<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    l: SequenceId,
    lane: Lane<SequenceId, Address, T>,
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
            lane.txs@.subrange(index, lane.txs.len() as int).map_values(|tx: LaneTx<SequenceId, Address, T>| tx.stored),
            pool,
            l,
            |key: TxKey<SequenceId>| pool.txs.contains_key(key) && key->Lane_1 >= nonce,
        ),
{
    let listed = lane.txs@.subrange(index, lane.txs.len() as int).map_values(
        |tx: LaneTx<SequenceId, Address, T>| tx.stored,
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
        |key: TxKey<SequenceId>| pool.txs.contains_key(key) && key->Lane_1 >= nonce,
    );
}

proof fn lemma_promoted<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Lane<SequenceId, Address, T>,
    lane: Lane<SequenceId, Address, T>,
    index: int,
    replaces: bool,
    promoted: Seq<Arc<Stored<SequenceId, Address, T>>>,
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
            |key: TxKey<SequenceId>| key != TxKey::Lane(l, lane.txs@[index].nonce) && is_promoted(before, after, key),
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
        |key: TxKey<SequenceId>| key != TxKey::Lane(l, lane.txs@[index].nonce) && is_promoted(before, after, key),
    );
}

/// Displacing the end of a waiting lane leaves the rest waiting.
proof fn lemma_still_queued<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    mid: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    end: u64,
    nonce: u64,
    n: u64,
)
    requires
        before.fills_gap(l, nonce),
        mid.txs == before.txs.remove(TxKey::Lane(l, end)),
        mid.nonces.contains_key(l) ==> mid.nonces[l] == before.nonces[l],
        mid.txs.contains_key(TxKey::Lane(l, n)) ==> mid.nonces.contains_key(l),
        end != nonce,
        after.txs.dom() == mid.txs.dom().insert(TxKey::Lane(l, nonce)),
    ensures
        is_promoted(mid, after, TxKey::Lane(l, n)) == is_promoted(before, after, TxKey::Lane(l, n)) || n == nonce,
{
    let key = TxKey::Lane(l, n);
    if n != nonce && n != end && before.txs.contains_key(key) {
        assert(!before.is_pending(TxKey::Lane(l, n)));
        if mid.is_pending(TxKey::Lane(l, n)) {
            lemma_no_gap(mid, l, n);
            assert forall|m: u64| before.nonces[l] <= m <= n implies #[trigger] before.txs.contains_key(
                TxKey::Lane(l, m),
            ) by {
                assert(mid.txs.contains_key(TxKey::Lane(l, m)));
            }
            assert(before.is_pending(TxKey::Lane(l, n)));
        }
    }
}

/// Adding a transaction below the lane's next nonce and lowering that nonce promotes no other.
proof fn lemma_lowered<SequenceId, Address, T>(
    mid: Pool<SequenceId, Address, T>,
    inserted: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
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

proof fn lemma_fills_gap<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    l: SequenceId,
    lane: Lane<SequenceId, Address, T>,
    nonce: u64,
    index: int,
    found: bool,
)
    requires
        lane_matches(pool, l, lane),
        0 <= index <= lane.txs.len(),
        forall|i: int| 0 <= i < index ==> (#[trigger] lane.txs@[i]).nonce < nonce,
        forall|i: int| index <= i < lane.txs.len() ==> (#[trigger] lane.txs@[i]).nonce >= nonce,
        found <==> index < lane.txs.len() && lane.txs@[index].nonce == nonce,
    ensures
        pool.fills_gap(l, nonce) <==> !found && index == 0 && lane.pending == 0,
{
    lemma_is_pending(pool, l, lane);
    assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
    assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
    assert(pool.is_pending(TxKey::Lane(l, lane.txs@[0].nonce)) <==> 0 < lane.pending);
    if !found && index == 0 && lane.pending == 0 {
        assert forall|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) implies n > nonce && !pool.is_pending(
            TxKey::Lane(l, n),
        ) by {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(lane.txs@[i].nonce >= nonce);
            if i > 0 {
                assert(lane.txs@[0].nonce < lane.txs@[i].nonce);
            }
        }
    }
}

spec fn is_within<SequenceId, Address, T>(
    a: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    b: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
) -> bool {
    forall|key: TxKey<SequenceId>| #[trigger] a.contains_key(key) ==> b.contains_key(key) && a[key] == b[key]
}

proof fn lemma_ids_within<SequenceId, Address, T>(
    from: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    from_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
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
    SequenceId: Copy + Eq + Hash,
    Address: Copy + Eq + Hash,
    T,
    S: BuildHasher + Default,
    AddressHasher: BuildHasher + Default,
    TxHasher: BuildHasher + Default,
>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    index: &mut Index<SequenceId, Address, T, S, AddressHasher, TxHasher>,
    l: SequenceId,
    lane: &mut Lane<SequenceId, Address, T>,
    nonce: u64,
    base_fee: u64,
) -> (mined: Vec<Arc<Stored<SequenceId, Address, T>>>)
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

proof fn lemma_reached_after<SequenceId, Address, T>(whole: Lane<SequenceId, Address, T>, rest: Lane<SequenceId, Address, T>, count: int, i: int)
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
proof fn lemma_mined<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Lane<SequenceId, Address, T>,
    rest: Lane<SequenceId, Address, T>,
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    mined: Seq<Arc<Stored<SequenceId, Address, T>>>,
)
    requires
        lane_matches(before, l, whole),
        after == set_lane_nonce(before, l, rest.nonce),
        forall|other: SequenceId| #[trigger] before.nonces.contains_key(other) ==> exists|n: u64| #[trigger]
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
        lists(mined, before, l, |key: TxKey<SequenceId>| before.txs.contains_key(key) && key->Lane_1 < rest.nonce),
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
        assert forall|key: TxKey<SequenceId>| #[trigger] after.txs.contains_key(key) <==> txs.contains_key(key) by {
            if in_lane(key, l) {
                let n = key->Lane_1;
                assert(key == TxKey::Lane(l, n));
                assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(whole.txs@, n));
                assert(txs.contains_key(TxKey::Lane(l, n)) <==> has_nonce(rest.txs@, n));
            }
        }
    }
    assert forall|other: SequenceId| #[trigger] before.nonces.contains_key(other) && other != l implies after.nonces.contains_key(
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
        |key: TxKey<SequenceId>| before.txs.contains_key(key) && key->Lane_1 < rest.nonce,
    );
}

proof fn lemma_connected<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    l: SequenceId,
    whole: Lane<SequenceId, Address, T>,
    lane: Lane<SequenceId, Address, T>,
    count: int,
    promoted: Seq<Arc<Stored<SequenceId, Address, T>>>,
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
        lists(promoted, after, l, |key: TxKey<SequenceId>| is_promoted(before, after, key)),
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
    lemma_lists(after, l, lane.txs@, promoted, |key: TxKey<SequenceId>| is_promoted(before, after, key));
}

} // verus!
