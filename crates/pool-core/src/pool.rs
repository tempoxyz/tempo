//! The pool: every transaction indexed by lane, by rank and by authority.

use crate::{authorities::*, best::*, lane::*, moves::*, spec::*, subpool::*};
#[cfg(verus_keep_ghost)]
use crate::{lemmas::*, properties::*};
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
pub struct PoolCore<SequenceId, Address, T, S, AddressHasher> {
    lanes: HashMap<SequenceId, Lane<SequenceId, Address, T>, S>,
    pending: Subpool<SequenceId, Address, T>,
    queued: Subpool<SequenceId, Address, T>,
    authorities: Authorities<SequenceId, Address, T, AddressHasher>,
    base_fee: u64,
    next_id: u64,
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
    &&& forall|id: u64| #[trigger] pool.txs.contains_key(TxKey::Unordered(id)) ==> pool.txs[TxKey::Unordered(id)].id == id
}

impl<SequenceId, Address, T, S, AddressHasher> View for PoolCore<SequenceId, Address, T, S, AddressHasher> {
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
> PoolCore<SequenceId, Address, T, S, AddressHasher> {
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
        &&& self.authorities.wf()
        &&& self.authorities@ == self@.txs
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
    limits: Limits,
    index: Option<usize>,
)
    requires
        match freed {
            Some(freed) => pool.txs.contains_key(key) && pool.txs[key].tx == *freed && room.txs == pool.txs.remove(key),
            None => room.txs == pool.txs,
        },
        match index {
            Some(i) => i < 4 && blocks_without(pool.txs, tx, freed, limits.max_txs_per_authority, i as int) && forall|
                j: int,
            |
                0 <= j < i ==> !blocks_without(pool.txs, tx, freed, limits.max_txs_per_authority, j),
            None => forall|j: int| 0 <= j < 4 ==> !blocks_without(pool.txs, tx, freed, limits.max_txs_per_authority, j),
        },
    ensures
        room.is_blocked(tx, limits) <==> index is Some,
        index matches Some(i) ==> tx.authorities[i as int] == Some(room.first_blocking(tx, limits)),
        index is None ==> forall|a: Address| #[trigger] names(tx, a) ==> named_by(room.txs, a).len()
            < limits.max_txs_per_authority,
{
    let max = limits.max_txs_per_authority;
    assert forall|j: int| 0 <= j < 4 && #[trigger] tx.authorities[j] is Some implies room.blocks(
        tx,
        tx.authorities[j]->0,
        limits,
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
            assert(room.blocks(tx, tx.authorities[i]->0, limits));
            assert(room.is_first_blocking(tx, i, limits));
            let first = choose|i: int| room.is_first_blocking(tx, i, limits);
            assert(room.is_first_blocking(tx, first, limits));
            assert(tx.authorities[first] is Some);
        },
        None => {
            assert forall|a: Address| #[trigger] names(tx, a) implies named_by(room.txs, a).len() < max && !room.blocks(
                tx,
                a,
                limits,
            ) by {
                let j = choose|j: int| 0 <= j < 4 && #[trigger] tx.authorities[j] == Some(a);
                assert(!blocks_without(pool.txs, tx, freed, max, j));
                assert(room.named_by(a) =~= named_by(room.txs, a));
            }
            assert forall|a: Address| !#[trigger] room.blocks(tx, a, limits) by {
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
> PoolCore<SequenceId, Address, T, S, AddressHasher> {
    pub fn new() -> (pool: Self)
        requires
            is_lawful_key::<SequenceId>(),
            is_lawful_key::<Address>(),
            builds_valid_hashers::<S>(),
            builds_valid_hashers::<AddressHasher>(),
        ensures
            pool.wf(),
            pool@ == Pool::<SequenceId, Address, T>::empty(),
    {
        let pool = PoolCore {
            lanes: HashMap::default(),
            pending: Subpool::new(),
            queued: Subpool::new(),
            authorities: Authorities::new(),
            base_fee: 0,
            next_id: 0,
            model: Ghost(Pool::empty()),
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
    pub fn remove(&mut self, stored: &Stored<SequenceId, Address, T>) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match removed {
                Some(removed) => {
                    &&& removed.key == stored.key && old(self)@.has(*removed)
                    &&& final(self)@ == old(self)@.without(set![stored.key])
                },
                None => !old(self)@.has(*stored) && final(self)@ == old(self)@,
            },
    {
        match stored.key {
            TxKey::Lane(l, nonce) => {
                let removed = self.remove_from_lane(l, nonce);
                proof {
                    if removed is None {
                        lemma_without_absent(old(self)@, old(self).lanes@, stored.key);
                    }
                }
                removed
            },
            TxKey::Unordered(id) => {
                let tx = &stored.pooled.tx;
                let rank = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, self.base_fee);
                self.remove_unordered(id, rank)
            },
        }
    }

    /// Finds it by its rank, so that no index by id is needed.
    fn remove_unordered(&mut self, id: u64, rank: Rank) -> (removed: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            ({
                let key = TxKey::<SequenceId>::Unordered(id);
                match removed {
                    Some(removed) => {
                        &&& removed.key == key && old(self)@.has(*removed)
                        &&& final(self)@ == old(self)@.without(set![key])
                    },
                    None => {
                        &&& old(self)@.txs.contains_key(key) ==> self::rank(old(self)@.txs[key], old(self)@.base_fee) != rank
                        &&& final(self)@ == old(self)@
                    },
                }
            }),
    {
        let ghost key = TxKey::<SequenceId>::Unordered(id);
        let ghost before = self@;
        let ghost after = before.without(set![key]);
        proof {
            reveal(ids_unique);
            assert(before.txs.contains_key(TxKey::Unordered(id)) <==> part(before, true).contains_key(key));
        }
        let stored = self.pending.remove_unordered(id, rank, Ghost(self.base_fee))?;
        self.authorities.remove(Ghost(key), &stored.pooled.tx);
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
        self.authorities.remove(Ghost(key), &gone.stored.pooled.tx);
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
        underpriced: bool,
        limits: &Limits,
    ) -> (admitted: Result<(Option<u64>, u64), Reject<Address>>)
        requires
            self.wf(),
        ensures
            match admitted {
                Ok((displaced, next)) => {
                    let room = self@.make_room(l, displaced, self@.next_nonce(l, nonce, state_nonce));
                    &&& displaced == self@.displaced(l, nonce, *tx, state_nonce, *limits)
                    &&& next == if self@.nonces.contains_key(l) && self@.nonces[l] > state_nonce {
                        self@.nonces[l]
                    } else {
                        state_nonce
                    }
                    &&& self@.add(l, nonce, *tx, state_nonce, underpriced, *limits) == Ok::<_, Reject<Address>>(
                        room.with(TxKey::Lane(l, nonce), *tx),
                    )
                    &&& self.next_id < u64::MAX
                    &&& forall|a: Address| #[trigger] names(*tx, a) ==> named_by(room.txs, a).len() < usize::MAX
                },
                Err(reject) => self@.add(l, nonce, *tx, state_nonce, underpriced, *limits) == Err::<Pool<SequenceId, Address, T>, _>(
                    reject,
                ),
            },
    {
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
        if nonce > state_nonce && count >= limits.max_txs_per_lane {
            return Err(Reject::LaneFull);
        }
        if replaces && underpriced {
            return Err(Reject::Underpriced);
        }
        let replaced = match lane {
            Some(lane) if replaces => Some(&lane.txs[index].stored.pooled.tx),
            _ => None,
        };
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
        let blocked = self.authorities.first_blocking(tx, replaced, limits.max_txs_per_authority);
        let ghost known = pool.next_nonce(l, nonce, state_nonce);
        let ghost room = pool.make_room(l, displaced, known);
        proof {
            lemma_blocking(pool, room, *tx, key, replaced, *limits, blocked);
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
                *limits,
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
                    let still_blocked = self.authorities.first_blocking(
                        tx,
                        Some(&end.stored.pooled.tx),
                        limits.max_txs_per_authority,
                    );
                    proof {
                        lemma_blocking(
                            pool,
                            pool.without(set![end_key]),
                            *tx,
                            end_key,
                            Some(&end.stored.pooled.tx),
                            *limits,
                            still_blocked,
                        );
                        lemma_blocking(
                            pool,
                            pool.make_room(l, Some(end.nonce), known),
                            *tx,
                            end_key,
                            Some(&end.stored.pooled.tx),
                            *limits,
                            still_blocked,
                        );
                    }
                    if still_blocked.is_none() {
                        displaced = Some(end.nonce);
                    }
                }
            }
            if replaces || displaced.is_none() {
                assert(displaced == pool.displaced(l, nonce, *tx, state_nonce, *limits));
                return Err(Reject::AuthorityFull(tx.authorities[blocked].unwrap()));
            }
        }
        assert(displaced == pool.displaced(l, nonce, *tx, state_nonce, *limits));
        if self.next_id == u64::MAX {
            return Err(Reject::OutOfIds);
        }
        Ok((displaced, next))
    }

    fn insert(&mut self, l: SequenceId, nonce: u64, next: u64, tx: Tx<Address, T>) -> (added: Added<SequenceId, Address, T>)
        requires
            old(self).wf(),
            old(self)@.next_id < u64::MAX,
            old(self)@.nonces.contains_key(l) ==> old(self)@.nonces[l] <= next,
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
            self.authorities.remove(Ghost(key), &replaced.pooled.tx);
            displaced = Some(replaced.clone());
        } else {
            assert(before.txs.remove(key) =~= before.txs);
        }
        self.authorities.insert(Ghost(key), &tx, Ghost(id));
        assert(self.authorities@ =~= after.txs);
        let stored = Arc::new(Stored { key, pooled: PooledTx { tx, id } });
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
        Added { stored, pending, displaced, promoted }
    }

    /// Adds a transaction of a lane, or replaces the one with its nonce.
    pub fn add(
        &mut self,
        lane: SequenceId,
        nonce: u64,
        tx: Tx<Address, T>,
        state_nonce: u64,
        underpriced: bool,
        limits: &Limits,
    ) -> (result: Result<Added<SequenceId, Address, T>, Reject<Address>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match result {
                Ok(added) => {
                    let key = TxKey::Lane(lane, nonce);
                    &&& old(self)@.add(lane, nonce, tx, state_nonce, underpriced, *limits) == Ok::<_, Reject<Address>>(
                        final(self)@,
                    )
                    &&& added.stored.key == key && final(self)@.has(*added.stored)
                    &&& added.pending == final(self)@.is_pending(key)
                    &&& match old(self)@.displaced(lane, nonce, tx, state_nonce, *limits) {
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
                    &&& old(self)@.add(lane, nonce, tx, state_nonce, underpriced, *limits) == Err::<Pool<SequenceId, Address, T>, _>(
                        reject,
                    )
                    &&& final(self)@ == old(self)@
                },
            },
    {
        let ghost before = self@;
        let ghost lanes = self.lanes@;
        let ghost key = TxKey::Lane(lane, nonce);
        let (displaced, next) = match self.admit(lane, nonce, &tx, state_nonce, underpriced, limits) {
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
    pub fn add_unordered(&mut self, tx: Tx<Address, T>, limits: &Limits) -> (
        result: Result<Arc<Stored<SequenceId, Address, T>>, Reject<Address>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match result {
                Ok(stored) => {
                    &&& old(self)@.add_unordered(tx, *limits) == Ok::<_, Reject<Address>>(final(self)@)
                    &&& stored.key == TxKey::<SequenceId>::Unordered(old(self)@.next_id) && final(self)@.has(*stored)
                },
                Err(reject) => old(self)@.add_unordered(tx, *limits) == Err::<Pool<SequenceId, Address, T>, _>(reject) && final(self)@
                    == old(self)@,
            },
    {
        let id = self.next_id;
        let key = TxKey::<SequenceId>::Unordered(id);
        let ghost before = self@;
        let ghost after = before.with(key, tx);
        let blocked = self.authorities.first_blocking(&tx, None, limits.max_txs_per_authority);
        proof {
            lemma_blocking(before, before, tx, key, None, *limits, blocked);
        }
        if let Some(blocked) = blocked {
            return Err(Reject::AuthorityFull(tx.authorities[blocked].unwrap()));
        }
        if id == u64::MAX {
            return Err(Reject::OutOfIds);
        }
        proof {
            assert(!before.txs.contains_key(key) && ids_unique(after)) by {
                reveal(ids_unique);
            }
            assert(forall|other: TxKey<SequenceId>| #[trigger] self.pending@.contains_key(other) ==> self.pending@[other].id
                != id) by {
                reveal(ids_unique);
            }
        }
        self.authorities.insert(Ghost(key), &tx, Ghost(id));
        let stored = Arc::new(Stored { key, pooled: PooledTx { tx, id } });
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

    /// The lane's nonce on chain changed: drops what it passed, and moves what it connects or
    /// strands.
    pub fn set_nonce(&mut self, l: SequenceId, nonce: u64) -> (update: NonceUpdate<SequenceId, Address, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_nonce(l, nonce),
            lists(update.mined@, old(self)@, l, |key: TxKey<SequenceId>| old(self)@.txs.contains_key(key) && key->Lane_1 < nonce),
            lists(update.promoted@, final(self)@, l, |key: TxKey<SequenceId>| is_promoted(old(self)@, final(self)@, key)),
    {
        let ghost before = self@;
        let ghost after = before.set_nonce(l, nonce);
        let ghost lanes = self.lanes@;
        assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
        let Some(mut lane) = self.lanes.remove(&l) else {
            assert(self.lanes@ =~= lanes);
            assert forall|n: u64| !#[trigger] before.txs.contains_key(TxKey::Lane(l, n)) by {}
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
            &mut self.authorities,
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
            lemma_mined(before, after, l, whole, rest, self.authorities@, mined@);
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

    /// Evicts until the oversized transactions and both subpools are within their limits.
    pub fn discard(&mut self, limits: &Limits) -> (evicted: Vec<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.discard(*limits),
            keys_of(evicted@).no_duplicates(),
            forall|i: int| 0 <= i < evicted.len() ==> old(self)@.has(*#[trigger] evicted[i]),
            forall|key: TxKey<SequenceId>| #[trigger]
                keys_of(evicted@).contains(key) <==> old(self)@.txs.contains_key(key) && !final(self)@.txs.contains_key(key),
    {
        let mut evicted = Vec::new();
        self.trim_oversized(limits, &mut evicted);
        self.trim(limits, false, &mut evicted, Ghost(old(self)@));
        self.trim(limits, true, &mut evicted, Ghost(old(self)@));
        evicted
    }

    fn trim_oversized(&mut self, limits: &Limits, evicted: &mut Vec<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
            old(evicted)@.len() == 0,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.trim_oversized(*limits),
            lists_removed(final(evicted)@, old(self)@, final(self)@),
    {
        loop
            invariant
                self.wf(),
                self@.trim_oversized(*limits) == old(self)@.trim_oversized(*limits),
                lists_removed(evicted@, old(self)@, self@),
            ensures
                self@.trim_oversized(*limits) == self@,
            decreases self@.txs.len(),
        {
            proof {
                assert(self@.oversized(true) =~= oversized_of(part(self@, true)).dom());
                assert(self@.oversized(false) =~= oversized_of(part(self@, false)).dom());
            }
            let pending = self.pending.oversized_len();
            let queued = self.queued.oversized_len();
            if pending <= limits.max_oversized && queued <= limits.max_oversized - pending {
                break ;
            }
            let ghost before = self@;
            self.evict_one(true, queued == 0, evicted, Ghost(old(self)@));
            assert(before.txs.dom().remove(before.victim(before.oversized(queued == 0), queued == 0)) =~= self@.txs.dom());
        }
    }

    /// Adds to evicted, which holds what is gone since start.
    fn trim(
        &mut self,
        limits: &Limits,
        pending: bool,
        evicted: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
        Ghost(start): Ghost<Pool<SequenceId, Address, T>>,
    )
        requires
            old(self).wf(),
            lists_removed(old(evicted)@, start, old(self)@),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.trim(*limits, pending),
            lists_removed(final(evicted)@, start, final(self)@),
    {
        while self.is_over(limits, pending)
            invariant
                self.wf(),
                self@.trim(*limits, pending) == old(self)@.trim(*limits, pending),
                lists_removed(evicted@, start, self@),
            decreases self@.txs.len(),
        {
            let ghost before = self@;
            assert(before.subpool(pending).len() == 0 ==> before.subpool_size(pending) == 0);
            self.evict_one(false, pending, evicted, Ghost(start));
            assert(before.txs.dom().remove(before.victim(before.subpool(pending), pending)) =~= self@.txs.dom());
        }
    }

    /// Evicts the next transaction of a subpool, or the next oversized one.
    fn evict_one(
        &mut self,
        oversized: bool,
        pending: bool,
        evicted: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
        Ghost(start): Ghost<Pool<SequenceId, Address, T>>,
    )
        requires
            old(self).wf(),
            lists_removed(old(evicted)@, start, old(self)@),
            evictable(old(self)@, oversized, pending).len() > 0,
        ensures
            final(self).wf(),
            ({
                let victim = old(self)@.victim(evictable(old(self)@, oversized, pending), pending);
                &&& old(self)@.txs.contains_key(victim)
                &&& final(self)@ == old(self)@.without(set![victim])
                &&& final(self)@.txs == old(self)@.txs.remove(victim)
            }),
            lists_removed(final(evicted)@, start, final(self)@),
    {
        let ghost keys = evictable(self@, oversized, pending);
        let subpool = if pending { &self.pending } else { &self.queued };
        let ghost ranked = ranked(subpool@, oversized);
        assert(keys =~= ranked.dom());
        let (rank, lowest) = subpool.lowest(oversized, Ghost(self.base_fee)).unwrap();
        assert(self@.is_lowest(lowest, keys)) by {
            assert forall|other: TxKey<SequenceId>| #[trigger] keys.contains(other) && other != lowest implies ranks_below(
                self@.txs[lowest],
                self@.txs[other],
                self@.base_fee,
            ) by {
                assert(ranked.contains_key(other) && ranked.contains_key(lowest));
                assert(ranked[other] == self@.txs[other]);
                assert(ranked[lowest] == self@.txs[lowest]);
            }
        }
        let victim = match lowest {
            TxKey::Lane(l, _) if pending => self.last_pending(l, oversized, Ghost(lowest->Lane_1)),
            _ => lowest,
        };
        proof {
            lemma_victim(self@, keys, lowest, victim, pending);
        }
        let ghost previous = keys_of(evicted@);
        let ghost txs = self@.txs;
        let gone = match victim {
            TxKey::Lane(l, nonce) => self.remove_from_lane(l, nonce),
            TxKey::Unordered(id) => self.remove_unordered(id, rank),
        };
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

    fn is_over(&self, limits: &Limits, pending: bool) -> (over: bool)
        requires
            self.wf(),
        ensures
            over == self@.is_over(*limits, pending),
    {
        let limit = if pending { &limits.pending } else { &limits.queued };
        self.len(pending) > limit.max_txs || self.size(pending) > limit.max_size as u128
    }

    /// The last pending transaction of the lane, or the last oversized one, given that it has one.
    fn last_pending(&self, l: SequenceId, oversized: bool, Ghost(nonce): Ghost<u64>) -> (last: TxKey<SequenceId>)
        requires
            self.wf(),
            evictable(self@, oversized, true).contains(TxKey::Lane(l, nonce)),
        ensures
            last matches TxKey::Lane(lane, n) && lane == l && self@.is_last(l, n, evictable(self@, oversized, true)),
    {
        let ghost keys = evictable(self@, oversized, true);
        assert(self@.txs.contains_key(TxKey::Lane(l, nonce)));
        let lane = self.lanes.get(&l).unwrap();
        proof {
            assert(lane_matches(self@, l, *lane));
            lemma_is_pending(self@, l, *lane);
            assert forall|n: u64| #[trigger] keys.contains(TxKey::Lane(l, n)) implies exists|i: int|
                0 <= i < lane.pending && (#[trigger] lane.txs@[i]).nonce == n && (oversized ==> lane.txs@[i].stored.pooled.tx.oversized) by {
                assert(self@.txs.contains_key(TxKey::Lane(l, n)));
                assert(has_nonce(lane.txs@, n));
                let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
                assert(self@.txs[TxKey::Lane(l, lane.txs@[i].nonce)] == pooled(lane.txs@[i]));
            }
            assert(keys.contains(TxKey::Lane(l, nonce)));
        }
        let mut index = lane.pending - 1;
        while oversized && !lane.txs[index].stored.pooled.tx.oversized
            invariant
                index < lane.pending <= lane.txs.len(),
                exists|i: int| 0 <= i <= index && (oversized ==> (#[trigger] lane.txs@[i]).stored.pooled.tx.oversized),
                forall|i: int| index < i < lane.pending ==> oversized && !(#[trigger] lane.txs@[i]).stored.pooled.tx.oversized,
            decreases index,
        {
            index = index - 1;
        }
        let last = lane.txs[index].nonce;
        proof {
            assert(has_nonce(lane.txs@, last));
            assert(self@.txs.contains_key(TxKey::Lane(l, last)));
            assert(self@.txs[TxKey::Lane(l, lane.txs@[index as int].nonce)] == pooled(lane.txs@[index as int]));
            assert forall|n: u64| #[trigger] keys.contains(TxKey::Lane(l, n)) implies n <= last by {
                let i = choose|i: int| 0 <= i < lane.pending && (#[trigger] lane.txs@[i]).nonce == n && (oversized
                    ==> lane.txs@[i].stored.pooled.tx.oversized);
                if i < index {
                    assert(lane.txs@[i].nonce < lane.txs@[index as int].nonce);
                }
            }
        }
        TxKey::Lane(l, last)
    }

    pub proof fn is_consistent(self)
        requires
            self.wf(),
        ensures
            is_consistent(self@),
    {
        reveal(ids_unique);
        assert forall|l: SequenceId, n: u64| #[trigger] self@.txs.contains_key(TxKey::Lane(l, n)) implies self@.nonces.contains_key(
            l,
        ) by {
            assert(self.lanes@.contains_key(l));
        }
    }

    // Reading

    /// Whether the transaction, which is in the pool, is pending.
    pub fn is_pending(&self, stored: &Stored<SequenceId, Address, T>) -> (pending: bool)
        requires
            self.wf(),
        ensures
            pending ==> self@.subpool(true).contains(stored.key),
            self@.has(*stored) ==> pending == self@.subpool(true).contains(stored.key),
    {
        match stored.key {
            TxKey::Lane(l, nonce) => self.is_lane_tx_pending(l, nonce),
            TxKey::Unordered(id) => {
                proof {
                    reveal(ids_unique);
                    assert(self@.txs.contains_key(TxKey::Unordered(id)) <==> part(self@, true).contains_key(stored.key));
                }
                let tx = &stored.pooled.tx;
                let rank = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, self.base_fee);
                self.pending.has_unordered(id, rank, Ghost(self.base_fee))
            },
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
        let ranking = self.pending.ranking(Ghost(self.base_fee));
        if base_fee == self.base_fee {
            Best::new(ranking, base_fee, Ghost(self@.nonces))
        } else {
            Best::new(&ranking.at(Ghost(self.base_fee), base_fee), base_fee, Ghost(self@.nonces))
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
        self.authorities.count(authority)
    }
}

/// What evict_one picks from.
spec fn evictable<SequenceId, Address, T>(
    pool: Pool<SequenceId, Address, T>,
    oversized: bool,
    pending: bool,
) -> Set<TxKey<SequenceId>> {
    if oversized { pool.oversized(pending) } else { pool.subpool(pending) }
}

spec fn lists_removed<SequenceId, Address, T>(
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
fn mine<SequenceId: Copy, Address: Copy + Eq + Hash, T, S: BuildHasher + Default>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    authorities: &mut Authorities<SequenceId, Address, T, S>,
    l: SequenceId,
    lane: &mut Lane<SequenceId, Address, T>,
    nonce: u64,
    base_fee: u64,
) -> (mined: Vec<Arc<Stored<SequenceId, Address, T>>>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        old(authorities).wf(),
        is_sorted(old(lane).txs@),
        old(lane).pending <= old(lane).txs.len(),
        is_split(old(pending)@, old(queued)@, l, *old(lane)),
        has_range(old(authorities)@, l, old(lane).txs@, 0, old(lane).txs.len() as int),
        is_noted(*old(pending), l, old(lane).nonce),
    ensures
        is_noted(*final(pending), l, old(lane).nonce),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        final(authorities).wf(),
        final(lane).nonce == old(lane).nonce,
        mined.len() <= old(lane).txs.len(),
        final(lane).txs@ == old(lane).txs@.skip(mined.len() as int),
        final(lane).pending == if old(lane).pending > mined.len() { old(lane).pending - mined.len() } else { 0 },
        forall|i: int| 0 <= i < mined.len() ==> #[trigger] mined@[i] == old(lane).txs@[i].stored && old(lane).txs@[i].nonce < nonce,
        final(lane).txs.len() > 0 ==> final(lane).txs@[0].nonce >= nonce,
        is_split(final(pending)@, final(queued)@, l, *final(lane)),
        has_range(final(authorities)@, l, final(lane).txs@, 0, final(lane).txs.len() as int),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
        same_outside(old(authorities)@, final(authorities)@, l),
        is_within(final(pending)@, old(pending)@),
        is_within(final(queued)@, old(queued)@),
        is_within(final(authorities)@, old(authorities)@),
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
            authorities.wf(),
            is_noted(*pending, l, whole.nonce),
            same_ready_outside(old(pending).ready(), pending.ready(), l),
            lane.nonce == whole.nonce,
            mined.len() <= whole.txs.len(),
            lane.txs@ == whole.txs@.skip(mined.len() as int),
            lane.pending == if whole.pending > mined.len() { whole.pending - mined.len() } else { 0 },
            forall|i: int| 0 <= i < mined.len() ==> #[trigger] mined@[i] == whole.txs@[i].stored && whole.txs@[i].nonce < nonce,
            is_split(pending@, queued@, l, *lane),
            has_range(authorities@, l, lane.txs@, 0, lane.txs.len() as int),
            same_outside(old(pending)@, pending@, l),
            same_outside(old(queued)@, queued@, l),
            same_outside(old(authorities)@, authorities@, l),
            is_within(pending@, old(pending)@),
            is_within(queued@, old(queued)@),
            is_within(authorities@, old(authorities)@),
        decreases lane.txs.len(),
    {
        let ghost whole_txs = lane.txs@;
        let ghost count = lane.pending as int;
        let ghost length = lane.txs.len() as int;
        proof {
            lemma_range_remove(pending@, l, lane.txs@, 0, 0, count);
            lemma_range_remove(queued@, l, lane.txs@, 0, count, length);
            lemma_range_remove(authorities@, l, lane.txs@, 0, 0, length);
            lemma_holds_at(pending@, l, lane.txs@, |i: int| 0 <= i < count);
            lemma_holds_at(queued@, l, lane.txs@, |i: int| count <= i < length);
            lemma_holds_at(authorities@, l, lane.txs@, |i: int| 0 <= i < length);
            assert(whole.txs@.skip(mined.len() as int).remove(0) =~= whole.txs@.skip(mined.len() + 1));
        }
        let gone = lane.txs.remove(0);
        let ghost key = TxKey::Lane(l, gone.nonce);
        assert(whole_txs[0] == gone);
        authorities.remove(Ghost(key), &gone.stored.pooled.tx);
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
        assert(has_range(authorities@, l, lane.txs@, 0, lane.txs.len() as int)) by {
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
        after == before.set_nonce(l, rest.nonce),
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
