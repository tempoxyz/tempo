//! The pool: every transaction indexed by lane, by rank and by authority.

use crate::{best::*, index::*, lane::*, moves::*, spec::*, subpool::*};
#[cfg(verus_keep_ghost)]
use crate::{lemmas::*, spec::properties::*, trusted::*};
use alloy_primitives::{Address, B256, map::DefaultHashBuilder};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;

verus! {

broadcast use group_hash_axioms;

pub struct IndexedPool<T> {
    lanes: HashMap<NonceId, Lane<T>, DefaultHashBuilder>,
    pending: Subpool<T>,
    queued: Subpool<T>,
    index: Index<T>,
    base_fee: u64,
    next_id: u64,
    limits: Limits,
    model: Ghost<Pool>,
}

// Every operation keeps the pool valid

spec fn part(
    pool: Pool,
    pending: bool,
) -> Map<TxKey, PooledTx> {
    pool.txs.restrict(pool.subpool(pending))
}

/// The transactions that can execute right away, which are all pending.
spec fn ready(pool: Pool) -> Set<TxKey> {
    pool.txs.dom().filter(
        |key: TxKey|
            match key {
                TxKey::Lane(l, nonce) => pool.nonces[l] == nonce,
                TxKey::Expiring(_) => true,
            },
    )
}

spec fn lane_matches<T>(pool: Pool, l: NonceId, lane: Lane<T>) -> bool {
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
    pool: Pool,
    lanes: Map<NonceId, Lane<T>>,
) -> bool {
    &&& forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) <==> lanes.contains_key(l)
    &&& forall|l: NonceId| #[trigger] lanes.contains_key(l) ==> lane_matches(pool, l, lanes[l])
    &&& forall|l: NonceId, n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) ==> lanes.contains_key(l)
}

#[verifier::opaque]
spec fn ids_unique(pool: Pool) -> bool {
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id < pool.next_id
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
}

impl<T> View for IndexedPool<T> {
    type V = Pool;

    closed spec fn view(&self) -> Self::V {
        self.model@
    }
}

impl<T> IndexedPool<T> {
    pub closed spec fn wf(self) -> bool {
        &&& keys_are_lawful()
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
    before: Pool,
    key: TxKey,
    removed: Option<Stored<T>>,
) -> bool {
    match removed {
        Some(stored) => stored@.tx.key == key && before.has(stored@),
        None => !before.txs.contains_key(key),
    }
}

spec fn same_other_lanes(
    a: Pool,
    b: Pool,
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

proof fn lemma_lanes_used<T>(pool: Pool, lanes: Map<NonceId, Lane<T>>)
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

proof fn lemma_no_gap(pool: Pool, l: NonceId, nonce: u64)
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

proof fn lemma_is_pending<T>(pool: Pool, l: NonceId, lane: Lane<T>)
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
    before: Pool,
    after: Pool,
    lanes: Map<NonceId, Lane<T>>,
    l: NonceId,
    lane: Option<Lane<T>>,
    noted: Subpool<T>,
    pending: Map<TxKey, PooledTx>,
    queued: Map<TxKey, PooledTx>,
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
    pool: Pool,
    l: NonceId,
    lane: Lane<T>,
    pending: Subpool<T>,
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
    before: Pool,
    after: Pool,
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
            key is Lane ==> before.is_pending(key) == after.is_pending(key),
{
    assert forall|key: TxKey| key is Lane implies #[trigger] before.is_pending(key) == after.is_pending(key) by {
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
    pool: Pool,
    lanes: Map<NonceId, Lane<T>>,
    l: NonceId,
    nonce: u64,
)
    requires
        lanes_match(pool, lanes),
        lanes.contains_key(l),
    ensures
        ({
            let after = pool.without(TxKey::Lane(l, nonce));
            &&& after.txs == pool.txs.remove(TxKey::Lane(l, nonce))
            &&& same_other_lanes(pool, after, l)
            &&& after.nonces.contains_key(l) <==> exists|n: u64| n != nonce && #[trigger] has_nonce(lanes[l].txs@, n)
            &&& after.nonces.contains_key(l) ==> after.nonces[l] == pool.nonces[l]
        }),
{
    let after = pool.without(TxKey::Lane(l, nonce));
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
    pool: Pool,
    lanes: Map<NonceId, Lane<T>>,
    key: TxKey,
)
    requires
        lanes_match(pool, lanes),
        !pool.txs.contains_key(key),
    ensures
        pool.without(key) == pool,
{
    let after = pool.without(key);
    assert(after.txs =~= pool.txs);
    assert forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
        let lane = lanes[l];
        assert(lane_matches(pool, l, lane));
        assert(has_nonce(lane.txs@, lane.txs@[0].nonce));
        assert(pool.txs.contains_key(TxKey::Lane(l, lane.txs@[0].nonce)));
    }
    assert(after.nonces =~= pool.nonces);
}

/// Taking out an expiring nonce transaction affects no lane.
proof fn lemma_without_expiring<T>(pool: Pool, lanes: Map<NonceId, Lane<T>>, slot: B256)
    requires
        lanes_match(pool, lanes),
    ensures
        pool.without(TxKey::Expiring(slot)) == (Pool { txs: pool.txs.remove(TxKey::Expiring(slot)), ..pool }),
        lanes_match(pool.without(TxKey::Expiring(slot)), lanes),
{
    let after = pool.without(TxKey::Expiring(slot));
    assert(after.txs =~= pool.txs.remove(TxKey::Expiring(slot)));
    lemma_lanes_used(pool, lanes);
    assert forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) implies after.nonces.contains_key(l) by {
        let n = choose|n: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(l, n));
        assert(after.txs.contains_key(TxKey::Lane(l, n)));
    }
    assert(after.nonces =~= pool.nonces);
    lemma_lanes_kept(pool, after, lanes);
}

/// Without these expiring nonce transactions, all others stay what they are.
proof fn lemma_expiring_gone<T>(before: Pool, after: Pool, lanes: Map<NonceId, Lane<T>>, gone: Set<TxKey>)
    requires
        lanes_match(before, lanes),
        ids_unique(before),
        after == (Pool { txs: before.txs.remove_keys(gone), ..before }),
        forall|key: TxKey| #[trigger] gone.contains(key) ==> key is Expiring,
    ensures
        lanes_match(after, lanes),
        ids_unique(after),
        part(after, true) == part(before, true).remove_keys(gone),
        part(after, false) == part(before, false),
        ready(after) == ready(before).difference(gone),
{
    lemma_lanes_kept(before, after, lanes);
    assert(part(after, true) =~= part(before, true).remove_keys(gone));
    assert(part(after, false) =~= part(before, false));
    assert(ready(after) =~= ready(before).difference(gone));
    assert(ids_unique(after)) by {
        reveal(ids_unique);
    }
}

/// The new nonce of a lane that has no transactions changes nothing.
proof fn lemma_no_lane<T>(pool: Pool, lanes: Map<NonceId, Lane<T>>, l: NonceId, nonce: u64)
    requires
        lanes_match(pool, lanes),
        !lanes.contains_key(l),
    ensures
        pool.pass(l, nonce) == (pool, UpdatedView { mined: seq![], promoted: seq![], evicted: seq![] }),
{
    let after = pool.with_nonce(l, nonce);
    assert(!pool.nonces.contains_key(l));
    assert forall|n: u64| !#[trigger] pool.txs.contains_key(TxKey::Lane(l, n)) by {}
    lemma_lanes_used(pool, lanes);
    assert forall|key: TxKey| #[trigger] pool.txs.contains_key(key) implies !in_lane(key, l) by {
        if in_lane(key, l) {
            assert(pool.txs.contains_key(TxKey::Lane(l, key->Lane_1)));
        }
    }
    assert(after.txs =~= pool.txs);
    assert(after.nonces =~= pool.nonces);
    let none = Seq::<Stored<T>>::empty();
    lemma_lists(pool, l, seq![], none, |n: u64| n < nonce);
    lemma_lists(after, l, seq![], none, |n: u64| pool.is_promoted(TxKey::Lane(l, n), after));
    assert(contents(none) =~= seq![]);
}

proof fn lemma_parts_distinct(pool: Pool)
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
    before: Pool,
    after: Pool,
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

impl<T> IndexedPool<T> {
    pub fn new(limits: Limits) -> (pool: Self)
        ensures
            pool.wf(),
            pool@ == Pool::new(limits),
            is_valid(pool@),
    {
        proof {
            hashing_works();
        }
        let pool = IndexedPool {
            lanes: HashMap::default(),
            pending: Subpool::new(),
            queued: Subpool::new(),
            index: Index::new(),
            base_fee: 0,
            next_id: 0,
            limits,
            model: Ghost(Pool::new(limits)),
        };
        assert(ids_unique(pool@)) by {
            reveal(ids_unique);
        }
        assert(part(pool@, true) =~= Map::empty());
        assert(part(pool@, false) =~= Map::empty());
        assert(pool.pending.ready() =~= ready(pool@));
        proof {
            new_is_valid(limits);
        }
        pool
    }

    /// Takes out the transactions with these hashes, which can leave later ones of their lanes queued.
    pub fn remove(&mut self, hashes: &[B256]) -> (removed: Removed<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, removed.deep_view()) == old(self)@.remove(hashes@),
            is_valid(old(self)@) ==> is_valid(final(self)@),
    {
        let mut removed = Vec::with_capacity(hashes.len());
        let ghost start = self@;
        let mut i = 0;
        proof {
            reveal_with_fuel(Seq::fold_left, 1);
            assert(contents(removed@) =~= seq![]);
        }
        while i < hashes.len()
            invariant
                self.wf(),
                i <= hashes.len(),
                (self@, contents(removed@)) == without_hashes(start, hashes@.take(i as int)),
            decreases hashes.len() - i,
        {
            proof {
                self.index.lemma_unique();
                reveal_with_fuel(Seq::fold_left, 2);
                assert(hashes@.take(i + 1).drop_last() =~= hashes@.take(i as int));
                assert(hashes@.take(i + 1).last() == hashes@[i as int]);
            }
            let ghost before = self@;
            let ghost listed = removed@;
            if let Some(stored) = self.index.get(&hashes[i]) {
                let key = stored.tx.facts.key;
                assert(before.get_by_hash(hashes@[i as int]) == Some(stored@));
                if let Some(stored) = self.take(key) {
                    removed.push(stored);
                    assert(contents(removed@) =~= contents(listed).push(stored@));
                }
            }
            i = i + 1;
        }
        assert(hashes@.take(hashes.len() as int) =~= hashes@);
        let evicted = self.enforce_subpools();
        proof {
            lemma_contents(&removed);
            lemma_contents(&evicted);
            if is_valid(start) {
                remove_keeps_valid(start, hashes@);
            }
        }
        Removed { removed, evicted }
    }

    /// Evicts what no longer fits after transactions were taken out or got another next nonce.
    fn enforce_subpools(&mut self) -> (evicted: Vec<Stored<T>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, contents(evicted@)) == old(self)@.enforce_subpools(),
    {
        let ghost start = self@;
        let mut evicted = Evicted { txs: Vec::new(), nonces: Nonces::new() };
        self.enforce(&Limit::Queued, None, &mut evicted, Ghost(start));
        self.enforce(&Limit::Pending, None, &mut evicted, Ghost(start));
        proof {
            let (within, queued) = start.enforce(Limit::Queued);
            let (_, pending) = within.enforce(Limit::Pending);
            assert(keys_of(evicted.txs@) =~= queued + pending);
            lemma_txs_of(start, evicted.txs@);
        }
        evicted.txs
    }

    fn take(&mut self, key: TxKey) -> (removed: Option<Stored<T>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(key),
            is_removed(old(self)@, key, removed),
    {
        match key {
            TxKey::Lane(l, nonce) => self.remove_from_lane(l, nonce),
            TxKey::Expiring(id) => self.remove_expiring(id),
        }
    }

    fn remove_expiring(&mut self, slot: B256) -> (removed: Option<Stored<T>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(TxKey::Expiring(slot)),
            is_removed(old(self)@, TxKey::Expiring(slot), removed),
    {
        let ghost key = TxKey::Expiring(slot);
        let ghost before = self@;
        proof {
            assert(before.txs.contains_key(TxKey::Expiring(slot)) <==> part(before, true).contains_key(key));
        }
        let Some(stored) = self.index.take_expiring(&slot, Ghost(Set::empty())) else {
            proof {
                lemma_without_absent(before, self.lanes@, key);
            }
            return None;
        };
        // Only then forget the hash: this way, reading the transaction from memory delays nothing.
        self.pending.remove(&stored, self.base_fee);
        self.index.forget_taken(&stored, Ghost(Set::empty().insert(key)));
        proof {
            let after = before.without(key);
            lemma_without_expiring(before, self.lanes@, slot);
            assert(Set::empty().insert(key).remove(key) =~= Set::<TxKey>::empty());
            assert(before.txs.remove(key) =~= before.txs.remove_keys(Set::empty().insert(key)));
            lemma_expiring_gone(before, after, self.lanes@, Set::empty().insert(key));
            assert(self.pending@ =~= part(after, true));
            assert(self.pending.ready() =~= ready(after));
            self.model@ = after;
        }
        Some(stored)
    }

    fn remove_from_lane(&mut self, l: NonceId, nonce: u64) -> (removed: Option<Stored<T>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(TxKey::Lane(l, nonce)),
            is_removed(old(self)@, TxKey::Lane(l, nonce), removed),
    {
        let ghost key = TxKey::Lane(l, nonce);
        let ghost before = self@;
        let ghost after = before.without(key);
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
    fn check(&self, tx: &PoolTx<T>, Ghost(admitted): Ghost<Result<Pool, Reject>>, state_nonce: u64) -> (nonce: Result<
        Option<u64>,
        Reject,
    >)
        requires
            self.wf(),
            admitted == self@.admit(tx@, state_nonce),
        ensures
            match nonce {
                Ok(nonce) => admitted is Ok && (tx@.key matches TxKey::Lane(l, _) ==> nonce == self@.nonces.get(l)),
                Err(reject) => admitted == Err::<Pool, _>(reject),
            },
    {
        if self.index.get(&tx.facts.hash).is_some() {
            return Err(Reject::AlreadyImported);
        }
        let mut known = None;
        match tx.facts.key {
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

    fn is_underpriced(&self, tx: &PoolTx<T>, replaced: &PoolTx<T>) -> (underpriced: bool)
        requires
            self.wf(),
        ensures
            underpriced == self@.is_underpriced(tx@, replaced@),
    {
        tx.facts.max_fee < self.bumped(replaced.facts.max_fee) || tx.facts.max_priority_fee < self.bumped(
            replaced.facts.max_priority_fee,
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
    #[verifier::rlimit(40)]
    fn insert(&mut self, l: NonceId, nonce: u64, next: u64, stored: Stored<T>) -> (added: Added<T>)
        requires
            old(self).wf(),
            stored@.tx.key == TxKey::Lane(l, nonce),
            is_new(old(self)@, stored@),
            old(self)@.nonces.contains_key(l) ==> old(self)@.nonces[l] <= next,
        ensures
            final(self).wf(),
            final(self)@ == with_stored(old(self)@, stored, next),
            added.stored == stored,
            added.evicted@.len() == 0,
            added.mined@.len() == 0,
            added.pending == final(self)@.is_pending(TxKey::Lane(l, nonce)),
            is_removed(old(self)@, TxKey::Lane(l, nonce), added.replaced),
            contents(added.promoted@) == final(self)@.lane_txs(
                l,
                |n: u64| n != nonce && old(self)@.is_promoted(TxKey::Lane(l, n), final(self)@),
            ),
    {
        let ghost key = TxKey::Lane(l, nonce);
        let ghost id = stored.id;
        let ghost before = self@;
        let ghost after = with_stored(before, stored, next);
        let ghost lanes = self.lanes@;
        let lane = match self.lanes.entry(l) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Lane { nonce: next, pending: 0, txs: Vec::new() }),
        };
        let ghost whole = *lane;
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
            assert(before.txs.contains_key(TxKey::Lane(l, nonce)) <==> replaces);
        }
        if replaces {
            proof {
                assert(before.txs[TxKey::Lane(l, whole.txs@[index as int].nonce)] == pooled(whole.txs@[index as int]));
            }
            let old = &lane.txs[index].stored;
            self.index.remove(old);
            replaced = Some(old.share());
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
            lane,
            index,
            replaces,
            next,
            LaneTx { nonce, stored: stored.share() },
            self.base_fee,
        );
        proof {
            lemma_placed(before, after, l, whole, *lane, index as int, placed, replaces);
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            self.model@ = after;
            lemma_settled(before, after, lanes, l, Some(*lane), self.pending, self.pending@, self.queued@);
            lemma_is_pending(after, l, *lane);
            assert(lane.txs@[index as int].nonce == nonce);
            lemma_promoted(before, after, l, whole, *lane, index as int, replaces, promoted@);
        }
        let pending = index < lane.pending;
        assert(self.lanes@ =~= lanes.insert(l, *lane));
        Added { stored, pending, replaced, promoted, mined: Vec::new(), evicted: Vec::new() }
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
    fn insert_expiring(&mut self, stored: Stored<T>) -> (added: Added<T>)
        requires
            old(self).wf(),
            stored@.tx.key is Expiring,
            is_new(old(self)@, stored@),
            !old(self)@.txs.contains_key(stored@.tx.key),
        ensures
            final(self).wf(),
            final(self)@ == with_stored(old(self)@, stored, 0),
            added.stored == stored,
            added.pending && added.replaced is None && added.promoted@.len() == 0 && added.evicted@.len() == 0
                && added.mined@.len() == 0,
    {
        let ghost key = stored@.tx.key;
        let ghost before = self@;
        let ghost after = with_stored(before, stored, 0);
        proof {
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
        }
        self.index.insert(&stored);
        self.pending.insert(&stored, true, self.base_fee);
        proof {
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true).insert(key, stored@));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before).insert(key));
            self.model@ = after;
        }
        Added { stored, pending: true, replaced: None, promoted: Vec::new(), mined: Vec::new(), evicted: Vec::new() }
    }

    /// Admits an expiring nonce transaction, unless the pool has it. Also returns the most pending
    /// transactions that any of its authorities now has.
    #[inline(always)]
    fn admit_expiring(&mut self, tx: Arc<PoolTx<T>>, slot: B256, Ghost(state_nonce): Ghost<u64>) -> (admitted: Option<(Added<T>, usize)>)
        requires
            old(self).wf(),
            old(self).next_id < usize::MAX,
            tx@.key == TxKey::Expiring(slot),
        ensures
            final(self).wf(),
            match admitted {
                Some((added, most)) => {
                    &&& old(self)@.admit(tx@, state_nonce) == Ok::<_, Reject>(final(self)@)
                    &&& added.stored@ == (PooledTx { tx: tx@, id: old(self)@.next_id })
                    &&& added.pending && final(self)@.is_pending(tx@.key)
                    &&& is_removed(old(self)@, tx@.key, added.replaced)
                    &&& added.evicted@.len() == 0 && added.mined@.len() == 0 && added.promoted@.len() == 0
                    &&& is_most(final(self)@, tx@, most)
                },
                None => final(self)@ == old(self)@ && old(self)@.admit(tx@, state_nonce) == Err::<Pool, _>(Reject::AlreadyImported),
            },
    {
        let ghost before = self@;
        let id = self.next_id;
        proof {
            reveal(ids_unique);
        }
        let Some(stored) = self.index.try_insert_expiring(tx, slot, id) else {
            return None;
        };
        let most = self.pending.insert(&stored, true, self.base_fee);
        self.next_id = id + 1;
        let ghost after = with_stored(Pool { next_id: (id + 1) as u64, ..before }, stored, 0);
        proof {
            assert(ids_unique(after)) by {
                reveal(ids_unique);
            }
            lemma_lanes_kept(before, after, self.lanes@);
            assert(part(after, true) =~= part(before, true).insert(tx@.key, stored@));
            assert(part(after, false) =~= part(before, false));
            assert(ready(after) =~= ready(before).insert(tx@.key));
            self.model@ = after;
            assert(before.with(tx@).txs =~= after.txs);
            assert(before.with(tx@) == after);
        }
        Some((Added { stored, pending: true, replaced: None, promoted: Vec::new(), mined: Vec::new(), evicted: Vec::new() }, most))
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
    #[inline(never)]
    fn admit(&mut self, tx: Arc<PoolTx<T>>, state_nonce: u64, known: Option<u64>) -> (added: Added<T>)
        requires
            old(self).wf(),
            is_consistent(old(self)@),
            old(self)@.admit(tx@, state_nonce) is Ok,
            tx@.key matches TxKey::Lane(l, _) && known == old(self)@.nonces.get(l),
        ensures
            final(self).wf(),
            old(self)@.admit(tx@, state_nonce) == Ok::<_, Reject>(final(self)@),
            added.stored@ == (PooledTx { tx: tx@, id: old(self)@.next_id }),
            added.pending == final(self)@.is_pending(tx@.key),
            is_removed(old(self)@, tx@.key, added.replaced),
            added.evicted@.len() == 0,
            contents(added.mined@) == match tx@.key {
                TxKey::Lane(lane, _) => old(self)@.lane_txs(lane, |n: u64| n < state_nonce),
                TxKey::Expiring(_) => seq![],
            },
            contents(added.promoted@) == match tx@.key {
                TxKey::Lane(lane, nonce) => final(self)@.lane_txs(
                    lane,
                    |n: u64| n != nonce && old(self)@.is_promoted(TxKey::Lane(lane, n), final(self)@),
                ),
                TxKey::Expiring(_) => seq![],
            },
    {
        let ghost before = self@;
        let ghost admitted = before.admit(tx@, state_nonce)->Ok_0;
        let ghost key = tx@.key;
        let id = self.next_id;
        proof {
            reveal(ids_unique);
        }
        self.set_next_id(id + 1);
        let ghost mid = self@;
        let key = tx.facts.key;
        let stored = Stored { tx, id };
        proof {
            assert(is_new(mid, stored@));
            assert(ids_unique(mid));
        }
        match key {
            TxKey::Expiring(_) => vstd::pervasive::unreached(),
            TxKey::Lane(lane, nonce) => {
                let next = match known {
                    Some(known) if known > state_nonce => known,
                    _ => state_nonce,
                };
                let mut added = self.insert(lane, nonce, next, stored);
                let ghost inserted = self@;
                if let Some(known) = known {
                    if known < state_nonce {
                        self.drop_outdated(lane, nonce, state_nonce, &mut added, Ghost(before), Ghost(mid));
                        proof {
                            assert(before.with(tx@).nonces.insert(lane, state_nonce) =~= inserted.nonces.insert(lane, state_nonce));
                            assert(before.with(tx@).txs =~= inserted.txs);
                            assert(self@ == admitted);
                        }
                        return added;
                    }
                }
                if state_nonce < next {
                    self.set_next(lane, state_nonce);
                    added.pending = self.is_lane_tx_pending(lane, nonce);
                    if !added.pending {
                        added.promoted = Vec::new();
                    }
                    proof {
                        assert(self@.txs.contains_key(key));
                        assert(inserted.txs.dom() =~= mid.txs.dom().insert(key));
                        assert forall|n: u64| n != nonce implies #[trigger] mid.is_promoted(TxKey::Lane(lane, n), self@) == (
                        mid.is_promoted(TxKey::Lane(lane, n), inserted) && added.pending) by {
                            lemma_lowered(mid, inserted, self@, lane, nonce, n);
                        }
                    }
                }
                proof {
                    let with = before.with(tx@);
                    assert(with.txs.contains_key(TxKey::Lane(lane, nonce)));
                    lemma_none_outdated(before, with, lane, state_nonce);
                    lemma_lane_txs(before, lane, |n: u64| n < state_nonce, contents(added.mined@), seq![]);
                    assert(with.txs =~= self@.txs);
                    assert(self@.nonces =~= admitted.nonces);
                    assert(self@ == admitted);
                    lemma_same_pending(before, mid);
                    let first = |n: u64| n != nonce && mid.is_promoted(TxKey::Lane(lane, n), inserted);
                    let goal = |n: u64| n != nonce && before.is_promoted(TxKey::Lane(lane, n), self@);
                    assert forall|n: u64| #[trigger] goal(n) == (n != nonce && mid.is_promoted(TxKey::Lane(lane, n), self@)) by {}
                    if state_nonce < next && !added.pending {
                        assert(nonces_of(added.promoted@) =~= seq![]);
                        assert forall|n: u64| #[trigger] self@.txs.contains_key(TxKey::Lane(lane, n)) implies !goal(n) by {}
                        lemma_lane_txs(self@, lane, goal, contents(added.promoted@), seq![]);
                    } else {
                        assert forall|n: u64| #[trigger] inserted.txs.contains_key(TxKey::Lane(lane, n)) implies first(n) == goal(n) by {
                            assert(goal(n) == (n != nonce && mid.is_promoted(TxKey::Lane(lane, n), self@)));
                        }
                        lemma_same_lane(inserted, self@, lane, first, goal);
                    }
                }
                added
            },
        }
    }

    /// Takes out the lane's transactions below its new nonce, which the added one brought.
    fn drop_outdated(
        &mut self,
        l: NonceId,
        nonce: u64,
        next: u64,
        added: &mut Added<T>,
        Ghost(before): Ghost<Pool>,
        Ghost(mid): Ghost<Pool>,
    )
        requires
            old(self).wf(),
            next <= nonce,
            before.txs == mid.txs,
            before.nonces == mid.nonces,
            old(self)@.txs == mid.txs.insert(TxKey::Lane(l, nonce), old(added).stored@),
            old(self)@.nonces.contains_key(l),
            old(self)@.nonces[l] == next,
            old(added).pending == old(self)@.is_pending(TxKey::Lane(l, nonce)),
            contents(old(added).promoted@) == old(self)@.lane_txs(
                l,
                |n: u64| n != nonce && mid.is_promoted(TxKey::Lane(l, n), old(self)@),
            ),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.with_nonce(l, next),
            final(added).stored == old(added).stored,
            final(added).replaced == old(added).replaced,
            final(added).evicted == old(added).evicted,
            final(added).pending == final(self)@.is_pending(TxKey::Lane(l, nonce)),
            contents(final(added).mined@) == before.lane_txs(l, |n: u64| n < next),
            contents(final(added).promoted@) == final(self)@.lane_txs(
                l,
                |n: u64| n != nonce && before.is_promoted(TxKey::Lane(l, n), final(self)@),
            ),
    {
        let ghost inserted = self@;
        let ghost listed = added.promoted@;
        let ghost first = |n: u64| n != nonce && mid.is_promoted(TxKey::Lane(l, n), inserted);
        proof {
            self.is_linked();
        }
        let update = self.set_lane_nonce(l, next);
        added.mined = update.mined;
        // The outdated ones became pending with the insertion, as nothing is missing below the
        // lane's nonce. They are the first in the list.
        let mut count = 0;
        while count < added.promoted.len() && match added.promoted[count].tx.facts.key {
            TxKey::Lane(_, n) => n < next,
            TxKey::Expiring(_) => false,
        }
            invariant
                count <= added.promoted.len(),
                added.promoted@ == listed,
                forall|i: int| 0 <= i < count ==> (#[trigger] contents(listed)[i]).tx.key->Lane_1 < next,
            decreases added.promoted.len() - count,
        {
            assert(contents(listed)[count as int].tx.key->Lane_1 < next);
            count = count + 1;
        }
        let promoted = added.promoted.split_off(count);
        added.promoted = promoted;
        proof {
            let after = self@;
            let goal = |n: u64| n != nonce && before.is_promoted(TxKey::Lane(l, n), after);
            assert(is_without_outdated(inserted, after, l, next));
            lemma_same_pending(before, mid);
            assert(after.nonces.contains_key(l) && after.nonces[l] == next) by {
                assert(after.txs.contains_key(TxKey::Lane(l, nonce)));
            }
            assert forall|n: u64| n >= next && #[trigger] inserted.txs.contains_key(TxKey::Lane(l, n)) implies inserted.is_pending(
                TxKey::Lane(l, n),
            ) == after.is_pending(TxKey::Lane(l, n)) by {
                lemma_pending_after(inserted, after, l, next, n);
            }
            assert(inserted.txs.contains_key(TxKey::Lane(l, nonce)));
            assert forall|n: u64| n >= next && #[trigger] inserted.txs.contains_key(TxKey::Lane(l, n)) implies first(n) == goal(n) by {
                assert(before.is_pending(TxKey::Lane(l, n)) == mid.is_pending(TxKey::Lane(l, n)));
            }
            lemma_same_in_lane(inserted, before, l, |n: u64| n < next);
            let nonces = lemma_listed_nonces(inserted, l, first);
            if count < listed.len() {
                assert(nonces.contains(nonces[count as int]));
                assert(contents(listed)[count as int] == listed[count as int]@);
                assert(contents(listed)[count as int].tx.key == TxKey::Lane(l, nonces[count as int]));
            }
            lemma_listed_after(inserted, after, l, next, first, goal, count as int);
            assert(contents(added.promoted@) =~= contents(listed).skip(count as int));
        }
    }

    /// Adds a transaction, or replaces the one with its lane and nonce.
    #[inline(always)]
    pub fn add(&mut self, tx: Arc<PoolTx<T>>, state_nonce: u64) -> (result: Result<Added<T>, Reject>)
        requires
            old(self).wf(),
            is_consistent(old(self)@),
        ensures
            final(self).wf(),
            (final(self)@, result.deep_view()) == old(self)@.add(tx@, state_nonce),
            is_valid(old(self)@) ==> is_valid(final(self)@),
    {
        let mut known = None;
        let mut most = None;
        let mut added = match tx.facts.key {
            TxKey::Expiring(slot) if self.next_id < usize::MAX as u64 => {
                let Some((added, count)) = self.admit_expiring(tx, slot, Ghost(state_nonce)) else {
                    return Err(Reject::AlreadyImported);
                };
                assert(contents(added.promoted@) =~= seq![]);
                assert(contents(added.mined@) =~= seq![]);
                most = Some(count);
                added
            },
            _ => {
                known = self.check(&tx, Ghost(self@.admit(tx@, state_nonce)), state_nonce)?;
                self.admit(tx, state_nonce, known)
            },
        };
        let ghost admitted = self@;
        let mut evicted = Evicted { txs: Vec::new(), nonces: Nonces::new() };
        assert(is_gone(evicted.txs@, admitted, self@));
        if let Err(reject) = self.trim(&added.stored, most, &mut evicted, Ghost(admitted)) {
            self.undo_with_outdated(added, known, state_nonce, evicted, Ghost(*old(self)), Ghost(admitted));
            return Err(reject);
        }
        added.evicted = evicted.txs;
        proof {
            let before = old(self)@;
            lemma_txs_of(admitted, evicted.txs@);
            lemma_contents(&added.promoted);
            lemma_contents(&added.mined);
            lemma_contents(&added.evicted);
            if is_valid(before) {
                add_keeps_valid(before, tx@, state_nonce);
            }
        }
        Ok(added)
    }

    /// Puts the pool back to what it was before the transaction was admitted, with what that
    /// outdated.
    #[inline(never)]
    fn undo_with_outdated(
        &mut self,
        added: Added<T>,
        known: Option<u64>,
        state_nonce: u64,
        evicted: Evicted<T>,
        Ghost(old_self): Ghost<Self>,
        Ghost(admitted): Ghost<Pool>,
    )
        requires
            old(self).wf(),
            old_self.wf(),
            old_self@.admit(admitted.txs[added.stored@.tx.key].tx, state_nonce) == Ok::<_, Reject>(admitted),
            admitted.has(added.stored@),
            is_trimmed(admitted, old(self)@, evicted),
            old(self)@.has(added.stored@),
            is_removed(old_self@, added.stored@.tx.key, added.replaced),
            added.stored.id == old_self@.next_id,
            added.stored@.tx.key matches TxKey::Lane(l, _) ==> known == old_self@.nonces.get(l),
            contents(added.mined@) == match added.stored@.tx.key {
                TxKey::Lane(l, _) => old_self@.lane_txs(l, |n: u64| n < state_nonce),
                TxKey::Expiring(_) => seq![],
            },
        ensures
            final(self).wf(),
            final(self)@ == old_self@,
    {
        let ghost before = old_self@;
        let ghost key = added.stored@.tx.key;
        // The pool with the transaction and with what it outdated.
        let ghost whole = Pool {
            nonces: match key {
                TxKey::Lane(l, _) => before.nonces.insert(l, state_nonce),
                TxKey::Expiring(_) => before.nonces,
            },
            ..before.with(admitted.txs[key].tx)
        };
        let mut added = added;
        let mut evicted = evicted;
        let ghost trimmed = evicted;
        let ghost mined = added.mined@;
        let mut left = added.mined.len();
        evicted.txs.append(&mut added.mined);
        while left > 0
            invariant
                left == evicted.txs.len() - evicted.nonces@.len(),
                evicted.txs@ == trimmed.txs@ + mined,
                trimmed.nonces@.len() == trimmed.txs.len(),
                trimmed.nonces@.len() <= evicted.nonces@.len() <= evicted.txs.len(),
                forall|i: int| 0 <= i < trimmed.nonces@.len() ==> #[trigger] evicted.nonces@[i] == trimmed.nonces@[i],
                forall|i: int| trimmed.nonces@.len() <= i < evicted.nonces@.len() ==> #[trigger] evicted.nonces@[i] == state_nonce,
            decreases left,
        {
            evicted.nonces.push(state_nonce);
            left = left - 1;
        }
        proof {
            old_self.is_linked();
            lemma_with_outdated(before, whole, admitted, self@, admitted.txs[key], state_nonce, trimmed, evicted, mined);
        }
        self.undo(added, known, evicted, Ghost(old_self), Ghost(whole))
    }

    /// Puts the pool back to what it was before the transaction was admitted, given what is
    /// missing.
    fn undo(
        &mut self,
        added: Added<T>,
        known: Option<u64>,
        evicted: Evicted<T>,
        Ghost(old_self): Ghost<Self>,
        Ghost(admitted): Ghost<Pool>,
    )
        requires
            old(self).wf(),
            old_self.wf(),
            is_admitted(old_self@, admitted, added.stored@),
            is_trimmed(admitted, old(self)@, evicted),
            old(self)@.has(added.stored@),
            is_removed(old_self@, added.stored@.tx.key, added.replaced),
            added.stored.id == old_self@.next_id,
            added.stored@.tx.key matches TxKey::Lane(l, _) ==> known == old_self@.nonces.get(l),
        ensures
            final(self).wf(),
            final(self)@ == old_self@,
    {
        let ghost before = old_self@;
        let ghost key = added.stored@.tx.key;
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
            old_self.is_linked();
            lemma_lanes_used(before, old_self.lanes@);
            assert(trimmed.txs.contains_key(key));
            assert(before.txs.contains_key(key) || !before.txs.contains_key(key));
        }
        if let TxKey::Lane(l, _) = added.stored.tx.facts.key {
            assert(self@.nonces.contains_key(l)) by {
                self.is_linked();
                assert(self@.txs.contains_key(TxKey::Lane(l, key->Lane_1)));
            }
            next = self.next_nonce(&l).unwrap();
        }
        self.take(added.stored.tx.facts.key);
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
                is_linked(goal),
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
            let key = stored.tx.facts.key;
            proof {
                assert(missing =~= evicted.txs@.push(stored));
                assert(nonces =~= evicted.nonces@.push(nonce));
                assert(missing[missing.len() - 1] == stored);
                assert(keys_of(missing)[missing.len() - 1] == key);
                assert(keys_of(missing).contains(key));
                assert(goal.has(stored@) && !now.txs.contains_key(key));
                assert(knows_nonce(goal, key, nonce));
                assert forall|other: TxKey| #[trigger] now.txs.contains_key(other) implies now.txs[other].id != stored.id
                    && now.txs[other].tx.hash != stored@.tx.hash by {
                    assert(goal.txs.contains_key(other) && goal.txs.contains_key(key));
                }
                assert(stored.id < now.next_id) by {
                    reveal(ids_unique);
                }
                assert forall|i: int| 0 <= i < evicted.txs.len() implies knows_nonce(
                    goal,
                    (#[trigger] evicted.txs@[i])@.tx.key,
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
            self.is_linked();
            assert forall|l: NonceId| #[trigger] before.nonces.contains_key(l) implies self@.nonces.contains_key(l) by {
                let n = choose|n: u64| #[trigger] before.txs.contains_key(TxKey::Lane(l, n));
                assert(self@.txs.contains_key(TxKey::Lane(l, n)));
            }
            assert forall|l: NonceId| #[trigger] self@.nonces.contains_key(l) implies before.nonces.contains_key(l)
                && self@.nonces[l] == goal.nonces[l] by {
                assert(goal.nonces.contains_key(l));
            }
        }
        if let TxKey::Lane(l, _) = added.stored.tx.facts.key {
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

    /// Evicts until the limits hold, unless that would evict the new transaction. If most is known,
    /// no authority of the new transaction has more pending ones than that.
    #[inline(always)]
    fn trim(
        &mut self,
        new: &Stored<T>,
        most: Option<usize>,
        evicted: &mut Evicted<T>,
        Ghost(start): Ghost<Pool>,
    ) -> (fits: Result<(), Reject>)
        requires
            most matches Some(most) ==> is_most(old(self)@, new@.tx, most),
            old(self).wf(),
            old(self)@.has(new@),
            old(evicted).txs@.len() == 0,
            is_trimmed(start, old(self)@, *old(evicted)),
        ensures
            final(self).wf(),
            final(self)@.has(new@),
            is_trimmed(start, final(self)@, *final(evicted)),
            old(self)@.enforce_all(limits_of(new@.tx), new@.tx.key) == match fits {
                Ok(_) => Ok((final(self)@, keys_of(final(evicted).txs@))),
                Err(reject) => Err(reject),
            },
    {
        let ghost tx = self@.txs[new@.tx.key].tx;
        let ghost limits = limits_of(tx);
        let ghost key = new@.tx.key;
        proof {
            lemma_limits_of(tx);
        }
        assert(old(self)@.enforce_all(limits.take(slots_before(tx, 0)), key) == Ok::<_, Reject>(
            (old(self)@, keys_of(evicted.txs@)),
        )) by {
            reveal_with_fuel(Seq::fold_left, 1);
            assert(keys_of(evicted.txs@) =~= seq![]);
        }
        for i in 0..6usize
            invariant
                self.wf(),
                self@.has(new@),
                is_trimmed(start, self@, *evicted),
                most matches Some(most) ==> is_most(old(self)@, new@.tx, most),
                evicted.txs@.len() == 0 ==> self@ == old(self)@,
                tx == new@.tx,
                limits == limits_of(tx),
                key == new@.tx.key,
                old(self)@.enforce_all(limits.take(slots_before(tx, i as int)), key) == Ok::<_, Reject>((self@, keys_of(evicted.txs@))),
        {
            let ghost at = slots_before(tx, i as int);
            proof {
                lemma_limits_of(tx);
                reveal_with_fuel(slots_before, 2);
            }
            let limit = if i == 5 {
                Limit::Pending
            } else if i == 4 {
                Limit::Queued
            } else if let Some(authority) = new.tx.facts.authorities[i] {
                if evicted.txs.len() == 0 {
                    if let Some(most) = most {
                        assert(new@.tx.authorities@[i as int] == Some(authority));
                        assert(new@.tx.names(authority));
                        if self.has_room(&authority, most) {
                            proof {
                                let limit = Limit::Authority(authority);
                                assert(limits[at] == limit);
                                lemma_enforce_all_step(old(self)@, limits, key, at);
                                assert(self@.enforce(limit) == (self@, Seq::<TxKey>::empty()));
                                assert(keys_of(evicted.txs@) + Seq::<TxKey>::empty() =~= keys_of(evicted.txs@));
                            }
                            continue ;
                        }
                    }
                }
                Limit::Authority(authority)
            } else {
                continue ;
            };
            proof {
                assert(limits[at] == limit);
                lemma_enforce_all_step(old(self)@, limits, key, at);
            }
            let ghost now = self@;
            let ghost listed = keys_of(evicted.txs@);
            if !self.enforce(&limit, Some(new), evicted, Ghost(start)) {
                proof {
                    lemma_enforce_all_fails(old(self)@, limits, key, at + 1);
                }
                return Err(Reject::Full(limit));
            }
            proof {
                assert(evicted.txs@.len() == keys_of(evicted.txs@).len());
                assert(evicted.txs@.len() == 0 ==> listed.len() == 0 && now.enforce(limit).1.len() == 0);
            }
        }
        proof {
            lemma_limits_of(tx);
        }
        assert(limits.take(slots_before(tx, 6)) =~= limits);
        Ok(())
    }

    /// Takes the transaction out and notes what it takes to put it back.
    fn evict(&mut self, key: TxKey, evicted: &mut Evicted<T>, Ghost(start): Ghost<Pool>)
        requires
            old(self).wf(),
            old(self)@.txs.contains_key(key),
            is_trimmed(start, old(self)@, *old(evicted)),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.without(key),
            final(self)@.txs == old(self)@.txs.remove(key),
            is_trimmed(start, final(self)@, *final(evicted)),
            keys_of(final(evicted).txs@) == keys_of(old(evicted).txs@).push(key),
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
            assert(keys_of(evicted.txs@) =~= keys_of(listed).push(key));
            assert(knows_nonce(start, key, nonce)) by {
                if let TxKey::Lane(l, _) = key {
                    assert(before.nonces.contains_key(l));
                }
            }
            assert forall|i: int| 0 <= i < evicted.txs.len() implies knows_nonce(
                start,
                (#[trigger] evicted.txs@[i])@.tx.key,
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
    /// strands.
    pub fn update(&mut self, changes: Vec<Change>) -> (updated: Updated<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, updated.deep_view()) == old(self)@.update(changes@),
            is_valid(old(self)@) ==> is_valid(final(self)@),
    {
        let mut mined = Vec::new();
        let mut promoted = Vec::new();
        let ghost start = self@;
        let mut i = 0;
        proof {
            reveal_with_fuel(Seq::fold_left, 1);
            assert(contents(mined@) =~= seq![]);
            assert(contents(promoted@) =~= seq![]);
        }
        while i < changes.len()
            invariant
                self.wf(),
                i <= changes.len(),
                (self@, updated_view(mined@, promoted@)) == with_changes(start, changes@.take(i as int)),
            ensures
                i == changes.len(),
            decreases changes.len() - i,
        {
            i = self.mine_expiring(&changes, i, &mut mined, Ghost(start), Ghost(promoted@));
            if i == changes.len() {
                break ;
            }
            let change = changes[i];
            self.apply(change, &mut mined, &mut promoted);
            proof {
                assert(changes@.take(i + 1).drop_last() =~= changes@.take(i as int));
                assert(changes@.take(i + 1).last() == change);
                lemma_change(start, changes@.take(i + 1));
            }
            i = i + 1;
        }
        assert(changes@.take(changes.len() as int) =~= changes@);
        let evicted = self.enforce_subpools();
        proof {
            lemma_contents(&mined);
            lemma_contents(&promoted);
            lemma_contents(&evicted);
            if is_valid(start) {
                update_keeps_valid(start, changes@);
            }
        }
        Updated { mined, promoted, evicted }
    }

    /// Applies the changes from start on, until one of a nonce that has a lane. Without a lane, a
    /// change can only have executed an expiring nonce transaction. Taking these out all at once is
    /// much faster than one by one. Returns where it stopped.
    fn mine_expiring(
        &mut self,
        changes: &Vec<Change>,
        start: usize,
        mined: &mut Vec<Stored<T>>,
        Ghost(pool): Ghost<Pool>,
        Ghost(promoted): Ghost<Seq<Stored<T>>>,
    ) -> (end: usize)
        requires
            old(self).wf(),
            start <= changes.len(),
            (old(self)@, updated_view(old(mined)@, promoted)) == with_changes(pool, changes@.take(start as int)),
        ensures
            final(self).wf(),
            start <= end <= changes.len(),
            (final(self)@, updated_view(final(mined)@, promoted)) == with_changes(pool, changes@.take(end as int)),
    {
        let ghost before = self@;
        let ghost listed = mined@;
        let ghost mut now = before;
        let mut gone: Vec<Stored<T>> = Vec::new();
        let mut end = start;
        proof {
            assert(keys_of(gone@).to_set() =~= Set::empty());
            assert(before.txs.remove_keys(Set::empty()) =~= before.txs);
            assert(listed + gone@ =~= listed);
        }
        while end < changes.len() && !self.lanes.contains_key(&changes[end].id)
            invariant
                start <= end <= changes.len(),
                keys_are_lawful(),
                hash_map_inv(&self.lanes),
                self.lanes == old(self).lanes,
                self.pending == old(self).pending,
                self.queued == old(self).queued,
                self.base_fee == old(self).base_fee,
                self.next_id == old(self).next_id,
                self.limits == old(self).limits,
                self.index.is_indexed(keys_of(gone@).to_set()),
                self.index@ == before.txs,
                are_some_of(before.txs, gone@),
                forall|key: TxKey| #[trigger] keys_of(gone@).contains(key) ==> key is Expiring,
                now == (Pool { txs: before.txs.remove_keys(keys_of(gone@).to_set()), ..before }),
                lanes_match(now, self.lanes@),
                (now, updated_view(listed + gone@, promoted)) == with_changes(pool, changes@.take(end as int)),
            decreases changes.len() - end,
        {
            let change = changes[end];
            let ghost last = now;
            let ghost had = gone@;
            let ghost keys = keys_of(had).to_set();
            proof {
                let next = changes@.take(end + 1);
                assert(next.drop_last() =~= changes@.take(end as int));
                assert(next.last() == change);
                lemma_change(pool, next);
            }
            if let NonceId::Slot(slot) = change.id {
                if change.nonce != 0 {
                    if let Some(stored) = self.index.take_expiring(&slot, Ghost(keys)) {
                        gone.push(stored);
                        proof {
                            let key = TxKey::Expiring(slot);
                            assert(keys_of(gone@) =~= keys_of(had).push(key));
                            keys_of(had).lemma_push_to_set_commute(key);
                            assert forall|one: TxKey| #[trigger] keys_of(gone@).contains(one) implies one is Expiring by {
                                assert(keys.insert(key).contains(one));
                            }
                            assert(last.txs.contains_key(key));
                            lemma_without_expiring(last, self.lanes@, slot);
                            now = last.without(key);
                            assert(now.txs =~= before.txs.remove_keys(keys.insert(key)));
                        }
                    }
                }
            }
            proof {
                lemma_no_lane::<T>(now, self.lanes@, change.id, change.nonce);
                assert((now, contents(gone@)) == (last.without_executed(change).0, contents(had) + last.without_executed(change).1));
                assert(contents(listed + gone@) =~= contents(listed + had) + last.apply(change).1.mined);
                assert(contents(promoted) =~= contents(promoted) + last.apply(change).1.promoted);
            }
            end = end + 1;
        }
        if gone.len() > 0 {
            proof {
                assert forall|i: int| 0 <= i < gone.len() implies self.pending@.contains_key((#[trigger] gone@[i])@.tx.key)
                    && self.pending@[gone@[i]@.tx.key] == gone@[i]@ by {
                    assert(keys_of(gone@).contains(keys_of(gone@)[i]));
                }
            }
            self.pending.remove_all(&gone, self.base_fee);
            self.index.forget(&gone);
            proof {
                lemma_expiring_gone(before, now, self.lanes@, keys_of(gone@).to_set());
                self.model@ = now;
            }
        } else {
            assert(keys_of(gone@).to_set() =~= Set::empty());
            assert(now.txs =~= before.txs);
        }
        mined.append(&mut gone);
        end
    }

    /// Adds what it takes out to mined, and what becomes pending to promoted.
    fn apply(
        &mut self,
        change: Change,
        mined: &mut Vec<Stored<T>>,
        promoted: &mut Vec<Stored<T>>,
    )
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.apply(change).0,
            contents(final(mined)@) == contents(old(mined)@) + old(self)@.apply(change).1.mined,
            contents(final(promoted)@) == contents(old(promoted)@) + old(self)@.apply(change).1.promoted,
    {
        let id = change.id;
        let nonce = change.nonce;
        let ghost before = self@;
        let ghost listed = contents(mined@);
        if let NonceId::Slot(slot) = id {
            if nonce != 0 {
                proof {
                    if !before.txs.contains_key(TxKey::Expiring(slot)) {
                        lemma_without_absent(before, self.lanes@, TxKey::Expiring(slot));
                    }
                }
                if let Some(stored) = self.remove_expiring(slot) {
                    mined.push(stored);
                }
            }
        }
        let ghost (rest, executed) = before.without_executed(change);
        assert(self@ == rest);
        assert(contents(mined@) =~= listed + executed);
        let mut update = self.set_lane_nonce(id, nonce);
        let ghost more = update;
        mined.append(&mut update.mined);
        promoted.append(&mut update.promoted);
        assert(contents(mined@) =~= listed + (executed + contents(more.mined@)));
        assert(contents(promoted@) =~= contents(old(promoted)@) + contents(more.promoted@));
    }

    /// The lane's nonce on chain changed: drops what it passed, and moves what it connects or
    /// strands.
    fn set_lane_nonce(&mut self, l: NonceId, nonce: u64) -> (update: NonceUpdate<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            (final(self)@, updated_view(update.mined@, update.promoted@)) == old(self)@.pass(l, nonce),
    {
        let ghost before = self@;
        let ghost after = before.with_nonce(l, nonce);
        let ghost lanes = self.lanes@;
        assert(before.nonces.contains_key(l) <==> lanes.contains_key(l));
        if !self.lanes.contains_key(&l) {
            proof {
                lemma_no_lane(before, lanes, l, nonce);
                assert(contents(Seq::<Stored<T>>::empty()) =~= seq![]);
            }
            return NonceUpdate { mined: Vec::new(), promoted: Vec::new() };
        }
        let Entry::Occupied(mut entry) = self.lanes.entry(l) else {
            return NonceUpdate { mined: Vec::new(), promoted: Vec::new() };
        };
        let lane = entry.get_mut();
        let ghost whole = *lane;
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
            lane,
            nonce,
            self.base_fee,
        );
        let raised = nonce >= lane.nonce;
        point(&mut self.pending, Ghost(l), lane, nonce, self.base_fee);
        let ghost rest = *lane;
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
        let promoted = recount(&mut self.pending, &mut self.queued, l, lane, raised, self.base_fee);
        let ghost now = *lane;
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
                if lane.txs.len() > 0 { Some(now) } else { None },
                self.pending,
                self.pending@,
                self.queued@,
            );
            lemma_connected(before, after, l, whole, now, mined.len() as int, promoted@);
        }
        if lane.txs.len() == 0 {
            entry.remove();
        }
        assert(self.lanes@ =~= if now.txs.len() > 0 { lanes.insert(l, now) } else { lanes.remove(l) });
        NonceUpdate { mined, promoted }
    }

    pub fn set_base_fee(&mut self, base_fee: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.set_base_fee(base_fee),
            is_valid(old(self)@) ==> is_valid(final(self)@),
    {
        proof {
            if is_valid(self@) {
                set_base_fee_keeps_valid(self@, base_fee);
            }
        }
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

    /// Evicts until the limit holds. Stops with false where it would evict the one to keep.
    #[inline(never)]
    fn enforce(
        &mut self,
        limit: &Limit,
        keep: Option<&Stored<T>>,
        evicted: &mut Evicted<T>,
        Ghost(start): Ghost<Pool>,
    ) -> (fits: bool)
        requires
            old(self).wf(),
            is_trimmed(start, old(self)@, *old(evicted)),
            keep matches Some(keep) ==> old(self)@.has(keep@),
        ensures
            final(self).wf(),
            is_trimmed(start, final(self)@, *final(evicted)),
            keep matches Some(keep) ==> final(self)@.has(keep@),
            fits ==> exists|more: Seq<TxKey>| old(self)@.enforce(*limit) == (final(self)@, more) && keys_of(
                final(evicted).txs@,
            ) == #[trigger] (keys_of(old(evicted).txs@) + more),
            !fits ==> keep is Some && !old(self)@.enforce(*limit).0.txs.contains_key(keep->0@.tx.key),
    {
        let ghost listed = keys_of(evicted.txs@);
        let ghost mut more = Seq::<TxKey>::empty();
        assert(more + self@.enforce(*limit).1 =~= self@.enforce(*limit).1);
        while self.is_over(limit)
            invariant
                self.wf(),
                listed == keys_of(old(evicted).txs@),
                keys_of(evicted.txs@) =~= listed + more,
                old(self)@.enforce(*limit) == (self@.enforce(*limit).0, more + self@.enforce(*limit).1),
                is_trimmed(start, self@, *evicted),
                keep matches Some(keep) ==> self@.has(keep@),
            decreases self@.txs.len(),
        {
            let victim = self.victim(limit);
            let ghost without = self@.without(victim@.tx.key);
            assert(without.txs =~= self@.txs.remove(victim@.tx.key));
            if let Some(keep) = keep {
                proof {
                    reveal(ids_unique);
                    lemma_enforce_within(without, *limit);
                }
                if victim.id == keep.id {
                    return false;
                }
            }
            let victim = victim.tx.facts.key;
            self.evict(victim, evicted, Ghost(start));
            proof {
                let rest = self@.enforce(*limit).1;
                assert(more + (seq![victim] + rest) =~= more.push(victim) + rest);
                more = more.push(victim);
            }
        }
        assert(more + Seq::<TxKey>::empty() =~= more);
        true
    }

    fn is_over(&self, limit: &Limit) -> (over: bool)
        requires
            self.wf(),
        ensures
            over == self@.is_over(*limit),
    {
        match limit {
            Limit::Authority(authority) => self.authority_len(authority) > self.limits.max_txs_per_authority,
            Limit::Queued => self.exceeds(false, &self.limits.queued),
            Limit::Pending => self.exceeds(true, &self.limits.pending),
        }
    }

    fn exceeds(&self, pending: bool, limit: &SubPoolLimit) -> (exceeds: bool)
        requires
            self.wf(),
        ensures
            exceeds == (self@.subpool_len(pending) > limit.max_txs || self@.subpool_size(pending) > limit.max_size),
    {
        self.subpool_len(pending) > limit.max_txs || self.subpool_size(pending) > limit.max_size as u128
    }

    fn victim(&self, limit: &Limit) -> (victim: &Stored<T>)
        requires
            self.wf(),
            self@.is_over(*limit),
        ensures
            self@.has(victim@),
            victim@.tx.key == self@.victim(*limit),
    {
        let ghost counted = self@.counted(*limit);
        let ghost queued = counted.intersect(self@.subpool(false));
        proof {
            self.is_linked();
            has_victim(self@, *limit);
            if let Limit::Authority(a) = limit {
                assert(named_by(part(self@, false), *a) =~= queued);
            } else {
                assert(part(self@, false).dom() =~= self@.subpool(false));
                assert(part(self@, true).dom() =~= self@.subpool(true));
                assert(*limit is Queued ==> queued =~= counted);
                assert(*limit is Pending ==> queued =~= Set::empty());
            }
        }
        let lowest = match limit {
            Limit::Authority(authority) => self.queued.lowest_of(authority, self.base_fee),
            Limit::Queued => self.queued.lowest(Ghost(self.base_fee)),
            Limit::Pending => None,
        };
        if let Some(lowest) = lowest {
            proof {
                assert(queued.contains(lowest@.tx.key));
                self.lemma_lowest_of(*limit, lowest, false, queued);
            }
            return lowest;
        }
        proof {
            assert(queued =~= Set::empty());
            if let Limit::Authority(a) = limit {
                assert forall|key: TxKey| #[trigger] counted.contains(key) implies named_by(part(self@, true), *a).contains(key) by {
                    assert(!queued.contains(key));
                }
                assert(named_by(part(self@, true), *a) =~= counted);
            }
        }
        let lowest = match limit {
            Limit::Authority(authority) => self.pending.lowest_of(authority, self.base_fee),
            _ => self.pending.lowest(Ghost(self.base_fee)),
        }.unwrap();
        proof {
            self.lemma_lowest_of(*limit, lowest, true, counted);
        }
        self.last_pending(lowest)
    }

    proof fn lemma_lowest_of(self, limit: Limit, lowest: &Stored<T>, pending: bool, keys: Set<TxKey>)
        requires
            self.wf(),
            keys == self@.evictable(limit),
            keys.subset_of(self@.subpool(pending)),
            is_lowest_of(lowest@, part(self@, pending), keys, self.base_fee),
        ensures
            self@.has(lowest@),
            self@.subpool(pending).contains(lowest@.tx.key),
            self@.victim(limit) == if pending { self@.last_pending(lowest@.tx.key) } else { lowest@.tx.key },
    {
        assert forall|other: TxKey| #[trigger] keys.contains(other) && other != lowest@.tx.key implies self@.txs[lowest@.tx.key].ranks_below(self@.txs[other], self@.base_fee) by {
            assert(part(self@, pending).contains_key(other));
        }
        assert(self@.subpool(pending).contains(lowest@.tx.key));
        lemma_victim(self@, limit, lowest@.tx.key);
    }

    /// The last pending transaction of this pending one's lane.
    fn last_pending<'a>(&'a self, stored: &'a Stored<T>) -> (last: &'a Stored<T>)
        requires
            self.wf(),
            self@.has(stored@),
            self@.subpool(true).contains(stored@.tx.key),
        ensures
            self@.has(last@),
            self@.subpool(true).contains(last@.tx.key),
            last@.tx.key == self@.last_pending(stored@.tx.key),
    {
        match stored.tx.facts.key {
            TxKey::Expiring(_) => stored,
            TxKey::Lane(l, nonce) => {
                let last = self.last_in_lane(&l, Ghost(nonce));
                proof {
                    lemma_is_last_pending(self@, stored@.tx.key, last@.tx.key->Lane_1);
                }
                last
            },
        }
    }

    fn last_in_lane(&self, l: &NonceId, Ghost(nonce): Ghost<u64>) -> (last: &Stored<T>)
        requires
            self.wf(),
            self@.subpool(true).contains(TxKey::Lane(*l, nonce)),
        ensures
            self@.has(last@),
            last@.tx.key matches TxKey::Lane(lane, n) && lane == *l && self@.is_last_pending(*l, n),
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

    pub proof fn is_linked(self)
        requires
            self.wf(),
        ensures
            is_linked(self@),
            has_no_empty_lane(self@),
    {
        lemma_lanes_used(self@, self.lanes@);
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
            pending == self@.is_pending(*key),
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
            pending == self@.is_pending(TxKey::Lane(l, nonce)),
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
    pub fn best(&self, base_fee: u64) -> (best: IndexedBest<T>)
        requires
            self.wf(),
        ensures
            best.wf(),
            best@ == self@.best(base_fee),
    {
        proof {
            reveal(ids_unique);
            let candidates = self@.best(base_fee);
            assert(candidates.txs =~= self.pending@.filter_keys(
                |key: TxKey| self.pending@[key].tx.tip(base_fee) is Some,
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
        let ghost txs = self.pending@;
        let ghost ready = self.pending.ready();
        if base_fee == self.base_fee || self.pending.ranks_same(Ghost(self.base_fee), base_fee) {
            proof {
                self.pending.lemma_order(base_fee);
            }
            IndexedBest::new(&self.pending.order, base_fee, Ghost(txs), Ghost(ready), Ghost(self@.nonces))
        } else {
            proof {
                self.pending.lemma_order(self.base_fee);
            }
            IndexedBest::sorted(&self.pending.order, Ghost(self.base_fee), base_fee, Ghost(txs), Ghost(ready), Ghost(self@.nonces))
        }
    }

    /// The pending transactions, or the queued ones.
    pub fn list(&self, pending: bool) -> (txs: Vec<&Stored<T>>)
        requires
            self.wf(),
        ensures
            txs.deep_view() == self@.list(pending),
    {
        assert(self@.subpool(pending) =~= part(self@, pending).dom());
        let txs = if pending { self.pending.list(Ghost(self.base_fee)) } else { self.queued.list(Ghost(self.base_fee)) };
        proof {
            let keys = txs@.map_values(|tx: &Stored<T>| tx@.tx.key);
            assert forall|key: TxKey| #[trigger] self@.subpool(pending).contains(key) <==> keys.contains(key) by {
                assert(keys.to_set().contains(key) <==> part(self@, pending).contains_key(key));
            }
            assert forall|i: int| 0 <= i < keys.len() implies self@.txs[#[trigger] keys[i]] == txs@[i]@ by {
                assert(part(self@, pending).contains_key(txs@[i]@.tx.key));
            }
            lemma_ranked(self@, self@.subpool(pending), keys);
            assert(txs.deep_view() =~= self@.txs_of(keys));
        }
        txs
    }

    pub fn get_by_hash(&self, hash: &B256) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            stored.deep_view() == self@.get_by_hash(*hash),
    {
        proof {
            self.index.lemma_unique();
        }
        self.index.get(hash)
    }

    /// The lane's transaction with this nonce.
    pub fn get(&self, l: NonceId, nonce: u64) -> (stored: Option<&Stored<T>>)
        requires
            self.wf(),
        ensures
            stored.deep_view() == self@.get(l, nonce),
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
            nonce == self@.next_nonce(*l),
    {
        assert(self@.nonces.contains_key(*l) <==> self.lanes@.contains_key(*l));
        match self.lanes.get(l) {
            Some(lane) => Some(lane.nonce),
            None => None,
        }
    }

    /// The lane's transactions from this nonce on.
    pub fn lane_from(&self, l: &NonceId, nonce: u64) -> (txs: Vec<&Stored<T>>)
        requires
            self.wf(),
        ensures
            txs.deep_view() == self@.lane_from(*l, nonce),
    {
        match self.lanes.get(l) {
            Some(lane) => {
                let (index, _) = lane.find(nonce);
                let mut txs = Vec::with_capacity(lane.txs.len() - index);
                for i in index..lane.txs.len()
                    invariant
                        index <= lane.txs.len(),
                        txs.len() == i - index,
                        forall|j: int| 0 <= j < txs.len() ==> (#[trigger] txs@[j])@ == lane.txs@[j + index].stored@,
                {
                    txs.push(&lane.txs[i].stored);
                }
                proof {
                    assert(lane_matches(self@, *l, *lane));
                    lemma_lane_from(self@, *l, *lane, nonce, index as int);
                    assert(txs.deep_view() =~= self@.lane_from(*l, nonce));
                }
                txs
            },
            None => {
                assert(forall|n: u64| !#[trigger] self@.txs.contains_key(TxKey::Lane(*l, n)));
                let txs = Vec::<&Stored<T>>::new();
                proof {
                    lemma_lists::<T>(self@, *l, seq![], Seq::empty(), |n: u64| n >= nonce);
                    assert(txs.deep_view() =~= self@.lane_from(*l, nonce));
                }
                txs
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

    /// How many transactions are pending, or queued.
    pub fn subpool_len(&self, pending: bool) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.subpool_len(pending),
    {
        assert(self@.subpool(pending) =~= part(self@, pending).dom());
        if pending { self.pending.len() } else { self.queued.len() }
    }

    /// The size in bytes of the pending transactions, or the queued ones.
    pub fn subpool_size(&self, pending: bool) -> (size: u128)
        requires
            self.wf(),
        ensures
            size == self@.subpool_size(pending),
    {
        proof {
            let part = part(self@, pending);
            assert(self@.subpool(pending) =~= part.dom());
            lemma_subpool_size(self@, pending);
            lemma_sum_same(part.dom(), size_of(part), |key: TxKey| self@.txs[key].tx.size as nat);
        }
        if pending { self.pending.size() } else { self.queued.size() }
    }

    /// How many transactions name the authority.
    /// Whether the authority is within its limit, given that it has at most this many pending
    /// transactions. If not, it can still be.
    #[inline]
    fn has_room(&self, authority: &Address, most: usize) -> (room: bool)
        requires
            self.wf(),
            named_by(part(self@, true), *authority).len() <= most,
        ensures
            room ==> !self@.is_over(Limit::Authority(*authority)),
    {
        proof {
            self.lemma_authority_len(*authority);
        }
        let max = self.limits.max_txs_per_authority;
        most <= max && self.queued.count(authority, Ghost(self.base_fee)) <= max - most
    }

    proof fn lemma_authority_len(self, authority: Address)
        requires
            self.wf(),
        ensures
            self@.named_by(authority).len() == named_by(part(self@, true), authority).len() + named_by(
                part(self@, false),
                authority,
            ).len(),
            self@.named_by(authority).len() <= usize::MAX,
    {
        let pending = named_by(part(self@, true), authority);
        let queued = named_by(part(self@, false), authority);
        assert(pending.union(queued) =~= self@.named_by(authority));
        assert(pending.disjoint(queued));
        vstd::set_lib::lemma_set_disjoint_lens(pending, queued);
        lemma_ids_counted(self@);
        vstd::set_lib::lemma_len_subset(self@.named_by(authority), self@.txs.dom());
    }

    fn authority_len(&self, authority: &Address) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.named_by(*authority).len(),
    {
        proof {
            self.lemma_authority_len(*authority);
        }
        self.pending.count(authority, Ghost(self.base_fee)) + self.queued.count(authority, Ghost(self.base_fee))
    }
}

/// No authority of the transaction has more pending ones than that.
spec fn is_most(pool: Pool, tx: Tx, most: usize) -> bool {
    forall|a: Address| #[trigger] tx.names(a) ==> named_by(part(pool, true), a).len() <= most
}

/// What was evicted, and the next nonce that the lane of each had.
struct Evicted<T> {
    txs: Vec<Stored<T>>,
    nonces: Nonces,
}

/// A list of nonces that doesn't allocate for zeros at its start, which expiring nonce transactions
/// have.
struct Nonces {
    zeros: usize,
    rest: Vec<u64>,
}

impl View for Nonces {
    type V = Seq<u64>;

    closed spec fn view(&self) -> Seq<u64> {
        Seq::new(self.zeros as nat, |i: int| 0u64) + self.rest@
    }
}

impl Nonces {
    fn new() -> (nonces: Self)
        ensures
            nonces@ == Seq::<u64>::empty(),
    {
        let nonces = Nonces { zeros: 0, rest: Vec::new() };
        assert(nonces@ =~= Seq::<u64>::empty());
        nonces
    }

    fn push(&mut self, nonce: u64)
        ensures
            final(self)@ == old(self)@.push(nonce),
    {
        if nonce == 0 && self.rest.len() == 0 && self.zeros < usize::MAX {
            self.zeros = self.zeros + 1;
        } else {
            self.rest.push(nonce);
        }
        assert(self@ =~= old(self)@.push(nonce));
    }

    fn pop(&mut self) -> (nonce: Option<u64>)
        ensures
            match nonce {
                Some(nonce) => old(self)@.len() > 0 && old(self)@ == final(self)@.push(nonce),
                None => old(self)@.len() == 0 && final(self)@ == old(self)@,
            },
    {
        let nonce = match self.rest.pop() {
            Some(nonce) => Some(nonce),
            None => if self.zeros > 0 {
                self.zeros = self.zeros - 1;
                Some(0)
            } else {
                None
            },
        };
        proof {
            if let Some(nonce) = nonce {
                assert(old(self)@ =~= self@.push(nonce));
            } else {
                assert(old(self)@ =~= self@);
            }
        }
        nonce
    }
}

struct NonceUpdate<T> {
    mined: Vec<Stored<T>>,
    promoted: Vec<Stored<T>>,
}

spec fn updated_view<T>(mined: Seq<Stored<T>>, promoted: Seq<Stored<T>>) -> UpdatedView {
    UpdatedView { mined: contents(mined), promoted: contents(promoted), evicted: seq![] }
}

spec fn is_gone<T>(
    removed: Seq<Stored<T>>,
    start: Pool,
    now: Pool,
) -> bool {
    &&& keys_of(removed).no_duplicates()
    &&& forall|i: int| 0 <= i < removed.len() ==> start.has((#[trigger] removed[i])@)
    &&& forall|key: TxKey| #[trigger] now.txs.contains_key(key) ==> start.txs.contains_key(key)
        && start.txs[key] == now.txs[key]
    &&& forall|key: TxKey| #[trigger] keys_of(removed).contains(key) <==> start.txs.contains_key(key)
        && !now.txs.contains_key(key)
}

#[verifier::spinoff_prover]
proof fn lemma_placed<T>(
    before: Pool,
    after: Pool,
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
        placed.stored@.tx.key == TxKey::Lane(l, placed.nonce),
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
        assert forall|i: int| 0 <= i < lane.txs.len() implies (#[trigger] lane.txs@[i]).stored@.tx.key == TxKey::Lane(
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
    before: Pool,
    after: Pool,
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

proof fn lemma_from<T>(listed: Seq<Stored<T>>, txs: Seq<LaneTx<T>>, index: int)
    requires
        0 <= index,
        index + listed.len() <= txs.len(),
        forall|i: int| 0 <= i < listed.len() ==> #[trigger] listed[i] == txs[i + index].stored,
    ensures
        is_from(listed, txs),
{
    assert forall|i: int| 0 <= i < listed.len() implies is_in((#[trigger] listed[i])@, txs) by {
        assert(txs[i + index].stored@ == listed[i]@);
    }
}

/// The listed transactions are the lane's.
proof fn lemma_lists<T>(
    pool: Pool,
    l: NonceId,
    txs: Seq<LaneTx<T>>,
    listed: Seq<Stored<T>>,
    condition: spec_fn(u64) -> bool,
)
    requires
        is_keyed(l, txs),
        is_from(listed, txs),
        forall|i: int| 0 <= i < txs.len() ==> pool.txs.contains_key(TxKey::Lane(l, (#[trigger] txs[i]).nonce)),
        forall|i: int| 0 <= i < txs.len() ==> pool.txs[TxKey::Lane(l, (#[trigger] txs[i]).nonce)] == pooled(txs[i]),
        forall|i: int, j: int| 0 <= i < j < listed.len() ==> nonces_of(listed)[i] < nonces_of(listed)[j],
        forall|n: u64| #[trigger] nonces_of(listed).contains(n) <==> pool.txs.contains_key(TxKey::Lane(l, n)) && condition(n),
    ensures
        contents(listed) == pool.lane_txs(l, condition),
{
    assert forall|i: int| 0 <= i < listed.len() implies pool.has((#[trigger] listed[i])@) && listed[i]@.tx.key == TxKey::Lane(
        l,
        nonces_of(listed)[i],
    ) by {
        assert(is_in(listed[i]@, txs));
        let j = choose|j: int| 0 <= j < txs.len() && (#[trigger] txs[j]).stored@ == listed[i]@;
        assert(txs[j].stored@ == listed[i]@);
        assert(pool.txs.contains_key(TxKey::Lane(l, txs[j].nonce)));
    }
    assert forall|i: int| 0 <= i < contents(listed).len() implies #[trigger] contents(listed)[i] == pool.txs[TxKey::Lane(
        l,
        nonces_of(listed)[i],
    )] by {
        assert(pool.has(listed[i]@));
    }
    lemma_lane_txs(pool, l, condition, contents(listed), nonces_of(listed));
}

proof fn lemma_lane_from<T>(
    pool: Pool,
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
        contents(lane.txs@.subrange(index, lane.txs.len() as int).map_values(|tx: LaneTx<T>| tx.stored)) == pool.lane_from(l, nonce),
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
    lemma_from(listed, lane.txs@, index);
    lemma_lists(
        pool,
        l,
        lane.txs@,
        listed,
        |n: u64| n >= nonce,
    );
}

proof fn lemma_promoted<T>(
    before: Pool,
    after: Pool,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    index: int,
    replaces: bool,
    promoted: Seq<Stored<T>>,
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
        contents(promoted) == after.lane_txs(
            l,
            |n: u64| n != lane.txs@[index].nonce && before.is_promoted(TxKey::Lane(l, n), after),
        ),
{
    let nonces = nonces_of(promoted);
    lemma_is_pending(after, l, lane);
    if whole.txs.len() > 0 {
        lemma_is_pending(before, l, whole);
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> n != lane.txs@[index].nonce && before.is_promoted(TxKey::Lane(l, n), after) by {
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
        |n: u64| n != lane.txs@[index].nonce && before.is_promoted(TxKey::Lane(l, n), after),
    );
}

/// Adding below a lane's next nonce promotes none of the others.
proof fn lemma_lowered(
    mid: Pool,
    inserted: Pool,
    after: Pool,
    l: NonceId,
    nonce: u64,
    n: u64,
)
    requires
        inserted.txs.dom() == mid.txs.dom().insert(TxKey::Lane(l, nonce)),
        after.txs == inserted.txs,
        mid.nonces[l] == inserted.nonces[l],
        after.nonces[l] <= inserted.nonces[l],
        n != nonce,
    ensures
        mid.is_promoted(TxKey::Lane(l, n), after) == (mid.is_promoted(TxKey::Lane(l, n), inserted) && after.is_pending(
            TxKey::Lane(l, nonce),
        )),
{
    let key = TxKey::Lane(l, n);
    let new = TxKey::Lane(l, nonce);
    if mid.txs.contains_key(key) && !mid.is_pending(key) {
        let gap = choose|m: u64| mid.nonces[l] <= m <= n && !#[trigger] mid.txs.contains_key(TxKey::Lane(l, m));
        assert(mid.nonces[l] <= gap <= n && !mid.txs.contains_key(TxKey::Lane(l, gap)));
        if after.is_pending(key) {
            lemma_no_gap(after, l, n);
            assert(after.txs.contains_key(TxKey::Lane(l, gap)));
            assert(gap == nonce);
            assert(inserted.is_pending(key));
            assert(after.is_pending(new));
        }
        if inserted.is_pending(key) && after.is_pending(new) {
            lemma_no_gap(inserted, l, n);
            lemma_no_gap(after, l, nonce);
            assert(inserted.txs.contains_key(TxKey::Lane(l, gap)));
            assert(gap == nonce);
            assert forall|m: u64| after.nonces[l] <= m <= n implies #[trigger] after.txs.contains_key(TxKey::Lane(l, m)) by {
                if m > nonce {
                    assert(inserted.txs.contains_key(TxKey::Lane(l, m)));
                }
            }
        }
    }
}

spec fn is_within(
    a: Map<TxKey, PooledTx>,
    b: Map<TxKey, PooledTx>,
) -> bool {
    forall|key: TxKey| #[trigger] a.contains_key(key) ==> b.contains_key(key) && a[key] == b[key]
}

proof fn lemma_ids_within(
    from: Map<TxKey, PooledTx>,
    to: Map<TxKey, PooledTx>,
    from_after: Map<TxKey, PooledTx>,
    to_after: Map<TxKey, PooledTx>,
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
fn mine<T>(
    pending: &mut Subpool<T>,
    queued: &mut Subpool<T>,
    index: &mut Index<T>,
    l: NonceId,
    lane: &mut Lane<T>,
    nonce: u64,
    base_fee: u64,
) -> (mined: Vec<Stored<T>>)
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
        forall|i: int| 0 <= i < mined.len() ==> (#[trigger] mined@[i])@ == old(lane).txs@[i].stored@ && old(lane).txs@[i].nonce < nonce,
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
            forall|i: int| 0 <= i < mined.len() ==> (#[trigger] mined@[i])@ == whole.txs@[i].stored@ && whole.txs@[i].nonce < nonce,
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
    proof {
        assert(whole == *old(lane));
        assert forall|i: int| 0 <= i < mined.len() implies (#[trigger] mined@[i])@ == old(lane).txs@[i].stored@ by {
            assert(mined@[i]@ == whole.txs@[i].stored@);
        }
        assert forall|i: int| 0 <= i < mined.len() implies (#[trigger] old(lane).txs@[i]).nonce < nonce by {
            assert(mined@[i]@ == whole.txs@[i].stored@);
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
    before: Pool,
    after: Pool,
    l: NonceId,
    whole: Lane<T>,
    rest: Lane<T>,
    txs: Map<TxKey, PooledTx>,
    mined: Seq<Stored<T>>,
)
    requires
        lane_matches(before, l, whole),
        after == before.with_nonce(l, rest.nonce),
        forall|other: NonceId| #[trigger] before.nonces.contains_key(other) ==> exists|n: u64| #[trigger]
            before.txs.contains_key(TxKey::Lane(other, n)),
        mined.len() <= whole.txs.len(),
        rest.txs@ == whole.txs@.skip(mined.len() as int),
        forall|i: int| 0 <= i < mined.len() ==> (#[trigger] mined[i])@ == whole.txs@[i].stored@ && whole.txs@[i].nonce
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
        contents(mined) == before.lane_txs(l, |n: u64| n < rest.nonce),
        forall|j: int| 0 <= j < mined.len() ==> (#[trigger] whole.txs@[j]).nonce < rest.nonce,
{
    let count = mined.len() as int;
    let nonces = nonces_of(mined);
    assert forall|i: int| 0 <= i < rest.txs.len() implies #[trigger] rest.txs@[i] == whole.txs@[i + count] by {}
    assert forall|j: int| 0 <= j < count implies (#[trigger] whole.txs@[j]).nonce < rest.nonce by {
        assert(mined[j]@ == whole.txs@[j].stored@);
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
        assert(mined[i]@ == whole.txs@[i].stored@);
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
        |n: u64| n < rest.nonce,
    );
}

proof fn lemma_connected<T>(
    before: Pool,
    after: Pool,
    l: NonceId,
    whole: Lane<T>,
    lane: Lane<T>,
    count: int,
    promoted: Seq<Stored<T>>,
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
        contents(promoted) == after.lane_txs(l, |n: u64| before.is_promoted(TxKey::Lane(l, n), after)),
{
    let nonces = nonces_of(promoted);
    lemma_is_pending(before, l, whole);
    if lane.txs.len() > 0 {
        lemma_is_pending(after, l, lane);
    }
    assert forall|n: u64| #[trigger] nonces.contains(n) <==> before.is_promoted(TxKey::Lane(l, n), after) by {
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
    lemma_lists(after, l, lane.txs@, promoted, |n: u64| before.is_promoted(TxKey::Lane(l, n), after));
}

// Admitting and undoing

/// The pool with a transaction, in place of the one with its key.
spec fn with_stored<T>(pool: Pool, stored: Stored<T>, next: u64) -> Pool {
    let nonces = match stored@.tx.key {
        TxKey::Lane(l, _) => pool.nonces.insert(l, next),
        TxKey::Expiring(_) => pool.nonces,
    };
    Pool { txs: pool.txs.insert(stored@.tx.key, stored@), nonces, ..pool }
}

/// No transaction has its id or hash.
spec fn is_new(pool: Pool, stored: PooledTx) -> bool {
    &&& stored.id < pool.next_id
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].id != stored.id
        && pool.txs[key].tx.hash != stored.tx.hash
}

spec fn is_admitted(before: Pool, admitted: Pool, stored: PooledTx) -> bool {
    &&& admitted.txs == before.txs.insert(stored.tx.key, stored)
    &&& admitted.nonces == match stored.tx.key {
        TxKey::Lane(l, _) => before.nonces.insert(l, admitted.nonces[l]),
        TxKey::Expiring(_) => before.nonces,
    }
    &&& admitted.base_fee == before.base_fee
    &&& admitted.limits == before.limits
    &&& admitted.next_id == before.next_id + 1
}

/// The lanes of the first pool have the nonces they have in the second.
spec fn same_nonces(pool: Pool, other: Pool) -> bool {
    forall|l: NonceId| #[trigger] pool.nonces.contains_key(l) ==> other.nonces.contains_key(l) && pool.nonces[l]
        == other.nonces[l]
}

spec fn knows_nonce(pool: Pool, key: TxKey, nonce: u64) -> bool {
    key matches TxKey::Lane(l, _) ==> pool.nonces.contains_key(l) && pool.nonces[l] == nonce
}

/// The evicted transactions are all that is missing.
spec fn is_trimmed<T>(start: Pool, now: Pool, evicted: Evicted<T>) -> bool {
    &&& is_gone(evicted.txs@, start, now)
    &&& evicted.nonces@.len() == evicted.txs.len()
    &&& forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
        start,
        (#[trigger] evicted.txs@[i])@.tx.key,
        evicted.nonces@[i],
    )
    &&& same_nonces(now, start)
    &&& now.base_fee == start.base_fee
    &&& now.limits == start.limits
    &&& now.next_id == start.next_id
}

spec fn is_partial<T>(goal: Pool, now: Pool, evicted: Evicted<T>) -> bool {
    is_trimmed(goal, now, evicted)
}

proof fn lemma_same_pending(a: Pool, b: Pool)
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

/// There are at most as many transactions as ids, so no count overflows.
proof fn lemma_ids_counted(pool: Pool)
    requires
        ids_unique(pool),
    ensures
        pool.txs.dom().len() <= pool.next_id,
{
    reveal(ids_unique);
    let keys = pool.txs.dom();
    let ids = keys.map(|key: TxKey| pool.txs[key].id as int);
    let all = vstd::set_lib::set_int_range(0, pool.next_id as int);
    vstd::set_lib::lemma_int_range(0, pool.next_id as int);
    vstd::set_lib::lemma_len_subset(ids, all);
    vstd::set_lib::lemma_map_size(keys, ids, |key: TxKey| pool.txs[key].id as int);
}

/// Without the lane's transactions below its nonce, the same ones are pending.
proof fn lemma_pending_after(before: Pool, after: Pool, l: NonceId, next: u64, n: u64)
    requires
        is_without_outdated(before, after, l, next),
        before.nonces[l] == next,
        after.nonces[l] == next,
        n >= next,
    ensures
        before.is_pending(TxKey::Lane(l, n)) == after.is_pending(TxKey::Lane(l, n)),
{
    if before.is_pending(TxKey::Lane(l, n)) {
        lemma_no_gap(before, l, n);
        assert forall|m: u64| next <= m <= n implies #[trigger] after.txs.contains_key(TxKey::Lane(l, m)) by {
            assert(before.txs.contains_key(TxKey::Lane(l, m)));
        }
    }
    if after.is_pending(TxKey::Lane(l, n)) {
        lemma_no_gap(after, l, n);
        assert forall|m: u64| next <= m <= n implies #[trigger] before.txs.contains_key(TxKey::Lane(l, m)) by {
            assert(after.txs.contains_key(TxKey::Lane(l, m)));
        }
    }
}

/// What the new transaction outdated is missing like what was evicted for it.
proof fn lemma_with_outdated<T>(
    before: Pool,
    whole: Pool,
    admitted: Pool,
    now: Pool,
    stored: PooledTx,
    state_nonce: u64,
    trimmed: Evicted<T>,
    evicted: Evicted<T>,
    mined: Seq<Stored<T>>,
)
    requires
        is_linked(before),
        before.admit(stored.tx, state_nonce) == Ok::<_, Reject>(admitted),
        stored.id == before.next_id,
        whole == (Pool {
            nonces: match stored.tx.key {
                TxKey::Lane(l, _) => before.nonces.insert(l, state_nonce),
                TxKey::Expiring(_) => before.nonces,
            },
            ..before.with(stored.tx)
        }),
        is_trimmed(admitted, now, trimmed),
        contents(mined) == match stored.tx.key {
            TxKey::Lane(l, _) => before.lane_txs(l, |n: u64| n < state_nonce),
            TxKey::Expiring(_) => seq![],
        },
        evicted.txs@ == trimmed.txs@ + mined,
        evicted.nonces@.len() == evicted.txs.len(),
        forall|i: int| 0 <= i < trimmed.nonces@.len() ==> #[trigger] evicted.nonces@[i] == trimmed.nonces@[i],
        forall|i: int| trimmed.nonces@.len() <= i < evicted.nonces@.len() ==> #[trigger] evicted.nonces@[i] == state_nonce,
    ensures
        is_admitted(before, whole, stored),
        is_trimmed(whole, now, evicted),
{
    let listed = trimmed.txs@;
    let count = listed.len() as int;
    let previous = keys_of(listed);
    let keys = keys_of(evicted.txs@);
    match stored.tx.key {
        TxKey::Expiring(_) => {
            assert(contents(mined).len() == mined.len());
            assert(evicted.txs@ =~= listed);
        },
        TxKey::Lane(l, nonce) => {
            let outdated = |n: u64| n < state_nonce;
            let nonces = lemma_listed_nonces(before, l, outdated);
            assert(is_without_outdated(whole, admitted, l, state_nonce));
            assert(nonces.len() == mined.len());
            assert forall|i: int| 0 <= i < mined.len() implies (#[trigger] mined[i])@.tx.key == TxKey::Lane(l, nonces[i])
                && nonces[i] < state_nonce && whole.has(mined[i]@) by {
                assert(contents(mined)[i] == mined[i]@);
                assert(nonces.contains(nonces[i]));
                assert(before.txs.contains_key(TxKey::Lane(l, nonces[i])));
            }
            assert forall|i: int| 0 <= i < keys.len() implies #[trigger] keys[i] == if i < count { previous[i] } else {
                TxKey::Lane(l, nonces[i - count])
            } by {
                if i >= count {
                    assert(evicted.txs@[i] == mined[i - count]);
                }
            }
            assert forall|i: int| 0 <= i < count implies admitted.txs.contains_key(#[trigger] previous[i]) by {
                assert(admitted.has(listed[i]@));
            }
            assert(keys.no_duplicates()) by {
                assert forall|i: int, j: int| 0 <= i < j < keys.len() implies keys[i] != keys[j] by {
                    if i < count && j >= count {
                        assert(admitted.txs.contains_key(previous[i]));
                    }
                }
            }
            assert forall|i: int| 0 <= i < evicted.txs.len() implies whole.has((#[trigger] evicted.txs@[i])@) && knows_nonce(
                whole,
                evicted.txs@[i]@.tx.key,
                evicted.nonces@[i],
            ) by {
                if i < count {
                    assert(evicted.txs@[i] == listed[i]);
                    assert(admitted.has(listed[i]@));
                    assert(knows_nonce(admitted, listed[i]@.tx.key, trimmed.nonces@[i]));
                } else {
                    assert(evicted.txs@[i] == mined[i - count]);
                }
            }
            assert forall|other: TxKey| #[trigger] keys.contains(other) <==> whole.txs.contains_key(other)
                && !now.txs.contains_key(other) by {
                assert(previous.contains(other) || !previous.contains(other));
                if keys.contains(other) {
                    let i = keys.index_of(other);
                    assert(0 <= i < keys.len() && keys[i] == other);
                    if i < count {
                        assert(previous[i] == other);
                        assert(previous.contains(other));
                        assert(admitted.txs.contains_key(other));
                        assert(whole.txs.contains_key(other));
                    } else {
                        assert(whole.has(mined[i - count]@));
                        assert(!admitted.txs.contains_key(other));
                        assert(!now.txs.contains_key(other));
                    }
                }
                if whole.txs.contains_key(other) && !now.txs.contains_key(other) {
                    if admitted.txs.contains_key(other) {
                        assert(previous.contains(other));
                        assert(keys[previous.index_of(other)] == other);
                    } else {
                        let n = other->Lane_1;
                        assert(other == TxKey::Lane(l, n) && n < state_nonce);
                        assert(before.txs.contains_key(TxKey::Lane(l, n)));
                        assert(nonces.contains(n));
                        let i = nonces.index_of(n);
                        assert(0 <= i < nonces.len() && nonces[i] == n);
                        assert(keys[count + i] == other);
                    }
                }
            }
        },
    }
}

proof fn lemma_gone_push<T>(
    start: Pool,
    before: Pool,
    after: Pool,
    listed: Seq<Stored<T>>,
    gone: Stored<T>,
)
    requires
        is_gone(listed, start, before),
        before.has(gone@),
        after.txs == before.txs.remove(gone@.tx.key),
    ensures
        is_gone(listed.push(gone), start, after),
{
    let previous = keys_of(listed);
    let keys = keys_of(listed.push(gone));
    let key = gone@.tx.key;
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
    before: Pool,
    admitted: Pool,
    trimmed: Pool,
    now: Pool,
    goal: Pool,
    key: TxKey,
    listed: Seq<Stored<T>>,
    evicted: Evicted<T>,
    replaced: Option<Stored<T>>,
)
    requires
        is_linked(before),
        admitted.txs.contains_key(key),
        is_admitted(before, admitted, admitted.txs[key]),
        admitted.txs[key].tx.key == key,
        trimmed.txs.contains_key(key),
        is_gone(listed, admitted, trimmed),
        same_nonces(trimmed, admitted),
        now == trimmed.without(key),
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
        evicted.nonces@.len() == evicted.txs.len(),
        forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
            admitted,
            (#[trigger] evicted.txs@[i])@.tx.key,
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
    assert forall|i: int| 0 <= i < evicted.txs.len() implies goal.has((#[trigger] evicted.txs@[i])@) && knows_nonce(
        goal,
        evicted.txs@[i]@.tx.key,
        evicted.nonces@[i],
    ) by {
        let other = evicted.txs@[i];
        if i < listed.len() {
            assert(other == listed[i]);
            assert(previous[i] == other@.tx.key);
            assert(previous.contains(other@.tx.key));
            assert(admitted.has(other@));
        }
        if let TxKey::Lane(l, n) = other@.tx.key {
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
    goal: Pool,
    before: Pool,
    after: Pool,
    evicted: Evicted<T>,
    stored: Stored<T>,
    nonce: u64,
)
    requires
        is_gone(evicted.txs@.push(stored), goal, before),
        evicted.nonces@.len() == evicted.txs.len(),
        forall|i: int| 0 <= i < evicted.txs.len() ==> knows_nonce(
            goal,
            (#[trigger] evicted.txs@[i])@.tx.key,
            evicted.nonces@[i],
        ),
        knows_nonce(goal, stored@.tx.key, nonce),
        same_nonces(before, goal),
        before.base_fee == goal.base_fee && before.limits == goal.limits && before.next_id == goal.next_id,
        after == with_stored(before, stored, nonce),
    ensures
        is_partial(goal, after, evicted),
{
    let missing = evicted.txs@.push(stored);
    let all = keys_of(missing);
    let keys = keys_of(evicted.txs@);
    let key = stored@.tx.key;
    assert(all =~= keys.push(key));
    assert(all[keys.len() as int] == key);
    assert(missing[keys.len() as int] == stored);
    assert(goal.has(stored@));
    assert(keys.no_duplicates()) by {
        assert forall|i: int, j: int| 0 <= i < keys.len() && 0 <= j < keys.len() && i != j implies keys[i] != keys[j] by {
            assert(all[i] != all[j]);
        }
    }
    assert forall|i: int| 0 <= i < evicted.txs.len() implies goal.has((#[trigger] evicted.txs@[i])@) by {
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
proof fn lemma_put_back_all<T>(goal: Pool, now: Pool, missing: Seq<Stored<T>>)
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
