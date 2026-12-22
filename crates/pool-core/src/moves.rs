//! Changing one lane together with its transactions' places in the subpools.

use crate::{lane::*, spec::*, subpool::*};
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub open spec fn pooled<SequenceId, Address, T>(entry: LaneTx<SequenceId, Address, T>) -> PooledTx<Address, T> {
    entry.stored.pooled
}

pub open spec fn is_keyed<SequenceId, Address, T>(l: SequenceId, txs: Seq<LaneTx<SequenceId, Address, T>>) -> bool {
    forall|i: int| 0 <= i < txs.len() ==> (#[trigger] txs[i]).stored.key == TxKey::Lane(l, txs[i].nonce)
}

/// Of the pending transactions of the lane, the one with its next nonce is noted as ready.
pub open spec fn is_noted<SequenceId, Address, T>(pending: Subpool<SequenceId, Address, T>, l: SequenceId, next: u64) -> bool {
    forall|n: u64| #[trigger]
        pending.ready().contains(TxKey::Lane(l, n)) <==> n == next && pending@.contains_key(TxKey::Lane(l, n))
}

pub open spec fn same_ready_outside<SequenceId>(a: Set<TxKey<SequenceId>>, b: Set<TxKey<SequenceId>>, l: SequenceId) -> bool {
    forall|key: TxKey<SequenceId>|
        #![trigger a.contains(key)]
        #![trigger b.contains(key)]
        !in_lane(key, l) ==> (a.contains(key) <==> b.contains(key))
}

/// Of the lane, the map has exactly the transactions at these positions.
#[verifier::opaque]
pub open spec fn holds<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    positions: spec_fn(int) -> bool,
) -> bool {
    &&& is_keyed(l, txs)
    &&& forall|n: u64| #[trigger] map.contains_key(TxKey::Lane(l, n)) ==> has_nonce(txs, n)
    &&& forall|i: int| 0 <= i < txs.len() ==> (map.contains_key(TxKey::Lane(l, (#[trigger] txs[i]).nonce))
        <==> positions(i))
    &&& forall|i: int| 0 <= i < txs.len() && positions(i) ==> map[TxKey::Lane(l, (#[trigger] txs[i]).nonce)] == pooled(
        txs[i],
    )
}

pub proof fn lemma_holds<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    a: spec_fn(int) -> bool,
    b: spec_fn(int) -> bool,
)
    requires
        holds(map, l, txs, a),
        forall|i: int| 0 <= i < txs.len() ==> #[trigger] a(i) == b(i),
    ensures
        holds(map, l, txs, b),
{
    reveal(holds);
}

pub proof fn lemma_holds_at<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    positions: spec_fn(int) -> bool,
)
    requires
        holds(map, l, txs, positions),
    ensures
        is_keyed(l, txs),
        forall|i: int| 0 <= i < txs.len() ==> (map.contains_key(TxKey::Lane(l, (#[trigger] txs[i]).nonce))
            <==> positions(i)),
        forall|i: int| 0 <= i < txs.len() && positions(i) ==> map[TxKey::Lane(l, (#[trigger] txs[i]).nonce)]
            == pooled(txs[i]),
{
    reveal(holds);
}

pub open spec fn has_range<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    start: int,
    end: int,
) -> bool {
    holds(map, l, txs, |i: int| start <= i < end)
}

pub open spec fn in_lane<SequenceId>(key: TxKey<SequenceId>, l: SequenceId) -> bool {
    key matches TxKey::Lane(other, _) && other == l
}

pub open spec fn same_outside<SequenceId, Address, T>(
    a: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    b: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
) -> bool {
    forall|key: TxKey<SequenceId>|
        #![trigger a.contains_key(key)]
        #![trigger b.contains_key(key)]
        !in_lane(key, l) ==> (a.contains_key(key) <==> b.contains_key(key)) && (a.contains_key(key) ==> a[key]
            == b[key])
}

/// Nonces in a lane are distinct.
pub proof fn lemma_listed<SequenceId, Address, T>(l: SequenceId, txs: Seq<LaneTx<SequenceId, Address, T>>, start: int, end: int)
    requires
        is_sorted(txs),
        0 <= start,
        end <= txs.len(),
    ensures
        forall|i: int| 0 <= i < txs.len() ==> (is_listed_in(
            TxKey::Lane(l, (#[trigger] txs[i]).nonce),
            l,
            txs,
            start,
            end,
        ) <==> start <= i < end),
        forall|n: u64| #[trigger] is_listed_in(TxKey::Lane(l, n), l, txs, start, end) ==> has_nonce(txs, n),
{
    assert forall|i: int| 0 <= i < txs.len() implies (is_listed_in(
        TxKey::Lane(l, (#[trigger] txs[i]).nonce),
        l,
        txs,
        start,
        end,
    ) <==> start <= i < end) by {
        if is_listed_in(TxKey::Lane(l, txs[i].nonce), l, txs, start, end) {
            let j = choose|j: int| start <= j < end && (#[trigger] txs[j]).nonce == txs[i].nonce;
            if i < j {
                assert(txs[i].nonce < txs[j].nonce);
            } else if j < i {
                assert(txs[j].nonce < txs[i].nonce);
            }
        }
    }
}

pub proof fn lemma_shifted<SequenceId, Address, T>(
    from: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    from_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    start: int,
    end: int,
    from_positions: spec_fn(int) -> bool,
    to_positions: spec_fn(int) -> bool,
)
    requires
        is_sorted(txs),
        0 <= start,
        end <= txs.len(),
        holds(from, l, txs, from_positions),
        holds(to, l, txs, to_positions),
        forall|i: int| start <= i < end ==> #[trigger] from_positions(i) && !to_positions(i),
        is_shifted(from, from_after, to, to_after, l, txs, start, end),
    ensures
        holds(from_after, l, txs, |i: int| from_positions(i) && !(start <= i < end)),
        holds(to_after, l, txs, |i: int| to_positions(i) || start <= i < end),
        same_outside(from, from_after, l),
        same_outside(to, to_after, l),
{
    reveal(is_shifted);
    reveal(holds);
    lemma_listed(l, txs, start, end);
    assert forall|i: int| 0 <= i < txs.len() implies {
        let key = TxKey::Lane(l, (#[trigger] txs[i]).nonce);
        &&& from_after.contains_key(key) <==> from_positions(i) && !(start <= i < end)
        &&& to_after.contains_key(key) <==> to_positions(i) || start <= i < end
        &&& from_after.contains_key(key) ==> from_after[key] == pooled(txs[i])
        &&& to_after.contains_key(key) ==> to_after[key] == pooled(txs[i])
    } by {
        let key = TxKey::Lane(l, txs[i].nonce);
        assert(from.contains_key(key) <==> from_positions(i));
        assert(to.contains_key(key) <==> to_positions(i));
        assert(is_listed_in(key, l, txs, start, end) <==> start <= i < end);
    }
    assert forall|n: u64| #[trigger] from_after.contains_key(TxKey::Lane(l, n)) implies has_nonce(txs, n) by {
        assert(from.contains_key(TxKey::Lane(l, n)));
    }
    assert forall|n: u64| #[trigger] to_after.contains_key(TxKey::Lane(l, n)) implies has_nonce(txs, n) by {
        assert(to.contains_key(TxKey::Lane(l, n)) || is_listed_in(TxKey::Lane(l, n), l, txs, start, end));
    }
}

/// The lane loses a transaction, and so does the map if it had it.
pub proof fn lemma_range_remove<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    index: int,
    start: int,
    end: int,
)
    requires
        is_sorted(txs),
        0 <= index < txs.len(),
        has_range(map, l, txs, start, end),
    ensures
        has_range(
            map.remove(TxKey::Lane(l, txs[index].nonce)),
            l,
            txs.remove(index),
            start - if index < start { 1int } else { 0 },
            end - if index < end { 1int } else { 0 },
        ),
        same_outside(map, map.remove(TxKey::Lane(l, txs[index].nonce)), l),
{
    reveal(holds);
    let rest = txs.remove(index);
    let after = map.remove(TxKey::Lane(l, txs[index].nonce));
    assert forall|i: int| 0 <= i < rest.len() implies {
        let key = TxKey::Lane(l, (#[trigger] rest[i]).nonce);
        let j = if i < index { i } else { i + 1 };
        &&& after.contains_key(key) <==> start <= j < end
        &&& after.contains_key(key) ==> after[key] == pooled(rest[i])
    } by {
        let j = if i < index { i } else { i + 1 };
        assert(rest[i] == txs[j]);
        if i < index {
            assert(txs[j].nonce < txs[index].nonce);
        } else {
            assert(txs[index].nonce < txs[j].nonce);
        }
        assert(map.contains_key(TxKey::Lane(l, txs[j].nonce)) <==> start <= j < end);
    }
    assert forall|n: u64| #[trigger] after.contains_key(TxKey::Lane(l, n)) implies has_nonce(rest, n) by {
        assert(map.contains_key(TxKey::Lane(l, n)));
        let j = choose|j: int| 0 <= j < txs.len() && (#[trigger] txs[j]).nonce == n;
        assert(rest[if j < index { j } else { j - 1 }] == txs[j]);
    }
}

/// A lane without one of its transactions.
pub proof fn lemma_lane_remove<SequenceId, Address, T>(before: Lane<SequenceId, Address, T>, txs: Seq<LaneTx<SequenceId, Address, T>>, index: int)
    requires
        before.wf(),
        0 <= index < before.txs.len(),
        txs == before.txs@.remove(index),
    ensures
        is_sorted(txs),
        forall|n: u64| #[trigger] has_nonce(txs, n) <==> has_nonce(before.txs@, n) && n != before.txs@[index].nonce,
        forall|i: int| 0 <= i < txs.len() ==> #[trigger] txs[i] == before.txs@[if i < index { i } else { i + 1 }],
        forall|i: int| 0 <= i < index && i < before.pending ==> #[trigger] is_reached(txs, before.nonce, i),
        forall|i: int| 0 <= i < txs.len() && #[trigger] is_reached(txs, before.nonce, i) ==> i < before.pending - if index
            < before.pending { 1int } else { 0 },
{
    assert(txs.len() == before.txs.len() - 1);
    let all = before.txs@;
    let kept = |i: int| if i < index { i } else { i + 1 };
    assert forall|i: int| 0 <= i < txs.len() implies #[trigger] txs[i] == all[kept(i)] by {}
    assert(is_sorted(txs)) by {
        assert forall|i: int, j: int| 0 <= i < j < txs.len() implies (#[trigger] txs[i]).nonce < (#[trigger] txs[j]).nonce by {
            assert(all[kept(i)].nonce < all[kept(j)].nonce);
        }
    }
    assert forall|n: u64| #[trigger] has_nonce(txs, n) <==> has_nonce(all, n) && n != all[index].nonce by {
        if has_nonce(txs, n) {
            let i = choose|i: int| 0 <= i < txs.len() && (#[trigger] txs[i]).nonce == n;
            assert(all[kept(i)].nonce == n);
            if i < index {
                assert(all[i].nonce < all[index].nonce);
            } else {
                assert(all[index].nonce < all[i + 1].nonce);
            }
        }
        if has_nonce(all, n) && n != all[index].nonce {
            let i = choose|i: int| 0 <= i < all.len() && (#[trigger] all[i]).nonce == n;
            let j = if i < index { i } else { i - 1 };
            assert(txs[j] == all[kept(j)]);
        }
    }
    assert forall|i: int| 0 <= i < index && i < before.pending implies #[trigger] is_reached(txs, before.nonce, i) by {
        assert(is_reached(all, before.nonce, i));
        assert(txs[i] == all[kept(i)]);
        assert(all[i].nonce < all[index].nonce);
        assert forall|n: u64| before.nonce <= n <= txs[i].nonce implies #[trigger] has_nonce(txs, n) by {
            assert(has_nonce(all, n));
        }
    }
    assert forall|i: int| 0 <= i < txs.len() && #[trigger] is_reached(txs, before.nonce, i) implies i < before.pending - if index
        < before.pending { 1int } else { 0 } by {
        assert(txs[i] == all[kept(i)]);
        assert forall|n: u64| before.nonce <= n <= all[kept(i)].nonce implies #[trigger] has_nonce(all, n) by {
            assert(has_nonce(txs, n));
        }
        assert(is_reached(all, before.nonce, kept(i)));
    }
}

/// The subpools have the lane's transactions on the right side.
pub open spec fn is_split<SequenceId, Address, T>(
    pending: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    queued: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    lane: Lane<SequenceId, Address, T>,
) -> bool {
    &&& has_range(pending, l, lane.txs@, 0, lane.pending as int)
    &&& has_range(queued, l, lane.txs@, lane.pending as int, lane.txs.len() as int)
}

/// Takes a transaction out of its lane and subpool, and queues the ones it leaves stranded.
pub fn take<SequenceId: Copy, Address, T>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    l: SequenceId,
    lane: &mut Lane<SequenceId, Address, T>,
    index: usize,
    base_fee: u64,
) -> (gone: LaneTx<SequenceId, Address, T>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        ids_distinct(old(pending)@, old(queued)@),
        old(lane).wf(),
        is_split(old(pending)@, old(queued)@, l, *old(lane)),
        is_noted(*old(pending), l, old(lane).nonce),
        index < old(lane).txs.len(),
    ensures
        is_noted(*final(pending), l, final(lane).nonce),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        final(lane).wf(),
        final(lane).nonce == old(lane).nonce,
        final(lane).txs@ == old(lane).txs@.remove(index as int),
        gone == old(lane).txs@[index as int],
        is_split(final(pending)@, final(queued)@, l, *final(lane)),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
{
    let ghost whole = *lane;
    let gone = lane.txs.remove(index);
    let ghost key = TxKey::Lane(l, gone.nonce);
    let count = lane.pending;
    let ghost pending_rest = pending@.remove(key);
    let ghost queued_rest = queued@.remove(key);
    proof {
        lemma_lane_remove(whole, lane.txs@, index as int);
        lemma_range_remove(pending@, l, whole.txs@, index as int, 0, count as int);
        lemma_range_remove(queued@, l, whole.txs@, index as int, count as int, whole.txs.len() as int);
        assert(whole.txs@[index as int] == gone);
        lemma_holds_at(pending@, l, whole.txs@, |i: int| 0 <= i < count);
        lemma_holds_at(queued@, l, whole.txs@, |i: int| count <= i < whole.txs.len());
        assert(ids_distinct(pending_rest, queued_rest)) by {
            reveal(ids_distinct);
        }
    }
    if index < count {
        pending.remove(&gone.stored, base_fee);
        lane.pending = lane.count_pending(index);
        proof {
            assert(queued_rest =~= queued@) by {
                reveal(holds);
            }
            if lane.pending > 0 {
                assert(is_reached(lane.txs@, lane.nonce, lane.pending - 1));
            }
        }
        let ghost pending_before = |i: int| 0 <= i < count - 1;
        let ghost queued_before = |i: int| count - 1 <= i < whole.txs.len() - 1;
        proof {
            assert(holds(pending_rest, l, lane.txs@, pending_before) && holds(
                queued_rest,
                l,
                lane.txs@,
                queued_before,
            )) by {
                reveal(holds);
            }
            lemma_holds_at(pending_rest, l, lane.txs@, pending_before);
        }
        shift(pending, queued, l, &lane.txs, lane.pending, count - 1, lane.nonce, base_fee);
        proof {
            lemma_shifted(
                pending_rest,
                pending@,
                queued_rest,
                queued@,
                l,
                lane.txs@,
                lane.pending as int,
                count - 1,
                pending_before,
                queued_before,
            );
            assert(is_split(pending@, queued@, l, *lane)) by {
                reveal(holds);
            }
            assert(is_noted(*pending, l, lane.nonce)) by {
                reveal(is_shifted);
            }
        }
    } else {
        queued.remove(&gone.stored, base_fee);
        lane.pending = lane.count_pending(count);
        proof {
            assert(pending_rest =~= pending@) by {
                reveal(holds);
            }
            if lane.pending > 0 {
                assert(is_reached(lane.txs@, lane.nonce, lane.pending - 1));
            }
            assert(is_split(pending@, queued@, l, *lane)) by {
                reveal(holds);
            }
        }
    }
    gone
}

/// A lane with a transaction added at its position, or replaced.
pub proof fn lemma_lane_place<SequenceId, Address, T>(
    before: Lane<SequenceId, Address, T>,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    index: int,
    placed: LaneTx<SequenceId, Address, T>,
    replaces: bool,
    next: u64,
)
    requires
        before.wf(),
        before.nonce <= next,
        0 <= index <= before.txs.len(),
        forall|i: int| 0 <= i < index ==> (#[trigger] before.txs@[i]).nonce < placed.nonce,
        replaces ==> index < before.txs.len() && before.txs@[index].nonce == placed.nonce && txs
            == before.txs@.update(index, placed),
        !replaces ==> (forall|i: int| index <= i < before.txs.len() ==> (#[trigger] before.txs@[i]).nonce
            > placed.nonce) && txs == before.txs@.insert(index, placed),
    ensures
        is_sorted(txs),
        txs[index] == placed,
        forall|i: int| 0 <= i < txs.len() && i != index ==> #[trigger] txs[i] == before.txs@[if replaces || i < index {
            i
        } else {
            i - 1
        }],
        forall|n: u64| #[trigger] has_nonce(txs, n) <==> has_nonce(before.txs@, n) || n == placed.nonce,
        forall|i: int| 0 <= i < before.pending + if !replaces && index < before.pending { 1int } else { 0 }
            ==> #[trigger] is_reached(txs, next, i),
{
    let all = before.txs@;
    let old = |i: int| if replaces || i < index { i } else { i - 1 };
    assert(txs[index] == placed);
    assert forall|i: int| 0 <= i < txs.len() && i != index implies #[trigger] txs[i] == all[old(i)] by {}
    if replaces {
        assert forall|i: int| index < i < all.len() implies (#[trigger] all[i]).nonce > placed.nonce by {
            assert(all[index].nonce < all[i].nonce);
        }
    }
    assert forall|i: int, j: int| 0 <= i < j < txs.len() implies (#[trigger] txs[i]).nonce < (#[trigger] txs[j]).nonce by {
        if i != index {
            assert(txs[i] == all[old(i)]);
        }
        if j != index {
            assert(txs[j] == all[old(j)]);
        }
        if i != index && j != index {
            assert(all[old(i)].nonce < all[old(j)].nonce);
        }
    }
    assert forall|n: u64| #[trigger] has_nonce(txs, n) <==> has_nonce(all, n) || n == placed.nonce by {
        if has_nonce(txs, n) {
            let i = choose|i: int| 0 <= i < txs.len() && (#[trigger] txs[i]).nonce == n;
            if i != index {
                assert(all[old(i)].nonce == n);
            }
        }
        if has_nonce(all, n) {
            let i = choose|i: int| 0 <= i < all.len() && (#[trigger] all[i]).nonce == n;
            let j = if replaces || i < index { i } else { i + 1 };
            if j == index {
                assert(txs[index].nonce == n);
            } else {
                assert(txs[j] == all[old(j)]);
            }
        }
        if n == placed.nonce {
            assert(txs[index].nonce == n);
        }
    }
    assert forall|i: int| 0 <= i < before.pending + if !replaces && index < before.pending { 1int } else { 0 } implies #[trigger] is_reached(
        txs,
        next,
        i,
    ) by {
        let reached = if i == index {
            index
        } else {
            old(i)
        };
        assert(0 <= reached < before.pending);
        assert(is_reached(all, before.nonce, reached));
        assert(txs[i].nonce <= all[reached].nonce) by {
            if i != index {
                assert(txs[i] == all[old(i)]);
            }
        }
        assert forall|n: u64| next <= n <= txs[i].nonce implies #[trigger] has_nonce(txs, n) by {
            assert(has_nonce(all, n));
        }
    }
}

pub proof fn lemma_range_place<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    before: Lane<SequenceId, Address, T>,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    index: int,
    placed: LaneTx<SequenceId, Address, T>,
    replaces: bool,
    start: int,
    end: int,
)
    requires
        is_sorted(before.txs@),
        is_sorted(txs),
        placed.stored.key == TxKey::Lane(l, placed.nonce),
        has_range(map, l, before.txs@, start, end),
        0 <= index < txs.len(),
        txs[index] == placed,
        txs.len() == before.txs.len() + if replaces { 0int } else { 1 },
        forall|i: int| 0 <= i < txs.len() && i != index ==> #[trigger] txs[i] == before.txs@[if replaces || i < index {
            i
        } else {
            i - 1
        }],
        forall|n: u64| #[trigger] has_nonce(txs, n) <==> has_nonce(before.txs@, n) || n == placed.nonce,
        !replaces ==> !has_nonce(before.txs@, placed.nonce),
    ensures
        holds(
            map.remove(TxKey::Lane(l, placed.nonce)),
            l,
            txs,
            |i: int| i != index && start <= (if replaces || i < index { i } else { i - 1 }) < end,
        ),
        same_outside(map, map.remove(TxKey::Lane(l, placed.nonce)), l),
        !replaces ==> map.remove(TxKey::Lane(l, placed.nonce)) == map,
{
    reveal(holds);
    let after = map.remove(TxKey::Lane(l, placed.nonce));
    let old = |i: int| if replaces || i < index { i } else { i - 1 };
    if !replaces {
        assert(!map.contains_key(TxKey::Lane(l, placed.nonce)));
        assert(after =~= map);
    }
    assert forall|i: int| 0 <= i < txs.len() implies {
        let key = TxKey::Lane(l, (#[trigger] txs[i]).nonce);
        &&& after.contains_key(key) <==> i != index && start <= old(i) < end
        &&& after.contains_key(key) ==> after[key] == pooled(txs[i])
    } by {
        if i != index {
            assert(txs[i] == before.txs@[old(i)]);
            if i < index {
                assert(txs[i].nonce < txs[index].nonce);
            } else {
                assert(txs[index].nonce < txs[i].nonce);
            }
            assert(map.contains_key(TxKey::Lane(l, before.txs@[old(i)].nonce)) <==> start <= old(i) < end);
        }
    }
    assert forall|n: u64| #[trigger] after.contains_key(TxKey::Lane(l, n)) implies has_nonce(txs, n) by {
        assert(map.contains_key(TxKey::Lane(l, n)));
        assert(has_nonce(before.txs@, n));
    }
}

/// These are the nonces of the transactions at these positions, in order.
pub open spec fn lists_nonces<SequenceId, Address, T>(
    nonces: Seq<u64>,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    positions: spec_fn(int) -> bool,
) -> bool {
    &&& forall|i: int, j: int| 0 <= i < j < nonces.len() ==> nonces[i] < nonces[j]
    &&& forall|i: int| 0 <= i < txs.len() ==> (nonces.contains((#[trigger] txs[i]).nonce) <==> positions(i))
    &&& forall|n: u64| #[trigger] nonces.contains(n) ==> has_nonce(txs, n)
}

/// These are transactions of the lane.
pub open spec fn is_from<SequenceId, Address, T>(
    listed: Seq<Arc<Stored<SequenceId, Address, T>>>,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
) -> bool {
    forall|i: int| 0 <= i < listed.len() ==> exists|j: int| 0 <= j < txs.len() && (#[trigger] txs[j]).stored
        == #[trigger] listed[i]
}

/// Lists the transactions from start up to end after the ones already listed.
pub fn list_range<SequenceId, Address, T>(
    listed: &mut Vec<Arc<Stored<SequenceId, Address, T>>>,
    txs: &Vec<LaneTx<SequenceId, Address, T>>,
    start: usize,
    end: usize,
    Ghost(l): Ghost<SequenceId>,
    Ghost(positions): Ghost<spec_fn(int) -> bool>,
)
    requires
        is_sorted(txs@),
        is_keyed(l, txs@),
        end <= txs.len(),
        is_from(old(listed)@, txs@),
        lists_nonces(nonces_of(old(listed)@), txs@, positions),
        forall|i: int| #[trigger] positions(i) ==> i < start,
    ensures
        is_from(final(listed)@, txs@),
        lists_nonces(nonces_of(final(listed)@), txs@, |i: int| positions(i) || start <= i < end),
{
    let mut next = start;
    while next < end
        invariant
            is_sorted(txs@),
            is_keyed(l, txs@),
            start <= next,
            next <= end || next == start,
            end <= txs.len(),
            is_from(listed@, txs@),
            lists_nonces(nonces_of(listed@), txs@, |i: int| positions(i) || start <= i < next),
            forall|i: int| #[trigger] positions(i) ==> i < start,
        decreases end - next,
    {
        let ghost before = nonces_of(listed@);
        let ghost nonce = txs[next as int].nonce;
        let ghost listed_before = listed@;
        listed.push(txs[next].stored.clone());
        proof {
            let nonces = nonces_of(listed@);
            assert(nonces =~= before.push(nonce));
            assert forall|i: int| 0 <= i < listed.len() implies exists|j: int| 0 <= j < txs.len() && (#[trigger] txs@[j]).stored
                == #[trigger] listed@[i] by {
                if i < listed_before.len() {
                    assert(listed@[i] == listed_before[i]);
                } else {
                    assert(txs@[next as int].stored == listed@[i]);
                }
            }
            assert forall|i: int| 0 <= i < before.len() implies #[trigger] before[i] < nonce by {
                assert(before.contains(before[i]));
                let j = choose|j: int| 0 <= j < txs.len() && (#[trigger] txs@[j]).nonce == before[i];
                assert(before.contains(txs@[j].nonce));
                assert(txs@[j].nonce < txs@[next as int].nonce);
            }
            assert forall|n: u64| #[trigger] nonces.contains(n) <==> before.contains(n) || n == nonce by {
                if before.contains(n) {
                    let i = before.index_of(n);
                    assert(nonces[i] == n);
                }
                if n == nonce {
                    assert(nonces[before.len() as int] == n);
                }
            }
            assert forall|i: int| 0 <= i < txs.len() && i != next implies (#[trigger] txs@[i]).nonce != nonce by {
                if i < next {
                    assert(txs@[i].nonce < txs@[next as int].nonce);
                } else {
                    assert(txs@[next as int].nonce < txs@[i].nonce);
                }
            }
            assert(has_nonce(txs@, nonce));
        }
        next = next + 1;
    }
}

/// Changes the lane's next nonce, and which of its pending transactions is noted as ready.
pub fn point<SequenceId: Copy, Address, T>(
    pending: &mut Subpool<SequenceId, Address, T>,
    Ghost(l): Ghost<SequenceId>,
    lane: &mut Lane<SequenceId, Address, T>,
    next: u64,
    base_fee: u64,
)
    requires
        old(pending).wf(base_fee),
        is_sorted(old(lane).txs@),
        old(lane).pending <= old(lane).txs.len(),
        has_range(old(pending)@, l, old(lane).txs@, 0, old(lane).pending as int),
        forall|n: u64| #[trigger]
            old(pending).ready().contains(TxKey::Lane(l, n)) ==> n == old(lane).nonce,
        old(lane).nonce == next ==> is_noted(*old(pending), l, next),
    ensures
        final(pending).wf(base_fee),
        final(pending)@ == old(pending)@,
        final(lane).nonce == next,
        final(lane).txs == old(lane).txs,
        final(lane).pending == old(lane).pending,
        is_noted(*final(pending), l, next),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
{
    if lane.nonce == next {
        return ;
    }
    proof {
        lemma_holds_at(pending@, l, lane.txs@, |i: int| 0 <= i < lane.pending);
        assert(forall|n: u64| #[trigger] pending@.contains_key(TxKey::Lane(l, n)) ==> has_nonce(lane.txs@, n)) by {
            reveal(holds);
        }
        pending.lemma_ready(base_fee);
        assert forall|n: u64| #[trigger] pending@.contains_key(TxKey::Lane(l, n)) implies exists|i: int| 0 <= i
            < lane.pending && (#[trigger] lane.txs@[i]).nonce == n by {
            let i = choose|i: int| 0 <= i < lane.txs.len() && (#[trigger] lane.txs@[i]).nonce == n;
            assert(pending@.contains_key(TxKey::Lane(l, lane.txs@[i].nonce)));
        }
    }
    let (index, found) = lane.find(lane.nonce);
    if found && index < lane.pending {
        pending.mark(&lane.txs[index].stored, false, base_fee);
    }
    assert(forall|n: u64| !#[trigger] pending.ready().contains(TxKey::Lane(l, n)));
    let (index, found) = lane.find(next);
    if found && index < lane.pending {
        pending.mark(&lane.txs[index].stored, true, base_fee);
    }
    lane.nonce = next;
}

pub open spec fn ids_below<SequenceId, Address, T>(map: Map<TxKey<SequenceId>, PooledTx<Address, T>>, id: u64) -> bool {
    forall|key: TxKey<SequenceId>| #[trigger] map.contains_key(key) ==> map[key].id < id
}

pub proof fn lemma_ids_shifted<SequenceId, Address, T>(
    from: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    from_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    start: int,
    end: int,
    from_positions: spec_fn(int) -> bool,
)
    requires
        ids_distinct(from, to),
        is_shifted(from, from_after, to, to_after, l, txs, start, end),
        holds(from, l, txs, from_positions),
        0 <= start,
        end <= txs.len(),
        forall|i: int| start <= i < end ==> #[trigger] from_positions(i),
    ensures
        ids_distinct(from_after, to_after),
        forall|id: u64| #[trigger] ids_below(from, id) && ids_below(to, id) ==> ids_below(from_after, id) && ids_below(
            to_after,
            id,
        ),
{
    reveal(is_shifted);
    reveal(holds);
    reveal(ids_distinct);
    assert forall|key: TxKey<SequenceId>| #[trigger] to_after.contains_key(key) && !to.contains_key(key) implies from.contains_key(
        key,
    ) by {
        let n = key->Lane_1;
        let i = choose|i: int| start <= i < end && (#[trigger] txs[i]).nonce == n;
        assert(from_positions(i));
        assert(from.contains_key(TxKey::Lane(l, txs[i].nonce)));
    }
}

/// Given a lane whose transaction at this position is in neither subpool, and of the others the
/// ones before from are in pending, puts them all where they belong.
fn connect<SequenceId: Copy, Address, T>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    l: SequenceId,
    lane: &Lane<SequenceId, Address, T>,
    index: usize,
    from: usize,
    base_fee: u64,
) -> (promoted: Vec<Arc<Stored<SequenceId, Address, T>>>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        ids_distinct(old(queued)@, old(pending)@),
        lane.wf(),
        index < lane.txs.len(),
        from <= lane.pending,
        is_noted(*old(pending), l, lane.nonce),
        ids_below(old(pending)@, lane.txs@[index as int].stored.pooled.id),
        ids_below(old(queued)@, lane.txs@[index as int].stored.pooled.id),
        holds(old(pending)@, l, lane.txs@, |i: int| i != index && 0 <= i < from),
        holds(old(queued)@, l, lane.txs@, |i: int| i != index && from <= i < lane.txs.len()),
    ensures
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        is_split(final(pending)@, final(queued)@, l, *lane),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
        is_noted(*final(pending), l, lane.nonce),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        is_from(promoted@, lane.txs@),
        lists_nonces(nonces_of(promoted@), lane.txs@, |i: int| i != index && from <= i < lane.pending),
{
    let ghost pending_rest = pending@;
    let ghost queued_rest = queued@;
    let before_end = if index < lane.pending { index } else { lane.pending };
    let after_start = if from <= index { index + 1 } else { from };
    let ghost length = lane.txs.len() as int;
    let ghost queued_0 = |i: int| i != index && from <= i < length;
    let ghost pending_0 = |i: int| i != index && 0 <= i < from;
    proof {
        lemma_holds(queued_rest, l, lane.txs@, |i: int| i != index && from <= i < lane.txs.len(), queued_0);
        lemma_holds(pending_rest, l, lane.txs@, |i: int| i != index && 0 <= i < from, pending_0);
        lemma_holds_at(queued_rest, l, lane.txs@, queued_0);
    }
    shift(queued, pending, l, &lane.txs, from, before_end, lane.nonce, base_fee);
    let ghost queued_1 = |i: int| queued_0(i) && !(from <= i < before_end);
    let ghost pending_1 = |i: int| pending_0(i) || from <= i < before_end;
    let ghost pending_mid = pending@;
    let ghost queued_mid = queued@;
    proof {
        lemma_shifted(
            queued_rest,
            queued@,
            pending_rest,
            pending@,
            l,
            lane.txs@,
            from as int,
            before_end as int,
            queued_0,
            pending_0,
        );
        lemma_ids_shifted(
            queued_rest,
            queued@,
            pending_rest,
            pending@,
            l,
            lane.txs@,
            from as int,
            before_end as int,
            queued_0,
        );
        assert(ids_below(queued_rest, lane.txs@[index as int].stored.pooled.id));
        lemma_holds(queued_mid, l, lane.txs@, |i: int| queued_0(i) && !(from <= i < before_end), queued_1);
        lemma_holds(pending_mid, l, lane.txs@, |i: int| pending_0(i) || from <= i < before_end, pending_1);
        lemma_holds_at(queued_mid, l, lane.txs@, queued_1);
        assert(is_noted(*pending, l, lane.nonce)) by {
            reveal(is_shifted);
        }
    }
    shift(queued, pending, l, &lane.txs, after_start, lane.pending, lane.nonce, base_fee);
    proof {
        lemma_shifted(
            queued_mid,
            queued@,
            pending_mid,
            pending@,
            l,
            lane.txs@,
            after_start as int,
            lane.pending as int,
            queued_1,
            pending_1,
        );
        lemma_ids_shifted(
            queued_mid,
            queued@,
            pending_mid,
            pending@,
            l,
            lane.txs@,
            after_start as int,
            lane.pending as int,
            queued_1,
        );
        assert(ids_below(queued_mid, lane.txs@[index as int].stored.pooled.id));
        lemma_holds_at(queued@, l, lane.txs@, |i: int| queued_1(i) && !(after_start <= i < lane.pending));
        lemma_holds_at(pending@, l, lane.txs@, |i: int| pending_1(i) || after_start <= i < lane.pending);
        assert(!pending@.contains_key(TxKey::Lane(l, lane.txs@[index as int].nonce)));
        assert(!queued@.contains_key(TxKey::Lane(l, lane.txs@[index as int].nonce)));
        assert(is_noted(*pending, l, lane.nonce)) by {
            reveal(is_shifted);
        }
    }
    let ghost pending_2 = pending@;
    let ghost queued_2 = queued@;
    let placed = &lane.txs[index];
    if index < lane.pending {
        pending.insert(&placed.stored, placed.nonce == lane.nonce, base_fee);
    } else {
        queued.insert(&placed.stored, false, base_fee);
    }
    proof {
        lemma_positions_insert(pending_2, pending@, l, lane.txs@, index as int, index < lane.pending, |i: int|
            pending_1(i) || after_start <= i < lane.pending);
        lemma_positions_insert(queued_2, queued@, l, lane.txs@, index as int, index >= lane.pending, |i: int|
            queued_1(i) && !(after_start <= i < lane.pending));
        assert(is_split(pending@, queued@, l, *lane)) by {
            reveal(holds);
        }
    }
    let mut promoted = Vec::new();
    list_range(&mut promoted, &lane.txs, from, before_end, Ghost(l), Ghost(|i: int| false));
    list_range(&mut promoted, &lane.txs, after_start, lane.pending, Ghost(l), Ghost(|i: int| false || from <= i < before_end));
    promoted
}

/// Puts a transaction in its lane at this position, and moves the ones it connects to pending.
pub fn place<SequenceId: Copy, Address, T>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    l: SequenceId,
    lane: &mut Lane<SequenceId, Address, T>,
    index: usize,
    replaces: bool,
    next: u64,
    placed: LaneTx<SequenceId, Address, T>,
    base_fee: u64,
) -> (promoted: Vec<Arc<Stored<SequenceId, Address, T>>>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        ids_distinct(old(queued)@, old(pending)@),
        ids_below(old(pending)@, placed.stored.pooled.id),
        ids_below(old(queued)@, placed.stored.pooled.id),
        placed.stored.key == TxKey::Lane(l, placed.nonce),
        is_noted(*old(pending), l, old(lane).nonce),
        old(lane).wf(),
        old(lane).nonce <= next,
        is_split(old(pending)@, old(queued)@, l, *old(lane)),
        index <= old(lane).txs.len(),
        forall|i: int| 0 <= i < index ==> (#[trigger] old(lane).txs@[i]).nonce < placed.nonce,
        replaces ==> index < old(lane).txs.len() && old(lane).txs@[index as int].nonce == placed.nonce,
        !replaces ==> forall|i: int| index <= i < old(lane).txs.len() ==> (#[trigger] old(lane).txs@[i]).nonce
            > placed.nonce,
    ensures
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        final(lane).wf(),
        final(lane).nonce == next,
        final(lane).txs@ == if replaces {
            old(lane).txs@.update(index as int, placed)
        } else {
            old(lane).txs@.insert(index as int, placed)
        },
        is_split(final(pending)@, final(queued)@, l, *final(lane)),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
        is_noted(*final(pending), l, next),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        is_from(promoted@, final(lane).txs@),
        lists_nonces(
            nonces_of(promoted@),
            final(lane).txs@,
            |i: int|
                i != index && i < final(lane).pending && i >= old(lane).pending + if !replaces && index < old(
                    lane,
                ).pending {
                    1int
                } else {
                    0
                },
        ),
{
    let ghost key = TxKey::Lane(l, placed.nonce);
    let ghost whole = *lane;
    point(pending, Ghost(l), lane, next, base_fee);
    let ghost pending_rest = pending@.remove(key);
    let ghost queued_rest = queued@.remove(key);
    let mut from = lane.pending;
    if replaces {
        let replaced = &lane.txs[index];
        proof {
            lemma_holds_at(pending@, l, whole.txs@, |i: int| 0 <= i < whole.pending);
            lemma_holds_at(queued@, l, whole.txs@, |i: int| whole.pending <= i < whole.txs.len());
            assert(whole.txs@[index as int].nonce == placed.nonce);
        }
        if index < lane.pending {
            pending.remove(&replaced.stored, base_fee);
            assert(queued_rest =~= queued@);
        } else {
            queued.remove(&replaced.stored, base_fee);
            assert(pending_rest =~= pending@);
        }
        lane.txs.set(index, placed);
    } else {
        lane.txs.insert(index, placed);
        assert(lane.txs.len() == whole.txs.len() + 1);
        if index < from {
            from = from + 1;
        }
    }
    proof {
        lemma_lane_place(whole, lane.txs@, index as int, placed, replaces, next);
        if !replaces && has_nonce(whole.txs@, placed.nonce) {
            let i = choose|i: int| 0 <= i < whole.txs.len() && (#[trigger] whole.txs@[i]).nonce == placed.nonce;
            assert(false);
        }
        lemma_range_place(old(pending)@, l, whole, lane.txs@, index as int, placed, replaces, 0, whole.pending as int);
        lemma_range_place(
            old(queued)@,
            l,
            whole,
            lane.txs@,
            index as int,
            placed,
            replaces,
            whole.pending as int,
            whole.txs.len() as int,
        );
        assert(ids_distinct(queued_rest, pending_rest)) by {
            reveal(ids_distinct);
        }
        assert(pending@ == pending_rest);
        assert(queued@ == queued_rest);
    }
    lane.pending = lane.count_pending(from);
    proof {
        let length = lane.txs.len() as int;
        assert(holds(queued_rest, l, lane.txs@, |i: int| i != index && from <= i < length)) by {
            reveal(holds);
        }
        assert(holds(pending_rest, l, lane.txs@, |i: int| i != index && 0 <= i < from)) by {
            reveal(holds);
        }
    }
    connect(pending, queued, l, lane, index, from, base_fee)
}

pub proof fn lemma_positions_insert<SequenceId, Address, T>(
    map: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    l: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    index: int,
    inserted: bool,
    positions: spec_fn(int) -> bool,
)
    requires
        is_sorted(txs),
        0 <= index < txs.len(),
        holds(map, l, txs, positions),
        !positions(index),
        after == if inserted {
            map.insert(TxKey::Lane(l, txs[index].nonce), pooled(txs[index]))
        } else {
            map
        },
    ensures
        holds(after, l, txs, |i: int| positions(i) || inserted && i == index),
        same_outside(map, after, l),
{
    reveal(holds);
    assert forall|i: int| 0 <= i < txs.len() && i != index implies (#[trigger] txs[i]).nonce != txs[index].nonce by {
        if i < index {
            assert(txs[i].nonce < txs[index].nonce);
        } else {
            assert(txs[index].nonce < txs[i].nonce);
        }
    }
    assert forall|n: u64| #[trigger] after.contains_key(TxKey::Lane(l, n)) implies has_nonce(txs, n) by {
        if n != txs[index].nonce {
            assert(map.contains_key(TxKey::Lane(l, n)));
        }
    }
}

/// Counts the pending transactions of a lane again after its nonce changed. The subpools reflect
/// the old count, which is still a lower bound if the nonce was raised.
pub fn recount<SequenceId: Copy, Address, T>(
    pending: &mut Subpool<SequenceId, Address, T>,
    queued: &mut Subpool<SequenceId, Address, T>,
    l: SequenceId,
    lane: &mut Lane<SequenceId, Address, T>,
    raised: bool,
    base_fee: u64,
) -> (promoted: Vec<Arc<Stored<SequenceId, Address, T>>>)
    requires
        old(pending).wf(base_fee),
        old(queued).wf(base_fee),
        ids_distinct(old(pending)@, old(queued)@),
        ids_distinct(old(queued)@, old(pending)@),
        is_sorted(old(lane).txs@),
        old(lane).pending <= old(lane).txs.len(),
        raised ==> forall|i: int| 0 <= i < old(lane).pending ==> #[trigger] is_reached(
            old(lane).txs@,
            old(lane).nonce,
            i,
        ),
        is_split(old(pending)@, old(queued)@, l, *old(lane)),
        is_noted(*old(pending), l, old(lane).nonce),
    ensures
        final(pending).wf(base_fee),
        final(queued).wf(base_fee),
        final(lane).wf(),
        final(lane).nonce == old(lane).nonce,
        final(lane).txs@ == old(lane).txs@,
        is_noted(*final(pending), l, final(lane).nonce),
        same_ready_outside(old(pending).ready(), final(pending).ready(), l),
        is_from(promoted@, final(lane).txs@),
        is_split(final(pending)@, final(queued)@, l, *final(lane)),
        same_outside(old(pending)@, final(pending)@, l),
        same_outside(old(queued)@, final(queued)@, l),
        lists_nonces(nonces_of(promoted@), final(lane).txs@, |i: int| old(lane).pending <= i < final(lane).pending),
{
    let before = lane.pending;
    let after = lane.count_pending(if raised { before } else { 0 });
    let ghost is_pending = |i: int| 0 <= i < before;
    let ghost is_queued = |i: int| before <= i < lane.txs.len();
    proof {
        lemma_holds(pending@, l, lane.txs@, |i: int| 0 <= i < lane.pending, is_pending);
        lemma_holds(queued@, l, lane.txs@, |i: int| lane.pending <= i < lane.txs.len(), is_queued);
        lemma_holds_at(pending@, l, lane.txs@, is_pending);
        lemma_holds_at(queued@, l, lane.txs@, is_queued);
    }
    if before < after {
        shift(queued, pending, l, &lane.txs, before, after, lane.nonce, base_fee);
        proof {
            lemma_shifted(
                old(queued)@,
                queued@,
                old(pending)@,
                pending@,
                l,
                lane.txs@,
                before as int,
                after as int,
                is_queued,
                is_pending,
            );
        }
    } else {
        shift(pending, queued, l, &lane.txs, after, before, lane.nonce, base_fee);
        proof {
            lemma_shifted(
                old(pending)@,
                pending@,
                old(queued)@,
                queued@,
                l,
                lane.txs@,
                after as int,
                before as int,
                is_pending,
                is_queued,
            );
        }
    }
    lane.pending = after;
    assert(is_noted(*pending, l, lane.nonce)) by {
        reveal(is_shifted);
    }
    assert(is_split(pending@, queued@, l, *lane)) by {
        reveal(holds);
    }
    let mut promoted = Vec::new();
    list_range(&mut promoted, &lane.txs, before, after, Ghost(l), Ghost(|i: int| false));
    promoted
}

} // verus!
