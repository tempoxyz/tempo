//! One subpool, pending or queued, in eviction order.

#[cfg(verus_keep_ghost)]
use crate::lemmas::*;
use crate::{lane::*, spec::*};
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::*,
    laws_eq::*,
    std_specs::{btree::*, cmp::OrdSpec, iter::IteratorSpec},
};

verus! {

broadcast use {vstd::std_specs::btree::group_btree_axioms, group_laws_cmp, group_laws_eq};

/// Sorts by tip, then newest first. Ids are unique, so ranks are too.
pub type Rank = (Option<u64>, u64);

#[derive(Clone, Copy)]
struct Ranked<L> {
    key: TxKey<L>,
    id: u64,
    max_fee: u128,
    max_priority_fee: u128,
}

/// Transactions in eviction order.
struct Ranking<L, A> {
    order: BTreeMap<Rank, Ranked<L>>,
    size: u128,
    txs: Ghost<Map<TxKey<L>, PooledTx<A>>>,
}

pub closed spec fn rank<A>(tx: PooledTx<A>, base_fee: u64) -> Rank {
    (tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee), (u64::MAX - tx.id) as u64)
}

pub open spec fn size_of<L, A>(txs: Map<TxKey<L>, PooledTx<A>>) -> spec_fn(TxKey<L>) -> nat {
    |key: TxKey<L>| txs[key].tx.size as nat
}

fn rank_of(id: u64, max_fee: u128, max_priority_fee: u128, base_fee: u64) -> (rank: Rank)
    ensures
        rank == (tip(max_fee, max_priority_fee, base_fee), (u64::MAX - id) as u64),
{
    let tip = if max_fee < base_fee as u128 {
        None
    } else {
        let left = max_fee - base_fee as u128;
        let tip = if left < max_priority_fee { left } else { max_priority_fee };
        Some(if tip > u64::MAX as u128 { u64::MAX } else { tip as u64 })
    };
    (tip, u64::MAX - id)
}

impl<L, A> View for Ranking<L, A> {
    type V = Map<TxKey<L>, PooledTx<A>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<L: Copy, A> Ranking<L, A> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& btree_map_inv(&self.order)
        &&& forall|key: TxKey<L>| #[trigger] self@.contains_key(key) ==> {
            let rank = rank(self@[key], base_fee);
            self.order@.contains_key(rank) && self.order@[rank].key == key
        }
        &&& forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> self.is_entry(r, base_fee)
        &&& self.order@.len() == self@.len()
        &&& self.size == sum(self@.dom(), size_of(self@))
    }

    closed spec fn is_entry(self, r: Rank, base_fee: u64) -> bool {
        let ranked = self.order@[r];
        let tx = self@[ranked.key];
        &&& self@.contains_key(ranked.key)
        &&& r == rank(tx, base_fee)
        &&& ranked.id == tx.id
        &&& ranked.max_fee == tx.tx.max_fee
        &&& ranked.max_priority_fee == tx.tx.max_priority_fee
    }

    pub fn new() -> (subpool: Self)
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey<L>, PooledTx<A>>::empty(),
    {
        Ranking { order: BTreeMap::new(), size: 0, txs: Ghost(Map::empty()) }
    }

    pub fn len(&self) -> (len: usize)
        requires
            exists|base_fee: u64| self.wf(base_fee),
        ensures
            len == self@.len(),
    {
        self.order.len()
    }

    pub fn size(&self) -> (size: u128)
        requires
            exists|base_fee: u64| self.wf(base_fee),
        ensures
            size == sum(self@.dom(), size_of(self@)),
    {
        self.size
    }

    pub fn insert(&mut self, key: TxKey<L>, tx: &Tx<A>, id: u64, base_fee: u64)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(key),
            forall|other: TxKey<L>| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(key, PooledTx { tx: *tx, id }),
    {
        let rank = rank_of(id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ghost txs = self@.insert(key, PooledTx { tx: *tx, id });
        proof {
            assert(!self.order@.contains_key(rank));
            lemma_sum_bound(self@.dom(), size_of(self@), u64::MAX as nat);
            let len = spec_btree_map_len(&self.order);
            assert(len == self.order@.len());
            assert(len * u64::MAX + u64::MAX <= u128::MAX) by (nonlinear_arith)
                requires len <= usize::MAX;
            lemma_sum_same(self@.dom(), size_of(self@), size_of(txs));
            lemma_sum_insert(self@.dom(), size_of(txs), key);
            assert(txs.dom() =~= self@.dom().insert(key));
        }
        self.order.insert(
            rank,
            Ranked { key, id, max_fee: tx.max_fee, max_priority_fee: tx.max_priority_fee },
        );
        self.size = self.size + tx.size as u128;
        self.txs = Ghost(txs);
    }

    pub fn remove(&mut self, key: TxKey<L>, tx: &Tx<A>, id: u64, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(key),
            old(self)@[key] == (PooledTx { tx: *tx, id }),
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(key),
    {
        let rank = rank_of(id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ghost txs = self@.remove(key);
        proof {
            lemma_sum_remove(self@.dom(), size_of(self@), key);
            lemma_sum_same(txs.dom(), size_of(self@), size_of(txs));
            assert(txs.dom() =~= self@.dom().remove(key));
        }
        self.order.remove(&rank);
        self.size = self.size - tx.size as u128;
        self.txs = Ghost(txs);
    }

    /// Ranks the transactions at another base fee.
    pub fn rebase(&mut self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64)
        requires
            old(self).wf(old_base_fee),
            forall|a: TxKey<L>, b: TxKey<L>| #[trigger] old(self)@.contains_key(a) && #[trigger]
                old(self)@.contains_key(b) && old(self)@[a].id == old(self)@[b].id ==> a == b,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
    {
        let mut order: BTreeMap<Rank, Ranked<L>> = BTreeMap::new();
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                self.wf(old_base_fee),
                forall|a: TxKey<L>, b: TxKey<L>| #[trigger] self@.contains_key(a) && #[trigger]
                    self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
                self@ == old(self)@,
                iter.obeys_prophetic_iter_laws(),
                0 <= done <= entries.len(),
                iter.remaining() =~= entries.skip(done),
                entries.len() == self.order@.len(),
                entries.no_duplicates(),
                forall|i: int| 0 <= i < entries.len() ==> #[trigger] self.order@.contains_key(*entries[i].0)
                    && self.order@[*entries[i].0] == *entries[i].1,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> entries.contains(
                    (&r, &self.order@[r]),
                ),
                btree_map_inv(&order),
                order@.len() == done,
                forall|i: int| 0 <= i < done ==> {
                    let rank = rank(self@[(#[trigger] entries[i]).1.key], base_fee);
                    order@.contains_key(rank) && order@[rank] == *entries[i].1
                },
                forall|r: Rank| #[trigger] order@.contains_key(r) ==> exists|i: int| 0 <= i < done
                    && #[trigger] rank(self@[entries[i].1.key], base_fee) == r,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            match iter.next() {
                Some((old_rank, ranked)) => {
                    let new_rank = rank_of(ranked.id, ranked.max_fee, ranked.max_priority_fee, base_fee);
                    proof {
                        assert(entries[done] == (old_rank, ranked));
                        assert(self.order@.contains_key(*entries[done].0));
                        assert(new_rank == rank(self@[ranked.key], base_fee));
                        assert(!order@.contains_key(new_rank)) by {
                            if order@.contains_key(new_rank) {
                                let i = choose|i: int| 0 <= i < done && #[trigger] rank(
                                    self@[entries[i].1.key],
                                    base_fee,
                                ) == new_rank;
                                assert(self.order@.contains_key(*entries[i].0));
                                assert(self@[entries[i].1.key].id == self@[ranked.key].id);
                                assert(entries[i] == entries[done]);
                            }
                        }
                    }
                    let ghost before = order@;
                    order.insert(new_rank, *ranked);
                    proof {
                        done = done + 1;
                        assert forall|r: Rank| #[trigger] order@.contains_key(r) implies exists|i: int| 0 <= i
                            < done && #[trigger] rank(self@[entries[i].1.key], base_fee) == r by {
                            if before.contains_key(r) {
                                let i = choose|i: int| 0 <= i < done - 1 && #[trigger] rank(
                                    self@[entries[i].1.key],
                                    base_fee,
                                ) == r;
                                assert(rank(self@[entries[i].1.key], base_fee) == r);
                            } else {
                                assert(rank(self@[entries[done - 1].1.key], base_fee) == r);
                            }
                        }
                    }
                },
                None => {
                    break ;
                },
            }
        }
        proof {
            assert forall|key: TxKey<L>| #[trigger] self@.contains_key(key) implies {
                let rank = rank(self@[key], base_fee);
                order@.contains_key(rank) && order@[rank].key == key
            } by {
                let r = rank(self@[key], old_base_fee);
                assert(self.order@.contains_key(r));
                let i = entries.index_of((&r, &self.order@[r]));
                assert(entries[i].1.key == key);
            }
            assert forall|r: Rank| #[trigger] order@.contains_key(r) implies {
                let ranked = order@[r];
                let tx = self@[ranked.key];
                &&& self@.contains_key(ranked.key)
                &&& r == rank(tx, base_fee)
                &&& ranked.id == tx.id
                &&& ranked.max_fee == tx.tx.max_fee
                &&& ranked.max_priority_fee == tx.tx.max_priority_fee
            } by {
                let i = choose|i: int| 0 <= i < done && #[trigger] rank(self@[entries[i].1.key], base_fee) == r;
                assert(self.order@.contains_key(*entries[i].0));
            }
        }
        self.order = order;
    }

    /// The transaction that ranks below all others.
    pub fn lowest(&self, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<TxKey<L>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(key) => self@.contains_key(key) && forall|other: TxKey<L>| #[trigger]
                    self@.contains_key(other) && other != key
                        ==> ranks_below(self@[key], self@[other], base_fee),
                None => self@ == Map::<TxKey<L>, PooledTx<A>>::empty(),
            },
    {
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        match iter.next() {
            Some((lowest, ranked)) => {
                proof {
                    let ranks = entries.map_values(|kv: (&Rank, &Ranked<L>)| *kv.0);
                    assert(entries[0] == (lowest, ranked));
                    assert(self.order@.contains_key(*entries[0].0));
                    assert forall|other: TxKey<L>| #[trigger] self@.contains_key(other) && other
                        != ranked.key implies ranks_below(self@[ranked.key], self@[other], base_fee) by {
                        let r = rank(self@[other], base_fee);
                        assert(entries.contains((&r, &self.order@[r])));
                        let i = entries.index_of((&r, &self.order@[r]));
                        assert(ranks[0].cmp_spec(&ranks[i]) is Less);
                    }
                }
                Some(ranked.key)
            },
            None => None,
        }
    }
}

pub open spec fn ranked<L, A>(txs: Map<TxKey<L>, PooledTx<A>>, oversized: bool) -> Map<TxKey<L>, PooledTx<A>> {
    if oversized { oversized_of(txs) } else { txs }
}

/// The transactions of a subpool, with the oversized ones also ranked on their own.
pub struct Subpool<L, A> {
    all: Ranking<L, A>,
    oversized: Ranking<L, A>,
}

pub open spec fn oversized_of<L, A>(txs: Map<TxKey<L>, PooledTx<A>>) -> Map<TxKey<L>, PooledTx<A>> {
    txs.restrict(txs.dom().filter(|key: TxKey<L>| txs[key].tx.oversized))
}

impl<L, A> View for Subpool<L, A> {
    type V = Map<TxKey<L>, PooledTx<A>>;

    closed spec fn view(&self) -> Self::V {
        self.all@
    }
}

impl<L: Copy, A> Subpool<L, A> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& self.all.wf(base_fee)
        &&& self.oversized.wf(base_fee)
        &&& self.oversized@ == oversized_of(self@)
    }

    pub fn new() -> (subpool: Self)
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey<L>, PooledTx<A>>::empty(),
    {
        let subpool = Subpool { all: Ranking::new(), oversized: Ranking::new() };
        assert(subpool.oversized@ =~= oversized_of(subpool@));
        subpool
    }

    pub fn len(&self) -> (len: usize)
        requires
            exists|base_fee: u64| self.wf(base_fee),
        ensures
            len == self@.len(),
    {
        assert(exists|base_fee: u64| self.wf(base_fee) && self.all.wf(base_fee));
        self.all.len()
    }

    pub fn oversized_len(&self) -> (len: usize)
        requires
            exists|base_fee: u64| self.wf(base_fee),
        ensures
            len == oversized_of(self@).len(),
    {
        assert(exists|base_fee: u64| self.wf(base_fee) && self.oversized.wf(base_fee));
        self.oversized.len()
    }

    pub fn size(&self) -> (size: u128)
        requires
            exists|base_fee: u64| self.wf(base_fee),
        ensures
            size == sum(self@.dom(), size_of(self@)),
    {
        assert(exists|base_fee: u64| self.wf(base_fee) && self.all.wf(base_fee));
        self.all.size()
    }

    pub fn insert(&mut self, key: TxKey<L>, tx: &Tx<A>, id: u64, base_fee: u64)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(key),
            forall|other: TxKey<L>| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(key, PooledTx { tx: *tx, id }),
    {
        self.all.insert(key, tx, id, base_fee);
        if tx.oversized {
            self.oversized.insert(key, tx, id, base_fee);
        }
        assert(self.oversized@ =~= oversized_of(self@));
    }

    pub fn remove(&mut self, key: TxKey<L>, tx: &Tx<A>, id: u64, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(key),
            old(self)@[key] == (PooledTx { tx: *tx, id }),
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(key),
    {
        self.all.remove(key, tx, id, base_fee);
        if tx.oversized {
            self.oversized.remove(key, tx, id, base_fee);
        }
        assert(self.oversized@ =~= oversized_of(self@));
    }

    /// Ranks the transactions at another base fee.
    pub fn rebase(&mut self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64)
        requires
            old(self).wf(old_base_fee),
            forall|a: TxKey<L>, b: TxKey<L>| #[trigger] old(self)@.contains_key(a) && #[trigger]
                old(self)@.contains_key(b) && old(self)@[a].id == old(self)@[b].id ==> a == b,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
    {
        self.all.rebase(Ghost(old_base_fee), base_fee);
        self.oversized.rebase(Ghost(old_base_fee), base_fee);
    }

    /// The transaction that ranks below all others, or below all other oversized ones.
    pub fn lowest(&self, oversized: bool, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<TxKey<L>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(key) => ranked(self@, oversized).contains_key(key) && forall|other: TxKey<L>| #[trigger]
                    ranked(self@, oversized).contains_key(other) && other != key
                        ==> ranks_below(ranked(self@, oversized)[key], ranked(self@, oversized)[other], base_fee),
                None => ranked(self@, oversized) == Map::<TxKey<L>, PooledTx<A>>::empty(),
            },
    {
        if oversized { self.oversized.lowest(Ghost(base_fee)) } else { self.all.lowest(Ghost(base_fee)) }
    }
}

/// These transactions of the lane include this one.
pub open spec fn is_listed_in<L, A>(key: TxKey<L>, lane: L, txs: Seq<LaneTx<A>>, start: int, end: int) -> bool {
    key matches TxKey::Lane(l, n) && l == lane && exists|i: int| start <= i < end && (#[trigger] txs[i]).nonce == n
}

/// No two transactions in the maps have the same key or id.
#[verifier::opaque]
pub open spec fn ids_distinct<L, A>(from: Map<TxKey<L>, PooledTx<A>>, to: Map<TxKey<L>, PooledTx<A>>) -> bool {
    &&& forall|a: TxKey<L>, b: TxKey<L>| #[trigger] from.contains_key(a) && #[trigger] to.contains_key(b) ==> a != b
        && from[a].id != to[b].id
    &&& forall|a: TxKey<L>, b: TxKey<L>| #[trigger] from.contains_key(a) && #[trigger] from.contains_key(b)
        && from[a].id == from[b].id ==> a == b
}

#[verifier::opaque]
pub open spec fn is_shifted<L, A>(
    from: Map<TxKey<L>, PooledTx<A>>,
    from_after: Map<TxKey<L>, PooledTx<A>>,
    to: Map<TxKey<L>, PooledTx<A>>,
    to_after: Map<TxKey<L>, PooledTx<A>>,
    lane: L,
    txs: Seq<LaneTx<A>>,
    start: int,
    end: int,
) -> bool {
    &&& forall|key: TxKey<L>| #[trigger] from_after.contains_key(key) <==> from.contains_key(key) && !is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey<L>| #[trigger] from_after.contains_key(key) ==> from_after[key] == from[key]
    &&& forall|key: TxKey<L>| #[trigger] to_after.contains_key(key) <==> to.contains_key(key) || is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey<L>| #[trigger] to_after.contains_key(key) ==> to_after[key] == if to.contains_key(key) {
        to[key]
    } else {
        from[key]
    }
}

/// Moves the lane's transactions from start up to end between the subpools.
pub fn shift<L: Copy, A>(
    from: &mut Subpool<L, A>,
    to: &mut Subpool<L, A>,
    lane: L,
    txs: &Vec<LaneTx<A>>,
    start: usize,
    end: usize,
    base_fee: u64,
)
    requires
        old(from).wf(base_fee),
        old(to).wf(base_fee),
        is_sorted(txs@),
        end <= txs.len(),
        forall|i: int| start <= i < end ==> {
            let key = TxKey::Lane(lane, (#[trigger] txs@[i]).nonce);
            old(from)@.contains_key(key) && old(from)@[key] == (PooledTx { tx: txs@[i].tx, id: txs@[i].id })
        },
        ids_distinct(old(from)@, old(to)@),
    ensures
        final(from).wf(base_fee),
        final(to).wf(base_fee),
        is_shifted(old(from)@, final(from)@, old(to)@, final(to)@, lane, txs@, start as int, end as int),
{
    proof {
        reveal(ids_distinct);
        reveal(is_shifted);
    }
    let mut i = start;
    while i < end
        invariant
            start <= i,
            i <= end || i == start,
            end <= txs.len(),
            is_sorted(txs@),
            from.wf(base_fee),
            to.wf(base_fee),
            forall|i: int| start <= i < end ==> {
                let key = TxKey::Lane(lane, (#[trigger] txs@[i]).nonce);
                old(from)@.contains_key(key) && old(from)@[key] == (PooledTx { tx: txs@[i].tx, id: txs@[i].id })
            },
            forall|a: TxKey<L>, b: TxKey<L>| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(to)@.contains_key(b) ==> a != b && old(from)@[a].id != old(to)@[b].id,
            forall|a: TxKey<L>, b: TxKey<L>| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(from)@.contains_key(b) && old(from)@[a].id == old(from)@[b].id ==> a == b,
            forall|key: TxKey<L>| #[trigger] from@.contains_key(key) <==> old(from)@.contains_key(key)
                && !is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey<L>| #[trigger] from@.contains_key(key) ==> from@[key] == old(from)@[key],
            forall|key: TxKey<L>| #[trigger] to@.contains_key(key) <==> old(to)@.contains_key(key)
                || is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey<L>| #[trigger] to@.contains_key(key) ==> to@[key] == if old(to)@.contains_key(key) {
                old(to)@[key]
            } else {
                old(from)@[key]
            },
        decreases end - i,
    {
        let entry = &txs[i];
        let key = TxKey::Lane(lane, entry.nonce);
        proof {
            assert(old(from)@.contains_key(TxKey::Lane(lane, txs@[i as int].nonce)));
            assert(!is_listed_in(key, lane, txs@, start as int, i as int));
            assert(from@.contains_key(key));
            assert forall|other: TxKey<L>| #[trigger] to@.contains_key(other) implies to@[other].id != entry.id by {
                if !old(to)@.contains_key(other) {
                    assert(old(from)@.contains_key(other));
                    assert(other != key);
                }
            }
            assert forall|other: TxKey<L>| #[trigger] is_listed_in(other, lane, txs@, start as int, i + 1)
                <==> is_listed_in(other, lane, txs@, start as int, i as int) || other == key by {
                if other == key {
                    assert(txs@[i as int].nonce == entry.nonce);
                }
            }
        }
        from.remove(key, &entry.tx, entry.id, base_fee);
        to.insert(key, &entry.tx, entry.id, base_fee);
        i = i + 1;
    }
}

} // verus!
