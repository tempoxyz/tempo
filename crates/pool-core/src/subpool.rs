//! One subpool, pending or queued, in eviction order.

use crate::{
    authorities::*,
    lane::LaneTx,
    spec::{trusted::pop_first, *},
};
#[cfg(verus_keep_ghost)]
use crate::{lane::*, lemmas::*, spec::trusted::*};
use alloy_primitives::Address;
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

pub struct Ranked<T> {
    pub stored: Stored<T>,
    /// It has its lane's next nonce, or has no lane. Only kept up to date in pending.
    pub ready: bool,
}

impl<T: PoolTx> Ranked<T> {
    pub open spec fn pooled(self) -> PooledTx {
        self.stored@
    }
}

pub struct Subpool<T> {
    pub order: BTreeMap<Rank, Ranked<T>>,
    pub authorities: AuthorityIndex,
    pub size: u128,
    pub txs: Ghost<Map<TxKey, PooledTx>>,
    pub ready: Ghost<Set<TxKey>>,
}

pub open spec fn rank(tx: PooledTx, base_fee: u64) -> Rank {
    (tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee), (u64::MAX - tx.id) as u64)
}

pub open spec fn size_of(
    txs: Map<TxKey, PooledTx>,
) -> spec_fn(TxKey) -> nat {
    |key: TxKey| txs[key].tx.size as nat
}

#[inline]
pub fn rank_of(id: u64, max_fee: u128, max_priority_fee: u128, base_fee: u64) -> (rank: Rank)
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

pub open spec fn is_ranked<T: PoolTx>(
    txs: Map<TxKey, PooledTx>,
    ranked: Ranked<T>,
) -> bool {
    &&& txs.contains_key(ranked.stored@.tx.key)
    &&& txs[ranked.stored@.tx.key] == ranked.stored@
}

spec fn are_entries<T: PoolTx>(order: Map<Rank, Ranked<T>>, entries: Seq<(&Rank, &Ranked<T>)>) -> bool {
    forall|i: int| 0 <= i < entries.len() ==> #[trigger] order.contains_key(*entries[i].0) && order[*entries[i].0] == *entries[i].1
}

/// The map has exactly these transactions, each at its rank.
pub open spec fn is_order_of<T: PoolTx>(
    order: BTreeMap<Rank, Ranked<T>>,
    txs: Map<TxKey, PooledTx>,
    ready: Set<TxKey>,
    base_fee: u64,
) -> bool {
    &&& btree_map_inv(&order)
    &&& forall|key: TxKey| #[trigger] txs.contains_key(key) ==> {
        let rank = rank(txs[key], base_fee);
        order@.contains_key(rank) && order@[rank].stored@.tx.key == key
    }
    &&& forall|r: Rank| #[trigger] order@.contains_key(r) ==> is_entry(order@[r], txs, ready, r, base_fee)
    &&& order@.len() == txs.len()
}

pub open spec fn is_entry<T: PoolTx>(
    ranked: Ranked<T>,
    txs: Map<TxKey, PooledTx>,
    ready: Set<TxKey>,
    r: Rank,
    base_fee: u64,
) -> bool {
    &&& is_ranked(txs, ranked)
    &&& r == rank(ranked.stored@, base_fee)
    &&& ranked.ready == ready.contains(ranked.stored@.tx.key)
}

pub open spec fn listed_in<T: PoolTx>(order: Map<Rank, Ranked<T>>) -> Map<Rank, Listed> {
    order.map_values(|ranked: Ranked<T>| ranked.stored@.tx.authorities)
}

pub open spec fn named_by(
    txs: Map<TxKey, PooledTx>,
    authority: Address,
) -> Set<TxKey> {
    txs.dom().filter(|key: TxKey| txs[key].tx.names(authority))
}

/// It is one of these keys, and the transactions with the others rank higher.
pub open spec fn is_lowest_of(
    lowest: PooledTx,
    txs: Map<TxKey, PooledTx>,
    keys: Set<TxKey>,
    base_fee: u64,
) -> bool {
    &&& keys.contains(lowest.tx.key) && txs[lowest.tx.key] == lowest
    &&& forall|other: TxKey| #[trigger] keys.contains(other) && other != lowest.tx.key ==> lowest.ranks_below(txs[other], base_fee)
}

impl<T: PoolTx> View for Subpool<T> {
    type V = Map<TxKey, PooledTx>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<T: PoolTx> Subpool<T> {
    pub closed spec fn ready(self) -> Set<TxKey> {
        self.ready@
    }
}

impl<T: PoolTx> Subpool<T> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& self.is_ordered(base_fee)
        &&& self.authorities.wf()
        &&& self.authorities@ == listed_in(self.order@)
    }

    /// All but the index of the authorities.
    spec fn is_ordered(self, base_fee: u64) -> bool {
        &&& is_order_of(self.order, self@, self.ready(), base_fee)
        &&& self.size == sum(self@.dom(), size_of(self@))
        &&& forall|key: TxKey| #[trigger] self.ready().contains(key) ==> self@.contains_key(key)
    }

    pub proof fn lemma_order(self, base_fee: u64)
        requires
            self.wf(base_fee),
        ensures
            is_order_of(self.order, self@, self.ready(), base_fee),
            forall|key: TxKey| #[trigger] self.ready().contains(key) ==> self@.contains_key(key),
    {
    }

    pub fn new() -> (subpool: Self)
        requires
            keys_are_lawful(),
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey, PooledTx>::empty(),
            subpool.ready() == Set::<TxKey>::empty(),
    {
        let subpool = Subpool {
            order: BTreeMap::new(),
            authorities: AuthorityIndex::new(),
            size: 0,
            txs: Ghost(Map::empty()),
            ready: Ghost(Set::empty()),
        };
        assert(listed_in(subpool.order@) =~= Map::empty());
        subpool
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

    /// Its transactions, lowest first. References, since cloning each while walking the tree would
    /// make every cache miss wait for the one before.
    pub fn list(&self, Ghost(base_fee): Ghost<u64>) -> (txs: Vec<&Stored<T>>)
        requires
            self.wf(base_fee),
        ensures
            txs@.map_values(|tx: &Stored<T>| tx@.tx.key).no_duplicates(),
            txs@.map_values(|tx: &Stored<T>| tx@.tx.key).to_set() == self@.dom(),
            forall|i: int| 0 <= i < txs.len() ==> self@.contains_key((#[trigger] txs@[i])@.tx.key) && self@[txs@[i]@.tx.key]
                == txs@[i]@,
            forall|i: int, j: int| 0 <= i < j < txs.len() ==> ((#[trigger] txs@[i])@).ranks_below((#[trigger] txs@[j])@, base_fee),
    {
        let mut txs: Vec<&Stored<T>> = Vec::with_capacity(self.order.len());
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost ranks = entries.map_values(|kv: (&Rank, &Ranked<T>)| *kv.0);
        loop
            invariant
                self.wf(base_fee),
                iter.obeys_prophetic_iter_laws(),
                ranks == entries.map_values(|kv: (&Rank, &Ranked<T>)| *kv.0),
                forall|i: int, j: int| 0 <= i < j < ranks.len() ==> #[trigger] ranks[i].cmp_spec(&#[trigger] ranks[j]) is Less,
                txs.len() <= entries.len(),
                iter.remaining() =~= entries.skip(txs.len() as int),
                entries.no_duplicates(),
                forall|i: int| 0 <= i < entries.len() ==> #[trigger] self.order@.contains_key(*entries[i].0)
                    && self.order@[*entries[i].0] == *entries[i].1,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> entries.contains(
                    (&r, &self.order@[r]),
                ),
                forall|i: int| 0 <= i < txs.len() ==> (#[trigger] txs@[i])@ == entries[i].1.stored@,
            ensures
                txs.len() == entries.len(),
            decreases entries.len() - txs.len(),
        {
            match iter.next() {
                Some((_, ranked)) => txs.push(&ranked.stored),
                None => {
                    break ;
                },
            }
        }
        proof {
            let keys = txs@.map_values(|tx: &Stored<T>| tx@.tx.key);
            assert forall|i: int| 0 <= i < txs.len() implies self.order@.contains_key(*entries[i].0) && #[trigger] keys[i]
                == entries[i].1.stored@.tx.key && txs@[i]@ == entries[i].1.stored@ by {}
            assert forall|i: int, j: int| 0 <= i < keys.len() && 0 <= j < keys.len() && i != j implies keys[i] != keys[j] by {
                if keys[i] == keys[j] {
                    assert(entries[i] == entries[j]);
                }
            }
            assert forall|key: TxKey| #[trigger] self@.contains_key(key) implies keys.contains(key) by {
                let r = rank(self@[key], base_fee);
                let i = entries.index_of((&r, &self.order@[r]));
                assert(keys[i] == key);
            }
            assert(keys.to_set() =~= self@.dom());
            assert forall|i: int| 0 <= i < txs.len() implies self@.contains_key((#[trigger] txs@[i])@.tx.key) && self@[txs@[i]@.tx.key]
                == txs@[i]@ by {
                assert(keys[i] == entries[i].1.stored@.tx.key);
            }
            assert forall|i: int, j: int| 0 <= i < j < txs.len() implies ((#[trigger] txs@[i])@).ranks_below((#[trigger] txs@[j])@, base_fee) by {
                assert(ranks[i].cmp_spec(&ranks[j]) is Less);
                assert(self.order@.contains_key(*entries[i].0) && self.order@.contains_key(*entries[j].0));
                assert(ranks[i] == rank(txs@[i]@, base_fee) && ranks[j] == rank(txs@[j]@, base_fee));
            }
        }
        txs
    }

    /// Returns the most transactions that any of its authorities now has here.
    pub fn insert(&mut self, stored: &Stored<T>, ready: bool, base_fee: u64) -> (most: usize)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(stored@.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != stored.id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(stored@.tx.key, stored@),
            final(self).ready() == if ready {
                old(self).ready().insert(stored@.tx.key)
            } else {
                old(self).ready()
            },
            forall|a: Address| #[trigger] stored@.tx.names(a) ==> named_by(final(self)@, a).len() <= most,
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee(), tx.max_priority_fee(), base_fee);
        let ranked = Ranked {
            stored: stored.share(),
            ready,
        };
        self.put(rank, ranked, tx.size(), Ghost(base_fee))
    }

    fn put(&mut self, rank: Rank, ranked: Ranked<T>, size: u64, Ghost(base_fee): Ghost<u64>) -> (most: usize)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(ranked.stored@.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != ranked.stored.id,
            rank == self::rank(ranked.stored@, base_fee),
            size == ranked.stored@.tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(ranked.stored@.tx.key, ranked.stored@),
            final(self).ready() == if ranked.ready {
                old(self).ready().insert(ranked.stored@.tx.key)
            } else {
                old(self).ready()
            },
            forall|a: Address| #[trigger] ranked.stored@.tx.names(a) ==> named_by(final(self)@, a).len() <= most,
    {
        let ghost authorities = ranked.stored@.tx.authorities@;
        let ghost order = self.order@;
        proof {
            self.lemma_unused(ranked, base_fee);
        }
        let most = self.authorities.insert(rank, ranked.stored.tx.authorities());
        self.link(rank, ranked, size, Ghost(base_fee));
        assert(listed_in(self.order@) =~= listed_in(order).insert(rank, ranked.stored@.tx.authorities));
        proof {
            assert forall|a: Address| authorities.contains(Some(a)) implies #[trigger] named_by(self@, a).len() <= most by {
                self.lemma_named(a, base_fee);
            }
        }
        most
    }

    proof fn lemma_unused(self, ranked: Ranked<T>, base_fee: u64)
        requires
            self.is_ordered(base_fee),
            forall|other: TxKey| #[trigger] self@.contains_key(other) ==> self@[other].id != ranked.stored.id,
        ensures
            !self.order@.contains_key(rank(ranked.stored@, base_fee)),
    {
    }

    /// Puts it in the order, but leaves the index of the authorities.
    fn link(&mut self, rank: Rank, ranked: Ranked<T>, size: u64, Ghost(base_fee): Ghost<u64>)
        requires
            old(self).is_ordered(base_fee),
            !old(self)@.contains_key(ranked.stored@.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != ranked.stored.id,
            rank == self::rank(ranked.stored@, base_fee),
            size == ranked.stored@.tx.size,
        ensures
            final(self).is_ordered(base_fee),
            final(self).authorities == old(self).authorities,
            !old(self).order@.contains_key(rank),
            final(self).order@ == old(self).order@.insert(rank, ranked),
            final(self)@ == old(self)@.insert(ranked.stored@.tx.key, ranked.stored@),
            final(self).ready() == if ranked.ready {
                old(self).ready().insert(ranked.stored@.tx.key)
            } else {
                old(self).ready()
            },
    {
        let ghost key = ranked.stored@.tx.key;
        let ghost txs = self@.insert(key, ranked.pooled());
        let ghost ready = if ranked.ready { self.ready@.insert(key) } else { self.ready@ };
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
        self.order.insert(rank, ranked);
        self.size = self.size + size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(ready);
    }

    pub fn remove(&mut self, stored: &Stored<T>, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored@.tx.key),
            old(self)@[stored@.tx.key] == stored@,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(stored@.tx.key),
            final(self).ready() == old(self).ready().remove(stored@.tx.key),
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee(), tx.max_priority_fee(), base_fee);
        self.pull(rank, tx.size(), Ghost(stored@.tx.key), Ghost(base_fee));
    }

    fn pull(
        &mut self,
        rank: Rank,
        size: u64,
        Ghost(key): Ghost<TxKey>,
        Ghost(base_fee): Ghost<u64>,
    ) -> (ranked: Ranked<T>)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(key),
            rank == self::rank(old(self)@[key], base_fee),
            size == old(self)@[key].tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(key),
            final(self).ready() == old(self).ready().remove(key),
            ranked.stored@.tx.key == key,
            is_ranked(old(self)@, ranked),
    {
        let ghost order = self.order@;
        let ranked = self.unlink(rank, size, Ghost(key), Ghost(base_fee));
        self.authorities.remove(rank, ranked.stored.tx.authorities());
        assert(listed_in(self.order@) =~= listed_in(order).remove(rank));
        ranked
    }

    /// Evictions take the lowest one, which needs no search.
    #[inline]
    fn take_ranked(&mut self, rank: Rank) -> (ranked: Ranked<T>)
        requires
            btree_map_inv(&old(self).order),
            old(self).order@.contains_key(rank),
        ensures
            btree_map_inv(&final(self).order),
            final(self).order@ == old(self).order@.remove(rank),
            ranked == old(self).order@[rank],
            final(self).authorities == old(self).authorities,
            final(self).size == old(self).size,
            final(self).txs == old(self).txs,
            final(self).ready == old(self).ready,
    {
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let is_first = match iter.next() {
            Some((first, _)) => first.0 == rank.0 && first.1 == rank.1,
            None => false,
        };
        if is_first {
            let ghost order = self.order@;
            let ghost ranks = entries.map_values(|kv: (&Rank, &Ranked<T>)| *kv.0);
            let popped = pop_first(&mut self.order);
            proof {
                assert(*entries[0].0 == rank);
                assert(order.contains_key(*entries[0].0));
                let first = (popped->0).0;
                if first != rank {
                    assert(entries.contains((&first, &order[first])));
                    let i = entries.index_of((&first, &order[first]));
                    assert(ranks[0].cmp_spec(&ranks[i]) is Less);
                    assert(first.cmp_spec(&rank) is Less);
                }
            }
            popped.unwrap().1
        } else {
            self.order.remove(&rank).unwrap()
        }
    }

    /// Takes it out of the order, but leaves the index of the authorities.
    fn unlink(
        &mut self,
        rank: Rank,
        size: u64,
        Ghost(key): Ghost<TxKey>,
        Ghost(base_fee): Ghost<u64>,
    ) -> (ranked: Ranked<T>)
        requires
            old(self).is_ordered(base_fee),
            old(self)@.contains_key(key),
            rank == self::rank(old(self)@[key], base_fee),
            size == old(self)@[key].tx.size,
        ensures
            final(self).is_ordered(base_fee),
            final(self).authorities == old(self).authorities,
            old(self).order@.contains_key(rank),
            old(self).order@[rank] == ranked,
            final(self).order@ == old(self).order@.remove(rank),
            final(self)@ == old(self)@.remove(key),
            final(self).ready() == old(self).ready().remove(key),
            ranked.stored@.tx.key == key,
            is_ranked(old(self)@, ranked),
    {
        let ghost txs = self@.remove(key);
        proof {
            lemma_sum_remove(self@.dom(), size_of(self@), key);
            lemma_sum_same(txs.dom(), size_of(self@), size_of(txs));
            assert(txs.dom() =~= self@.dom().remove(key));
        }
        let ranked = self.take_ranked(rank);
        self.size = self.size - size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(self.ready@.remove(key));
        ranked
    }

    /// Notes whether the transaction can execute right away.
    pub fn mark(&mut self, stored: &Stored<T>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored@.tx.key),
            old(self)@[stored@.tx.key] == stored@,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
            final(self).ready() == if ready {
                old(self).ready().insert(stored@.tx.key)
            } else {
                old(self).ready().remove(stored@.tx.key)
            },
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee(), tx.max_priority_fee(), base_fee);
        let ghost order = self.order@;
        if let Some(ranked) = self.order.get_mut(&rank) {
            ranked.ready = ready;
        }
        assert(listed_in(self.order@) =~= listed_in(order));
        self.ready = Ghost(
            if ready {
                self.ready@.insert(stored@.tx.key)
            } else {
                self.ready@.remove(stored@.tx.key)
            },
        );
    }

    /// The same transactions, ranked at another base fee.
    pub fn at(&self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64) -> (order: BTreeMap<Rank, Ranked<T>>)
        requires
            self.wf(old_base_fee),
            forall|a: TxKey, b: TxKey| #[trigger] self@.contains_key(a) && #[trigger]
                self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
        ensures
            is_order_of(order, self@, self.ready(), base_fee),
    {
        // Loads all transactions before it builds the tree, so that the loads don't wait for each other.
        let mut all: Vec<(Rank, Ranked<T>)> = Vec::with_capacity(self.order.len());
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        loop
            invariant
                iter.obeys_prophetic_iter_laws(),
                all.len() <= entries.len(),
                iter.remaining() =~= entries.skip(all.len() as int),
                forall|i: int| 0 <= i < all.len() ==> (#[trigger] all@[i]).1 == *entries[i].1 && all@[i].0 == rank(
                    entries[i].1.stored@,
                    base_fee,
                ),
            ensures
                all.len() == entries.len(),
            decreases entries.len() - all.len(),
        {
            let Some((_, ranked)) = iter.next() else {
                break ;
            };
            let tx = &ranked.stored.tx;
            let rank = rank_of(ranked.stored.id, tx.max_fee(), tx.max_priority_fee(), base_fee);
            all.push((rank, Ranked { stored: ranked.stored.share(), ready: ranked.ready }));
        }
        let mut order: BTreeMap<Rank, Ranked<T>> = BTreeMap::new();
        let mut iter = all.into_iter();
        let ghost items = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                self.wf(old_base_fee),
                forall|a: TxKey, b: TxKey| #[trigger] self@.contains_key(a) && #[trigger]
                    self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
                iter.obeys_prophetic_iter_laws(),
                0 <= done <= entries.len(),
                iter.remaining() =~= items.skip(done),
                items.len() == entries.len(),
                forall|i: int| 0 <= i < items.len() ==> (#[trigger] items[i]).1 == *entries[i].1 && items[i].0 == rank(
                    entries[i].1.stored@,
                    base_fee,
                ),
                entries.len() == self.order@.len(),
                entries.no_duplicates(),
                are_entries(self.order@, entries),
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> entries.contains(
                    (&r, &self.order@[r]),
                ),
                btree_map_inv(&order),
                order@.len() == done,
                forall|i: int| 0 <= i < done ==> {
                    let rank = rank(self@[(#[trigger] entries[i]).1.stored@.tx.key], base_fee);
                    order@.contains_key(rank) && order@[rank] == *entries[i].1
                },
                forall|r: Rank| #[trigger] order@.contains_key(r) ==> exists|i: int| 0 <= i < done
                    && #[trigger] rank(self@[entries[i].1.stored@.tx.key], base_fee) == r,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            match iter.next() {
                Some((new_rank, ranked)) => {
                    proof {
                        assert(items[done] == (new_rank, ranked));
                        assert(self.order@.contains_key(*entries[done].0));
                        assert(new_rank == rank(self@[ranked.stored@.tx.key], base_fee));
                        assert(!order@.contains_key(new_rank)) by {
                            if order@.contains_key(new_rank) {
                                let i = choose|i: int| 0 <= i < done && #[trigger] rank(
                                    self@[entries[i].1.stored@.tx.key],
                                    base_fee,
                                ) == new_rank;
                                assert(self.order@.contains_key(*entries[i].0));
                                assert(self@[entries[i].1.stored@.tx.key].id == self@[ranked.stored@.tx.key].id);
                                assert(entries[i] == entries[done]);
                            }
                        }
                    }
                    let ghost before = order@;
                    order.insert(new_rank, ranked);
                    proof {
                        done = done + 1;
                        assert forall|r: Rank| #[trigger] order@.contains_key(r) implies exists|i: int| 0 <= i
                            < done && #[trigger] rank(self@[entries[i].1.stored@.tx.key], base_fee) == r by {
                            if before.contains_key(r) {
                                let i = choose|i: int| 0 <= i < done - 1 && #[trigger] rank(
                                    self@[entries[i].1.stored@.tx.key],
                                    base_fee,
                                ) == r;
                                assert(rank(self@[entries[i].1.stored@.tx.key], base_fee) == r);
                            } else {
                                assert(rank(self@[entries[done - 1].1.stored@.tx.key], base_fee) == r);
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
            assert forall|key: TxKey| #[trigger] self@.contains_key(key) implies {
                let rank = rank(self@[key], base_fee);
                order@.contains_key(rank) && order@[rank].stored@.tx.key == key
            } by {
                let r = rank(self@[key], old_base_fee);
                assert(self.order@.contains_key(r));
                let i = entries.index_of((&r, &self.order@[r]));
                assert(entries[i].1.stored@.tx.key == key);
            }
            assert forall|r: Rank| #[trigger] order@.contains_key(r) implies {
                let ranked = order@[r];
                &&& is_ranked(self@, ranked)
                &&& r == rank(ranked.stored@, base_fee)
                &&& ranked.ready == self.ready().contains(ranked.stored@.tx.key)
            } by {
                let i = choose|i: int| 0 <= i < done && #[trigger] rank(self@[entries[i].1.stored@.tx.key], base_fee) == r;
                assert(self.order@.contains_key(*entries[i].0));
            }
        }
        order
    }

    pub fn set_base_fee(&mut self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64)
        requires
            old(self).wf(old_base_fee),
            forall|a: TxKey, b: TxKey| #[trigger] old(self)@.contains_key(a) && #[trigger]
                old(self)@.contains_key(b) && old(self)@[a].id == old(self)@[b].id ==> a == b,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
            final(self).ready() == old(self).ready(),
    {
        self.order = self.at(Ghost(old_base_fee), base_fee);
        self.authorities.clear();
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        let ghost listed = listed_in(self.order@);
        loop
            invariant
                self.authorities.wf(),
                iter.obeys_prophetic_iter_laws(),
                0 <= done <= entries.len(),
                iter.remaining() =~= entries.skip(done),
                entries.no_duplicates(),
                listed == listed_in(self.order@),
                forall|i: int| 0 <= i < entries.len() ==> #[trigger] self.order@.contains_key(*entries[i].0)
                    && self.order@[*entries[i].0] == *entries[i].1,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> entries.contains(
                    (&r, &self.order@[r]),
                ),
                forall|i: int| 0 <= i < done ==> self.authorities@.contains_key(*(#[trigger] entries[i]).0),
                forall|r: Rank| #[trigger] self.authorities@.contains_key(r) ==> listed.contains_key(r) && self.authorities@[r]
                    == listed[r] && exists|i: int| 0 <= i < done && *(#[trigger] entries[i]).0 == r,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            let Some((rank, ranked)) = iter.next() else {
                break ;
            };
            let ghost before = self.authorities@;
            proof {
                assert(entries[done] == (rank, ranked));
                assert(self.order@.contains_key(*entries[done].0));
                if before.contains_key(*rank) {
                    let i = choose|i: int| 0 <= i < done && *(#[trigger] entries[i]).0 == *rank;
                    assert(self.order@.contains_key(*entries[i].0));
                    assert(entries[i] == entries[done]);
                }
            }
            self.authorities.insert(*rank, ranked.stored.tx.authorities());
            proof {
                done = done + 1;
                assert(*entries[done - 1].0 == *rank);
                assert forall|r: Rank| #[trigger] self.authorities@.contains_key(r) implies exists|i: int| 0 <= i < done
                    && *(#[trigger] entries[i]).0 == r by {
                    if r != *rank {
                        assert(before.contains_key(r));
                        let i = choose|i: int| 0 <= i < done - 1 && *(#[trigger] entries[i]).0 == r;
                        assert(*entries[i].0 == r);
                    }
                }
            }
        }
        proof {
            assert forall|r: Rank| #[trigger] listed.contains_key(r) implies self.authorities@.contains_key(r) by {
                let i = entries.index_of((&r, &self.order@[r]));
                assert(*entries[i].0 == r);
            }
            assert(self.authorities@ =~= listed);
        }
    }

    /// The transaction that ranks below all others.
    pub fn lowest(&self, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<&Stored<T>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(lowest) => is_lowest_of(lowest@, self@, self@.dom(), base_fee),
                None => self@.dom().len() == 0,
            },
    {
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        match iter.next() {
            Some((lowest, ranked)) => {
                proof {
                    let ranks = entries.map_values(|kv: (&Rank, &Ranked<T>)| *kv.0);
                    assert(entries[0] == (lowest, ranked));
                    assert(self.order@.contains_key(*entries[0].0));
                    assert forall|other: TxKey| #[trigger] self@.contains_key(other) && other
                        != ranked.stored@.tx.key implies self@[ranked.stored@.tx.key].ranks_below(self@[other], base_fee) by {
                        let r = rank(self@[other], base_fee);
                        assert(entries.contains((&r, &self.order@[r])));
                        let i = entries.index_of((&r, &self.order@[r]));
                        assert(ranks[0].cmp_spec(&ranks[i]) is Less);
                    }
                }
                Some(&ranked.stored)
            },
            None => None,
        }
    }

    /// How many of its transactions name the authority.
    pub fn count(&self, authority: &Address, Ghost(base_fee): Ghost<u64>) -> (count: usize)
        requires
            self.wf(base_fee),
        ensures
            count == named_by(self@, *authority).len(),
    {
        proof {
            self.lemma_named(*authority, base_fee);
        }
        self.authorities.count(authority)
    }

    /// Of those that name the authority, the one that ranks below all others.
    pub fn lowest_of(&self, authority: &Address, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<&Stored<T>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(lowest) => is_lowest_of(lowest@, self@, named_by(self@, *authority), base_fee),
                None => named_by(self@, *authority).len() == 0,
            },
    {
        proof {
            self.lemma_named(*authority, base_fee);
        }
        let rank = self.authorities.lowest(authority)?;
        let ghost ranks = ranks_of(self.authorities@, *authority);
        assert(ranks.contains(rank));
        let lowest = &self.order.get(&rank).unwrap().stored;
        proof {
            assert forall|other: TxKey| #[trigger] named_by(self@, *authority).contains(other) && other
                != lowest@.tx.key implies lowest@.ranks_below(self@[other], base_fee) by {
                let r = self::rank(self@[other], base_fee);
                assert(ranks.contains(r));
                assert(rank.cmp_spec(&r) is Less);
            }
        }
        Some(lowest)
    }

    /// Each transaction naming the authority has one rank there.
    proof fn lemma_named(self, authority: Address, base_fee: u64)
        requires
            self.wf(base_fee),
        ensures
            ranks_of(self.authorities@, authority).len() == named_by(self@, authority).len(),
            forall|key: TxKey| #[trigger] named_by(self@, authority).contains(key) ==> ranks_of(
                self.authorities@,
                authority,
            ).contains(rank(self@[key], base_fee)),
            forall|r: Rank| #[trigger] ranks_of(self.authorities@, authority).contains(r) ==> named_by(self@, authority).contains(
                self.order@[r].stored@.tx.key,
            ),
    {
        let ranks = ranks_of(self.authorities@, authority);
        let keys = named_by(self@, authority);
        let key_at = |r: Rank| self.order@[r].stored@.tx.key;
        assert forall|r: Rank| #[trigger] self.order@.contains_key(r) implies self.order@[r].stored@.tx.names(authority)
            == listed_in(self.order@)[r]@.contains(Some(authority)) by {}
        assert forall|r: Rank| #[trigger] ranks.contains(r) implies keys.contains(key_at(r)) && rank(
            self@[key_at(r)],
            base_fee,
        ) == r by {
            assert(self.order@.contains_key(r));
        }
        assert forall|key: TxKey| #[trigger] keys.contains(key) implies ranks.contains(rank(self@[key], base_fee)) && key_at(
            rank(self@[key], base_fee),
        ) == key by {
            assert(self@.contains_key(key));
            assert(self.order@.contains_key(rank(self@[key], base_fee)));
        }
        assert(ranks.map(key_at) =~= keys) by {
            assert forall|key: TxKey| #[trigger] keys.contains(key) implies ranks.map(key_at).contains(key) by {
                let r = rank(self@[key], base_fee);
                assert(ranks.contains(r) && key_at(r) == key);
            }
        }
        assert(ranks.injective_on(key_at)) by {
            assert forall|a: Rank, b: Rank| ranks.contains(a) && ranks.contains(b) && #[trigger] key_at(a)
                == #[trigger] key_at(b) implies a == b by {}
        }
        vstd::set_lib::lemma_map_size(ranks, keys, key_at);
    }
}

/// These transactions of the lane include this one.
pub open spec fn is_listed_in<T: PoolTx>(
    key: TxKey,
    lane: NonceId,
    txs: Seq<LaneTx<T>>,
    start: int,
    end: int,
) -> bool {
    key matches TxKey::Lane(l, n) && l == lane && exists|i: int| start <= i < end && (#[trigger] txs[i]).nonce == n
}

/// No two transactions in the maps have the same key or id.
#[verifier::opaque]
pub open spec fn ids_distinct(
    from: Map<TxKey, PooledTx>,
    to: Map<TxKey, PooledTx>,
) -> bool {
    &&& forall|a: TxKey, b: TxKey| #[trigger] from.contains_key(a) && #[trigger] to.contains_key(b) ==> a != b
        && from[a].id != to[b].id
    &&& forall|a: TxKey, b: TxKey| #[trigger] from.contains_key(a) && #[trigger] from.contains_key(b)
        && from[a].id == from[b].id ==> a == b
}

#[verifier::opaque]
pub open spec fn is_shifted<T: PoolTx>(
    from: Map<TxKey, PooledTx>,
    from_after: Map<TxKey, PooledTx>,
    to: Map<TxKey, PooledTx>,
    to_after: Map<TxKey, PooledTx>,
    lane: NonceId,
    txs: Seq<LaneTx<T>>,
    start: int,
    end: int,
) -> bool {
    &&& forall|key: TxKey| #[trigger] from_after.contains_key(key) <==> from.contains_key(key) && !is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey| #[trigger] from_after.contains_key(key) ==> from_after[key] == from[key]
    &&& forall|key: TxKey| #[trigger] to_after.contains_key(key) <==> to.contains_key(key) || is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey| #[trigger] to_after.contains_key(key) ==> to_after[key] == if to.contains_key(key) {
        to[key]
    } else {
        from[key]
    }
}

/// Moves the ranks of the lane's transactions from start on.
fn move_authorities<T: PoolTx>(
    from: &mut AuthorityIndex,
    to: &mut AuthorityIndex,
    txs: &Vec<LaneTx<T>>,
    start: usize,
    ranks: &Vec<Rank>,
)
    requires
        old(from).wf(),
        old(to).wf(),
        start + ranks.len() <= txs.len(),
        ranks@.no_duplicates(),
        forall|j: int| 0 <= j < ranks.len() ==> {
            &&& old(from)@.contains_key(#[trigger] ranks@[j])
            &&& old(from)@[ranks@[j]] == txs@[start + j].stored@.tx.authorities
            &&& !old(to)@.contains_key(ranks@[j])
        },
    ensures
        final(from).wf(),
        final(to).wf(),
        final(from)@ == old(from)@.remove_keys(ranks@.to_set()),
        final(to)@ == old(to)@.union_prefer_right(old(from)@.restrict(ranks@.to_set())),
{
    let mut i = 0;
    proof {
        assert(ranks@.take(0).to_set() =~= Set::empty());
        assert(from@.remove_keys(Set::empty()) =~= from@);
        assert(to@.union_prefer_right(from@.restrict(Set::empty())) =~= to@);
    }
    while i < ranks.len()
        invariant
            i <= ranks.len(),
            from.wf(),
            to.wf(),
            start + ranks.len() <= txs.len(),
            ranks@.no_duplicates(),
            forall|j: int| 0 <= j < ranks.len() ==> {
                &&& old(from)@.contains_key(#[trigger] ranks@[j])
                &&& old(from)@[ranks@[j]] == txs@[start + j].stored@.tx.authorities
                &&& !old(to)@.contains_key(ranks@[j])
            },
            from@ == old(from)@.remove_keys(ranks@.take(i as int).to_set()),
            to@ == old(to)@.union_prefer_right(old(from)@.restrict(ranks@.take(i as int).to_set())),
        decreases ranks.len() - i,
    {
        proof {
            from.lemma_lawful();
        }
        let authorities = txs[start + i].stored.tx.authorities();
        let mut end = i + 1;
        while end < ranks.len() && is_same(txs[start + end].stored.tx.authorities(), authorities)
            invariant
                keys_are_lawful(),
                i < end <= ranks.len(),
                start + ranks.len() <= txs.len(),
                *authorities == txs@[start + i].stored@.tx.authorities,
                forall|j: int| i <= j < end ==> #[trigger] txs@[start + j].stored@.tx.authorities == *authorities,
            decreases ranks.len() - end,
        {
            end = end + 1;
        }
        let ghost done = ranks@.take(i as int);
        let ghost run = ranks@.subrange(i as int, end as int);
        proof {
            assert forall|j: int| i <= j < end implies !done.contains(#[trigger] ranks@[j]) by {
                if done.contains(ranks@[j]) {
                    let k = done.index_of(ranks@[j]);
                    assert(ranks@[k] == ranks@[j]);
                }
            }
            assert forall|j: int| i <= j < end implies from@.contains_key(#[trigger] ranks@[j]) && from@[ranks@[j]]
                == *authorities && !to@.contains_key(ranks@[j]) by {
                assert(txs@[start + j].stored@.tx.authorities == *authorities);
            }
        }
        let ghost from_mid = from@;
        let ghost to_mid = to@;
        from.move_to(to, ranks, i, end, authorities);
        proof {
            let now = ranks@.take(end as int);
            assert(now =~= done + run);
            assert forall|r: Rank| #[trigger] now.contains(r) <==> done.contains(r) || run.contains(r) by {
                if done.contains(r) {
                    assert(now[done.index_of(r)] == r);
                }
                if run.contains(r) {
                    assert(now[i + run.index_of(r)] == r);
                }
            }
            assert(now.to_set() =~= done.to_set().union(run.to_set()));
            assert forall|r: Rank| #[trigger] run.contains(r) implies !done.contains(r) by {
                assert(ranks@[i + run.index_of(r)] == r);
            }
            assert(from@ =~= old(from)@.remove_keys(now.to_set()));
            assert(to@ =~= old(to)@.union_prefer_right(old(from)@.restrict(now.to_set())));
        }
        i = end;
    }
    assert(ranks@.take(ranks.len() as int) =~= ranks@);
}

/// Moves the lane's transactions from start up to end between the subpools.
pub fn shift<T: PoolTx>(
    from: &mut Subpool<T>,
    to: &mut Subpool<T>,
    lane: NonceId,
    txs: &Vec<LaneTx<T>>,
    start: usize,
    end: usize,
    next: u64,
    base_fee: u64,
)
    requires
        old(from).wf(base_fee),
        old(to).wf(base_fee),
        is_sorted(txs@),
        end <= txs.len(),
        forall|i: int| start <= i < end ==> {
            let key = TxKey::Lane(lane, (#[trigger] txs@[i]).nonce);
            txs@[i].stored@.tx.key == key && old(from)@.contains_key(key) && old(from)@[key] == txs@[i].stored@
        },
        ids_distinct(old(from)@, old(to)@),
    ensures
        final(from).wf(base_fee),
        final(to).wf(base_fee),
        is_shifted(old(from)@, final(from)@, old(to)@, final(to)@, lane, txs@, start as int, end as int),
        forall|key: TxKey| #[trigger] final(from).ready().contains(key) <==> old(from).ready().contains(key)
            && !is_listed_in(key, lane, txs@, start as int, end as int),
        forall|key: TxKey| #[trigger] final(to).ready().contains(key) <==> old(to).ready().contains(key)
            || is_listed_in(key, lane, txs@, start as int, end as int) && key->Lane_1 == next,
{
    proof {
        reveal(ids_distinct);
        reveal(is_shifted);
    }
    if end <= start {
        return ;
    }
    let mut ranks: Vec<Rank> = Vec::with_capacity(end - start);
    let mut i = start;
    proof {
        assert(ranks@.to_set() =~= Set::empty());
        assert(listed_in(from.order@).remove_keys(Set::empty()) =~= listed_in(from.order@));
        assert(listed_in(to.order@).union_prefer_right(listed_in(from.order@).restrict(Set::empty())) =~= listed_in(to.order@));
    }
    while i < end
        invariant
            start <= i,
            i <= end,
            end <= txs.len(),
            is_sorted(txs@),
            from.is_ordered(base_fee),
            to.is_ordered(base_fee),
            from.authorities == old(from).authorities,
            to.authorities == old(to).authorities,
            old(from).is_ordered(base_fee),
            old(to).is_ordered(base_fee),
            ranks.len() == i - start,
            ranks@.no_duplicates(),
            forall|j: int| 0 <= j < ranks.len() ==> {
                &&& old(from).order@.contains_key(#[trigger] ranks@[j])
                &&& listed_in(old(from).order@)[ranks@[j]] == txs@[start + j].stored@.tx.authorities
                &&& !old(to).order@.contains_key(ranks@[j])
            },
            listed_in(from.order@) == listed_in(old(from).order@).remove_keys(ranks@.to_set()),
            listed_in(to.order@) == listed_in(old(to).order@).union_prefer_right(
                listed_in(old(from).order@).restrict(ranks@.to_set()),
            ),
            forall|i: int| start <= i < end ==> {
                let key = TxKey::Lane(lane, (#[trigger] txs@[i]).nonce);
                txs@[i].stored@.tx.key == key && old(from)@.contains_key(key) && old(from)@[key] == txs@[i].stored@
            },
            forall|a: TxKey, b: TxKey| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(to)@.contains_key(b) ==> a != b && old(from)@[a].id != old(to)@[b].id,
            forall|a: TxKey, b: TxKey| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(from)@.contains_key(b) && old(from)@[a].id == old(from)@[b].id ==> a == b,
            forall|key: TxKey| #[trigger] from@.contains_key(key) <==> old(from)@.contains_key(key)
                && !is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey| #[trigger] from@.contains_key(key) ==> from@[key] == old(from)@[key],
            forall|key: TxKey| #[trigger] to@.contains_key(key) <==> old(to)@.contains_key(key)
                || is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey| #[trigger] to@.contains_key(key) ==> to@[key] == if old(to)@.contains_key(key) {
                old(to)@[key]
            } else {
                old(from)@[key]
            },
            forall|key: TxKey| #[trigger] from.ready().contains(key) <==> old(from).ready().contains(key)
                && !is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey| #[trigger] to.ready().contains(key) <==> old(to).ready().contains(key)
                || is_listed_in(key, lane, txs@, start as int, i as int) && key->Lane_1 == next,
        decreases end - i,
    {
        let entry = &txs[i];
        let ghost key = TxKey::Lane(lane, entry.nonce);
        proof {
            assert(old(from)@.contains_key(TxKey::Lane(lane, txs@[i as int].nonce)));
            assert(!is_listed_in(key, lane, txs@, start as int, i as int));
            assert(from@.contains_key(key));
            assert forall|other: TxKey| #[trigger] to@.contains_key(other) implies to@[other].id != entry.stored.id by {
                if !old(to)@.contains_key(other) {
                    assert(old(from)@.contains_key(other));
                    assert(other != key);
                }
            }
            assert forall|other: TxKey| #[trigger] is_listed_in(other, lane, txs@, start as int, i + 1)
                <==> is_listed_in(other, lane, txs@, start as int, i as int) || other == key by {
                if other == key {
                    assert(txs@[i as int].nonce == entry.nonce);
                }
            }
        }
        let tx = &entry.stored.tx;
        let rank = rank_of(entry.stored.id, tx.max_fee(), tx.max_priority_fee(), base_fee);
        let ghost done = ranks@.to_set();
        let ghost from_listed = listed_in(from.order@);
        let ghost to_listed = listed_in(to.order@);
        let mut ranked = from.unlink(rank, tx.size(), Ghost(key), Ghost(base_fee));
        let ghost authorities = ranked.stored@.tx.authorities;
        ranked.ready = entry.nonce == next;
        to.link(rank, ranked, tx.size(), Ghost(base_fee));
        proof {
            let all = listed_in(old(from).order@);
            assert(from_listed.contains_key(rank));
            assert(!done.contains(rank) && all.contains_key(rank) && all[rank] == authorities);
            assert(!ranks@.contains(rank));
            assert(!to_listed.contains_key(rank));
            assert forall|r: Rank| #[trigger] ranks@.push(rank).contains(r) <==> ranks@.contains(r) || r == rank by {
                if ranks@.contains(r) {
                    assert(ranks@.push(rank)[ranks@.index_of(r)] == r);
                }
                assert(ranks@.push(rank)[ranks.len() as int] == rank);
            }
            assert(ranks@.push(rank).to_set() =~= done.insert(rank));
            assert(listed_in(from.order@) =~= from_listed.remove(rank));
            assert(from_listed.remove(rank) =~= all.remove_keys(done.insert(rank)));
            assert(listed_in(to.order@) =~= to_listed.insert(rank, authorities));
            assert(to_listed.insert(rank, authorities) =~= listed_in(old(to).order@).union_prefer_right(
                all.restrict(done.insert(rank)),
            ));
        }
        ranks.push(rank);
        i = i + 1;
    }
    move_authorities(&mut from.authorities, &mut to.authorities, txs, start, &ranks);
}

} // verus!

#[cfg(test)]
mod tests {
    use super::{Rank, pop_first};
    use std::collections::BTreeMap;

    /// Checks what trusted.rs says about it against the real BTreeMap.
    #[test]
    fn pop_first_takes_out_the_lowest() {
        let ranks: [Rank; 6] = [
            (Some(7), 1),
            (None, 9),
            (Some(0), 4),
            (None, 2),
            (Some(7), 0),
            (Some(u64::MAX), 3),
        ];
        let mut map: BTreeMap<Rank, usize> = ranks.into_iter().zip(0..).collect();
        while !map.is_empty() {
            let before = map.clone();
            let (key, value) = pop_first(&mut map).unwrap();
            assert_eq!(before.get(&key), Some(&value));
            assert!(before.keys().all(|other| *other == key || key < *other));
            let mut rest = before;
            rest.remove(&key);
            assert_eq!(map, rest);
        }
        assert_eq!(pop_first(&mut map), None);
    }
}
