//! One subpool, pending or queued, in eviction order.

use crate::{authorities::*, lane::LaneTx, spec::*, trusted::pop_first};
#[cfg(verus_keep_ghost)]
use crate::{lane::*, lemmas::*, trusted::*};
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

impl<T> Ranked<T> {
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

pub open spec fn is_ranked<T>(
    txs: Map<TxKey, PooledTx>,
    ranked: Ranked<T>,
) -> bool {
    &&& txs.contains_key(ranked.stored@.tx.key)
    &&& txs[ranked.stored@.tx.key] == ranked.stored@
}

spec fn are_entries<T>(order: Map<Rank, Ranked<T>>, entries: Seq<(&Rank, &Ranked<T>)>) -> bool {
    forall|i: int| 0 <= i < entries.len() ==> #[trigger] order.contains_key(*entries[i].0) && order[*entries[i].0] == *entries[i].1
}

/// The map has exactly these transactions, each at its rank.
pub open spec fn is_order_of<T>(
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

pub open spec fn is_entry<T>(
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

/// The index lists exactly the transactions in this order.
pub open spec fn is_index_of<T>(
    listed: Map<Fees, Listed>,
    order: Map<Rank, Ranked<T>>,
    base_fee: u64,
) -> bool {
    &&& forall|r: Rank| #[trigger] order.contains_key(r) ==> {
        let tx = order[r].stored@;
        r == rank(tx, base_fee) && listed.contains_key(fees(tx)) && listed[fees(tx)] == tx.tx.authorities
    }
    &&& forall|one: Fees| #[trigger] listed.contains_key(one) ==> order.contains_key(rank_at(one, base_fee))
        && fees(order[rank_at(one, base_fee)].stored@) == one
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

impl<T> View for Subpool<T> {
    type V = Map<TxKey, PooledTx>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<T> Subpool<T> {
    pub closed spec fn ready(self) -> Set<TxKey> {
        self.ready@
    }
}

impl<T> Subpool<T> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& self.is_ordered(base_fee)
        &&& self.authorities.wf()
        &&& is_index_of(self.authorities@, self.order@, base_fee)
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
    #[verifier::spinoff_prover]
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
        let ranked = Ranked {
            stored: stored.share(),
            ready,
        };
        self.put(Fees::new(stored), ranked, stored.tx.facts.size, base_fee)
    }

    fn put(&mut self, fees: Fees, ranked: Ranked<T>, size: u64, base_fee: u64) -> (most: usize)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(ranked.stored@.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != ranked.stored.id,
            fees == crate::authorities::fees(ranked.stored@),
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
        proof {
            self.lemma_unused(ranked, base_fee);
        }
        let most = self.authorities.insert(fees, &ranked.stored.tx.facts.authorities, base_fee);
        self.link(fees.rank(base_fee), ranked, size, Ghost(base_fee));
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
        self.pull(Fees::new(stored), stored.tx.facts.size, Ghost(stored@.tx.key), base_fee);
    }

    /// Reads all transactions first, so that no load waits for another one.
    pub fn remove_all(&mut self, all: &Vec<Stored<T>>, base_fee: u64)
        requires
            old(self).wf(base_fee),
            are_some_of(old(self)@, all@),
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove_keys(keys_of(all@).to_set()),
            final(self).ready() == old(self).ready().difference(keys_of(all@).to_set()),
    {
        let ghost txs = self@;
        let ghost order = self.order@;
        let mut ranks: Vec<(Rank, u64)> = Vec::with_capacity(all.len());
        let mut listed: Vec<(Fees, Listed)> = Vec::with_capacity(all.len());
        for i in 0..all.len()
            invariant
                ranks.len() == i,
                listed.len() == i,
                forall|j: int| 0 <= j < i ==> #[trigger] ranks@[j] == (rank(all@[j]@, base_fee), all@[j]@.tx.size),
                forall|j: int| 0 <= j < i ==> #[trigger] listed@[j] == (fees(all@[j]@), all@[j]@.tx.authorities),
        {
            let stored = &all[i];
            let fees = Fees::new(stored);
            ranks.push((fees.rank(base_fee), stored.tx.facts.size));
            listed.push((fees, stored.tx.facts.authorities));
        }
        let ghost ranked = ranks@;
        proof {
            assert forall|j: int| 0 <= j < all.len() implies order.contains_key((#[trigger] ranked[j]).0)
                && order[ranked[j].0].stored@ == all@[j]@ by {
                assert(txs.contains_key(all@[j]@.tx.key));
            }
            assert forall|i: int, j: int| 0 <= i < j < all.len() implies (#[trigger] ranked[i]).0 != (#[trigger] ranked[j]).0 by {
                assert(keys_of(all@)[i] != keys_of(all@)[j]);
            }
            assert forall|i: int, j: int| 0 <= i < j < all.len() implies (#[trigger] listed@[i]).0 != (#[trigger] listed@[j]).0 by {
                assert(ranked[i].0 != ranked[j].0);
            }
            assert forall|j: int| 0 <= j < all.len() implies self.authorities@.contains_key((#[trigger] listed@[j]).0)
                && self.authorities@[listed@[j].0] == listed@[j].1 by {
                assert(order.contains_key(ranked[j].0));
            }
        }
        self.unlink_all(ranks, Ghost(base_fee));
        self.authorities.remove_all(&listed);
        proof {
            lemma_all_gone(*old(self), *self, all@, ranked, listed@, base_fee);
        }
    }

    /// Takes these out of the order, but leaves the index of the authorities. Each comes with its
    /// size.
    fn unlink_all(&mut self, mut ranks: Vec<(Rank, u64)>, Ghost(base_fee): Ghost<u64>)
        requires
            old(self).is_ordered(base_fee),
            forall|i: int, j: int| 0 <= i < j < ranks.len() ==> (#[trigger] ranks@[i]).0 != (#[trigger] ranks@[j]).0,
            forall|i: int| 0 <= i < ranks.len() ==> old(self).order@.contains_key((#[trigger] ranks@[i]).0)
                && old(self).order@[ranks@[i].0].stored@.tx.size == ranks@[i].1,
        ensures
            final(self).is_ordered(base_fee),
            final(self).authorities == old(self).authorities,
            forall|r: Rank| #[trigger] final(self).order@.contains_key(r) <==> old(self).order@.contains_key(r) && forall|
                i: int,
            | 0 <= i < ranks.len() ==> (#[trigger] ranks@[i]).0 != r,
            forall|r: Rank| #[trigger] final(self).order@.contains_key(r) ==> final(self).order@[r] == old(self).order@[r],
            forall|key: TxKey| #[trigger] final(self)@.contains_key(key) ==> old(self)@.contains_key(key)
                && final(self)@[key] == old(self)@[key],
            forall|key: TxKey| #[trigger] final(self)@.contains_key(key) ==> final(self).ready().contains(key) == old(
                self,
            ).ready().contains(key),
    {
        let ghost given = ranks@;
        // Neighbours in the tree come right after each other, so most steps are in the CPU cache.
        sort_by_rank(&mut ranks);
        let ghost sorted = ranks@;
        proof {
            assert forall|i: int| 0 <= i < sorted.len() implies given.contains(#[trigger] sorted[i]) by {
                assert(sorted.contains(sorted[i]));
            }
            assert(given.no_duplicates());
        }
        for i in 0..ranks.len()
            invariant
                self.is_ordered(base_fee),
                self.authorities == old(self).authorities,
                ranks@ == sorted,
                sorted.no_duplicates(),
                forall|i: int| 0 <= i < sorted.len() ==> given.contains(#[trigger] sorted[i]),
                forall|i: int, j: int| 0 <= i < j < given.len() ==> (#[trigger] given[i]).0 != (#[trigger] given[j]).0,
                forall|i: int| 0 <= i < given.len() ==> old(self).order@.contains_key((#[trigger] given[i]).0)
                    && old(self).order@[given[i].0].stored@.tx.size == given[i].1,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) <==> old(self).order@.contains_key(r) && forall|j: int|
                    0 <= j < i ==> (#[trigger] sorted[j]).0 != r,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> self.order@[r] == old(self).order@[r],
                forall|key: TxKey| #[trigger] self@.contains_key(key) ==> old(self)@.contains_key(key) && self@[key]
                    == old(self)@[key],
                forall|key: TxKey| #[trigger] self@.contains_key(key) ==> self.ready().contains(key) == old(
                    self,
                ).ready().contains(key),
        {
            let (rank, size) = ranks[i];
            proof {
                assert(sorted[i as int] == (rank, size));
                let at = given.index_of(sorted[i as int]);
                assert(given[at].0 == rank);
                assert forall|j: int| 0 <= j < i implies (#[trigger] sorted[j]).0 != rank by {
                    let other = given.index_of(sorted[j]);
                    assert(given[other] == sorted[j] && other != at);
                }
                assert(self.order@.contains_key(rank));
            }
            let ghost key = self.order@[rank].stored@.tx.key;
            self.unlink(rank, size, Ghost(key), Ghost(base_fee));
        }
        proof {
            assert forall|r: Rank| #[trigger] old(self).order@.contains_key(r) implies (self.order@.contains_key(r)
                <==> forall|i: int| 0 <= i < given.len() ==> (#[trigger] given[i]).0 != r) by {
                if exists|i: int| 0 <= i < given.len() && (#[trigger] given[i]).0 == r {
                    let i = choose|i: int| 0 <= i < given.len() && (#[trigger] given[i]).0 == r;
                    assert(given.contains(given[i]));
                    assert(sorted[sorted.index_of(given[i])].0 == r);
                }
            }
        }
    }

    fn pull(
        &mut self,
        fees: Fees,
        size: u64,
        Ghost(key): Ghost<TxKey>,
        base_fee: u64,
    ) -> (ranked: Ranked<T>)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(key),
            fees == crate::authorities::fees(old(self)@[key]),
            size == old(self)@[key].tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(key),
            final(self).ready() == old(self).ready().remove(key),
            ranked.stored@.tx.key == key,
            is_ranked(old(self)@, ranked),
    {
        let ranked = self.unlink(fees.rank(base_fee), size, Ghost(key), Ghost(base_fee));
        self.authorities.remove(fees, &ranked.stored.tx.facts.authorities);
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
        let rank = rank_of(stored.id, tx.facts.max_fee, tx.facts.max_priority_fee, base_fee);
        if let Some(ranked) = self.order.get_mut(&rank) {
            ranked.ready = ready;
        }
        self.ready = Ghost(
            if ready {
                self.ready@.insert(stored@.tx.key)
            } else {
                self.ready@.remove(stored@.tx.key)
            },
        );
    }

    /// Whether all transactions rank the same at another base fee. They do if none of them has its
    /// tip cut by either base fee.
    pub fn ranks_same(&self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64) -> (same: bool)
        requires
            self.wf(old_base_fee),
        ensures
            same ==> self.wf(base_fee),
    {
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                iter.obeys_prophetic_iter_laws(),
                0 <= done <= entries.len(),
                iter.remaining() =~= entries.skip(done),
                forall|i: int| 0 <= i < done ==> *(#[trigger] entries[i]).0 == rank(entries[i].1.stored@, base_fee),
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            let Some((old, ranked)) = iter.next() else {
                break ;
            };
            assert(entries[done] == (old, ranked));
            let tx = &ranked.stored.tx;
            let new = rank_of(ranked.stored.id, tx.facts.max_fee, tx.facts.max_priority_fee, base_fee);
            if new.0 != old.0 || new.1 != old.1 {
                return false;
            }
            proof {
                done = done + 1;
            }
        }
        proof {
            assert forall|r: Rank| #[trigger] self.order@.contains_key(r) implies r == rank(
                self.order@[r].stored@,
                base_fee,
            ) by {
                let i = entries.index_of((&r, &self.order@[r]));
                assert(*entries[i].0 == r);
            }
            assert forall|key: TxKey| #[trigger] self@.contains_key(key) implies {
                let rank = rank(self@[key], base_fee);
                self.order@.contains_key(rank) && self.order@[rank].stored@.tx.key == key
            } by {
                assert(self.order@.contains_key(rank(self@[key], old_base_fee)));
            }
        }
        true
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
        if self.ranks_same(Ghost(old_base_fee), base_fee) {
            return ;
        }
        let ghost order = self.order;
        let mut all = drain(&mut self.order);
        let ghost items = all@;
        let count = all.len();
        for i in 0..count
            invariant
                all.len() == count,
                count == items.len(),
                forall|j: int| 0 <= j < all.len() ==> (#[trigger] all@[j]).1 == items[j].1,
                forall|j: int| 0 <= j < i ==> (#[trigger] all@[j]).0 == rank(items[j].1.stored@, base_fee),
        {
            all[i].0 = Fees::new(&all[i].1.stored).rank(base_fee);
        }
        proof {
            assert forall|i: int, j: int| 0 <= i < all.len() && 0 <= j < all.len() && (#[trigger] all@[i]).0 == (
            #[trigger] all@[j]).0 implies all@[i].1 == all@[j].1 by {
                assert(order@.contains_key(items[i].0) && order@.contains_key(items[j].0));
            }
        }
        let ghost ranked = all@;
        self.order = collect(all);
        proof {
            assert forall|r: Rank| #[trigger] order@.contains_key(r) implies {
                let now = rank(order@[r].stored@, base_fee);
                self.order@.contains_key(now) && self.order@[now] == order@[r]
            } by {
                let i = items.index_of((r, order@[r]));
                assert(ranked[i].1 == items[i].1);
            }
            assert forall|r: Rank| #[trigger] self.order@.contains_key(r) implies {
                let was = rank(self.order@[r].stored@, old_base_fee);
                order@.contains_key(was) && order@[was] == self.order@[r] && r == rank(self.order@[r].stored@, base_fee)
            } by {
                let i = ranked.index_of((r, self.order@[r]));
                assert(ranked[i].1 == items[i].1);
                assert(order@.contains_key(items[i].0));
            }
            lemma_reordered(order, self.order, self.authorities@, self@, self.ready(), old_base_fee, base_fee);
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
    pub fn lowest_of(&self, authority: &Address, base_fee: u64) -> (lowest: Option<&Stored<T>>)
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
        let fees = self.authorities.lowest(authority, base_fee)?;
        let ghost listed = listed_by(self.authorities@, *authority);
        assert(listed.contains(fees));
        let lowest = &self.order.get(&fees.rank(base_fee)).unwrap().stored;
        proof {
            assert(self.order@.contains_key(rank_at(fees, base_fee)));
            assert(self@.contains_key(lowest@.tx.key) && self@[lowest@.tx.key] == lowest@);
            assert forall|other: TxKey| #[trigger] named_by(self@, *authority).contains(other) && other
                != lowest@.tx.key implies lowest@.ranks_below(self@[other], base_fee) by {
                assert(listed.contains(crate::authorities::fees(self@[other])));
                let r = rank_at(crate::authorities::fees(self@[other]), base_fee);
                assert(self.order@.contains_key(r) && self.order@[r].stored@.tx.key == other);
                assert(r != rank_at(fees, base_fee));
            }
        }
        Some(lowest)
    }

    /// Each transaction naming the authority is there once.
    proof fn lemma_named(self, authority: Address, base_fee: u64)
        requires
            self.wf(base_fee),
        ensures
            listed_by(self.authorities@, authority).len() == named_by(self@, authority).len(),
            forall|key: TxKey| #[trigger] named_by(self@, authority).contains(key) ==> listed_by(
                self.authorities@,
                authority,
            ).contains(fees(self@[key])),
            forall|one: Fees| #[trigger] listed_by(self.authorities@, authority).contains(one) ==> named_by(
                self@,
                authority,
            ).contains(self.order@[rank_at(one, base_fee)].stored@.tx.key),
    {
        let listed = listed_by(self.authorities@, authority);
        let keys = named_by(self@, authority);
        let key_at = |one: Fees| self.order@[rank_at(one, base_fee)].stored@.tx.key;
        assert forall|one: Fees| #[trigger] listed.contains(one) implies keys.contains(key_at(one)) && fees(
            self@[key_at(one)],
        ) == one by {
            assert(self.order@.contains_key(rank_at(one, base_fee)));
        }
        assert forall|key: TxKey| #[trigger] keys.contains(key) implies listed.contains(fees(self@[key])) && key_at(
            fees(self@[key]),
        ) == key by {
            assert(self@.contains_key(key));
            assert(self.order@.contains_key(rank(self@[key], base_fee)));
        }
        assert(listed.map(key_at) =~= keys) by {
            assert forall|key: TxKey| #[trigger] keys.contains(key) implies listed.map(key_at).contains(key) by {
                let one = fees(self@[key]);
                assert(listed.contains(one) && key_at(one) == key);
            }
        }
        assert(listed.injective_on(key_at)) by {
            assert forall|a: Fees, b: Fees| listed.contains(a) && listed.contains(b) && #[trigger] key_at(a)
                == #[trigger] key_at(b) implies a == b by {}
        }
        vstd::set_lib::lemma_map_size(listed, keys, key_at);
    }
}

/// These are gone from the order and from the index of the authorities, so from the subpool.
proof fn lemma_all_gone<T>(
    before: Subpool<T>,
    after: Subpool<T>,
    all: Seq<Stored<T>>,
    ranked: Seq<(Rank, u64)>,
    listed: Seq<(Fees, Listed)>,
    base_fee: u64,
)
    requires
        before.wf(base_fee),
        after.is_ordered(base_fee),
        after.authorities.wf(),
        are_some_of(before@, all),
        ranked.len() == all.len(),
        listed.len() == all.len(),
        forall|j: int| 0 <= j < all.len() ==> (#[trigger] ranked[j]).0 == rank(all[j]@, base_fee),
        forall|j: int| 0 <= j < all.len() ==> (#[trigger] listed[j]).0 == fees(all[j]@),
        forall|r: Rank| #[trigger] after.order@.contains_key(r) <==> before.order@.contains_key(r) && forall|i: int|
            0 <= i < all.len() ==> (#[trigger] ranked[i]).0 != r,
        forall|r: Rank| #[trigger] after.order@.contains_key(r) ==> after.order@[r] == before.order@[r],
        forall|key: TxKey| #[trigger] after@.contains_key(key) ==> before@.contains_key(key) && after@[key] == before@[key],
        forall|key: TxKey| #[trigger] after@.contains_key(key) ==> after.ready().contains(key) == before.ready().contains(key),
        forall|one: Fees| #[trigger] after.authorities@.contains_key(one) <==> before.authorities@.contains_key(one)
            && forall|i: int| 0 <= i < all.len() ==> (#[trigger] listed[i]).0 != one,
        forall|one: Fees| #[trigger] after.authorities@.contains_key(one) ==> after.authorities@[one]
            == before.authorities@[one],
    ensures
        after.wf(base_fee),
        after@ == before@.remove_keys(keys_of(all).to_set()),
        after.ready() == before.ready().difference(keys_of(all).to_set()),
{
    let txs = before@;
    let order = before.order@;
    let keys = keys_of(all).to_set();
    assert forall|key: TxKey| #[trigger] after@.contains_key(key) <==> txs.contains_key(key) && !keys.contains(key) by {
        if txs.contains_key(key) {
            let r = rank(txs[key], base_fee);
            assert(order.contains_key(r) && order[r].stored@ == txs[key]);
            if keys.contains(key) {
                let j = keys_of(all).index_of(key);
                assert(all[j]@.tx.key == key);
                assert(ranked[j].0 == r);
            } else {
                assert forall|j: int| 0 <= j < all.len() implies (#[trigger] ranked[j]).0 != r by {
                    assert(keys_of(all)[j] == all[j]@.tx.key);
                }
                assert(after.order@.contains_key(r));
            }
        }
    }
    assert(after@ =~= txs.remove_keys(keys));
    assert forall|key: TxKey| #[trigger] after.ready().contains(key) <==> before.ready().contains(key) && !keys.contains(
        key,
    ) by {
        assert(after@.contains_key(key) <==> txs.contains_key(key) && !keys.contains(key));
    }
    assert(after.ready() =~= before.ready().difference(keys));
    assert forall|r: Rank| #[trigger] after.order@.contains_key(r) implies after.authorities@.contains_key(
        fees(after.order@[r].stored@),
    ) by {
        let one = fees(order[r].stored@);
        assert(order.contains_key(r));
        assert forall|j: int| 0 <= j < all.len() implies (#[trigger] listed[j]).0 != one by {
            assert(ranked[j].0 != r);
        }
    }
    assert forall|one: Fees| #[trigger] after.authorities@.contains_key(one) implies after.order@.contains_key(
        rank_at(one, base_fee),
    ) by {
        let r = rank_at(one, base_fee);
        assert(order.contains_key(r) && fees(order[r].stored@) == one);
        assert forall|j: int| 0 <= j < all.len() implies (#[trigger] ranked[j]).0 != r by {
            assert(listed[j].0 != one);
        }
    }
}

spec fn are_items<T>(order: Map<Rank, Ranked<T>>, items: Seq<(Rank, Ranked<T>)>) -> bool {
    forall|i: int| 0 <= i < items.len() ==> #[trigger] order.contains_key(items[i].0) && order[items[i].0] == items[i].1
}

pub fn sort_by_rank<Entry>(all: &mut Vec<(Rank, Entry)>)
    ensures
        forall|entry: (Rank, Entry)|
            #![trigger final(all)@.contains(entry)]
            #![trigger old(all)@.contains(entry)]
            final(all)@.contains(entry) <==> old(all)@.contains(entry),
        old(all)@.no_duplicates() ==> final(all)@.no_duplicates(),
        forall|i: int, j: int| 0 <= i < j < final(all).len() ==> !((#[trigger] final(all)@[i]).0.cmp_spec(
            &(#[trigger] final(all)@[j]).0,
        ) is Greater),
{
    let ghost before = all@;
    let by = |entry: &(Rank, Entry)| -> (rank: Rank)
        ensures
            rank == entry.0,
        { entry.0 };
    let ghost key = by;
    all.sort_unstable_by_key(by);
    proof {
        before.to_multiset_ensures();
        all@.to_multiset_ensures();
        assert forall|entry: (Rank, Entry)|
            #![trigger all@.contains(entry)]
            #![trigger before.contains(entry)]
            all@.contains(entry) <==> before.contains(entry) by {
            assert(all@.contains(entry) <==> all@.to_multiset().count(entry) > 0);
            assert(before.contains(entry) <==> before.to_multiset().count(entry) > 0);
        }
        assert forall|i: int, j: int| 0 <= i < j < all.len() implies !((#[trigger] all@[i]).0.cmp_spec(
            &(#[trigger] all@[j]).0,
        ) is Greater) by {
            assert(call_ensures(key, (&all@[i],), all@[i].0) && call_ensures(key, (&all@[j],), all@[j].0));
        }
        if before.no_duplicates() {
            before.lemma_multiset_has_no_duplicates();
            all@.lemma_multiset_has_no_duplicates_conv();
        }
    }
}

/// Takes all entries out. Loads each transaction, so that later loads don't wait for each other.
fn drain<T>(order: &mut BTreeMap<Rank, Ranked<T>>) -> (all: Vec<(Rank, Ranked<T>)>)
    requires
        btree_map_inv(old(order)),
    ensures
        are_items(old(order)@, all@),
        forall|r: Rank| #[trigger] old(order)@.contains_key(r) ==> all@.contains((r, old(order)@[r])),
{
    let ghost whole = order@;
    let mut all: Vec<(Rank, Ranked<T>)> = Vec::with_capacity(order.len());
    loop
        invariant
            btree_map_inv(order),
            forall|r: Rank| #[trigger] order@.contains_key(r) ==> whole.contains_key(r) && order@[r] == whole[r],
            forall|r: Rank| #[trigger] whole.contains_key(r) ==> order@.contains_key(r) || all@.contains((r, whole[r])),
            are_items(whole, all@),
        ensures
            forall|r: Rank| #[trigger] whole.contains_key(r) ==> all@.contains((r, whole[r])),
        decreases order@.len(),
    {
        let ghost before = all@;
        let Some(ranked) = pop_first(order) else {
            break ;
        };
        all.push(ranked);
        proof {
            assert forall|item: (Rank, Ranked<T>)| #[trigger] before.contains(item) || item == ranked implies all@.contains(item) by {
                if before.contains(item) {
                    assert(all@[before.index_of(item)] == item);
                } else {
                    assert(all@[before.len() as int] == item);
                }
            }
            assert(all@[before.len() as int] == ranked);
        }
    }
    all
}

/// The same transactions, each at its rank at another base fee.
proof fn lemma_reordered<T>(
    before: BTreeMap<Rank, Ranked<T>>,
    after: BTreeMap<Rank, Ranked<T>>,
    listed: Map<Fees, Listed>,
    txs: Map<TxKey, PooledTx>,
    ready: Set<TxKey>,
    old_base_fee: u64,
    base_fee: u64,
)
    requires
        is_order_of(before, txs, ready, old_base_fee),
        is_index_of(listed, before@, old_base_fee),
        btree_map_inv(&after),
        forall|r: Rank| #[trigger] before@.contains_key(r) ==> {
            let now = rank(before@[r].stored@, base_fee);
            after@.contains_key(now) && after@[now] == before@[r]
        },
        forall|r: Rank| #[trigger] after@.contains_key(r) ==> {
            let was = rank(after@[r].stored@, old_base_fee);
            before@.contains_key(was) && before@[was] == after@[r] && r == rank(after@[r].stored@, base_fee)
        },
    ensures
        is_order_of(after, txs, ready, base_fee),
        is_index_of(listed, after@, base_fee),
{
    let at = |key: TxKey| rank(txs[key], base_fee);
    assert forall|key: TxKey| #[trigger] txs.contains_key(key) implies after@.contains_key(at(key)) && after@[at(
        key,
    )].stored@.tx.key == key by {
        assert(before@.contains_key(rank(txs[key], old_base_fee)));
    }
    assert(txs.dom().map(at) =~= after@.dom()) by {
        assert forall|r: Rank| #[trigger] after@.contains_key(r) implies txs.dom().map(at).contains(r) by {
            let key = after@[r].stored@.tx.key;
            assert(before@.contains_key(rank(after@[r].stored@, old_base_fee)));
            assert(txs.dom().contains(key) && at(key) == r);
        }
    }
    assert(txs.dom().injective_on(at)) by {
        assert forall|a: TxKey, b: TxKey| txs.dom().contains(a) && txs.dom().contains(b) && #[trigger] at(a)
            == #[trigger] at(b) implies a == b by {
            assert(txs.contains_key(a) && txs.contains_key(b));
        }
    }
    vstd::set_lib::lemma_map_size(txs.dom(), after@.dom(), at);
    assert forall|one: Fees| #[trigger] listed.contains_key(one) implies {
        let r = rank_at(one, base_fee);
        after@.contains_key(r) && fees(after@[r].stored@) == one
    } by {
        assert(before@.contains_key(rank_at(one, old_base_fee)));
    }
    assert forall|r: Rank| #[trigger] after@.contains_key(r) implies is_entry(
        after@[r],
        txs,
        ready,
        r,
        base_fee,
    ) by {
        assert(before@.contains_key(rank(after@[r].stored@, old_base_fee)));
    }
}

/// The tree with these entries.
fn collect<T>(mut all: Vec<(Rank, Ranked<T>)>) -> (order: BTreeMap<Rank, Ranked<T>>)
    requires
        forall|i: int, j: int| 0 <= i < all.len() && 0 <= j < all.len() && (#[trigger] all@[i]).0 == (#[trigger] all@[j]).0
            ==> all@[i].1 == all@[j].1,
    ensures
        btree_map_inv(&order),
        forall|i: int| 0 <= i < all.len() ==> order@.contains_key((#[trigger] all@[i]).0) && order@[all@[i].0] == all@[i].1,
        forall|r: Rank| #[trigger] order@.contains_key(r) ==> all@.contains((r, order@[r])),
{
    let ghost before = all@;
    // In this order, the tree is much cheaper to build.
    sort_by_rank(&mut all);
    let ghost sorted = all@;
    proof {
        assert forall|i: int, j: int| 0 <= i < sorted.len() && 0 <= j < sorted.len() && (#[trigger] sorted[i]).0 == (
        #[trigger] sorted[j]).0 implies sorted[i].1 == sorted[j].1 by {
            assert(sorted.contains(sorted[i]) && sorted.contains(sorted[j]));
            assert(before.contains(sorted[i]) && before.contains(sorted[j]));
        }
    }
    let mut order = BTreeMap::new();
    let mut iter = all.into_iter();
    let ghost entries = iter.remaining();
    let ghost mut done: int = 0;
    loop
        invariant
            iter.obeys_prophetic_iter_laws(),
            0 <= done <= sorted.len(),
            entries == sorted,
            iter.remaining() =~= entries.skip(done),
            btree_map_inv(&order),
            forall|i: int, j: int| 0 <= i < sorted.len() && 0 <= j < sorted.len() && (#[trigger] sorted[i]).0 == (
            #[trigger] sorted[j]).0 ==> sorted[i].1 == sorted[j].1,
            forall|i: int| 0 <= i < done ==> order@.contains_key((#[trigger] sorted[i]).0) && order@[sorted[i].0] == sorted[i].1,
            forall|r: Rank| #[trigger] order@.contains_key(r) ==> sorted.contains((r, order@[r])),
        ensures
            done == sorted.len(),
        decreases sorted.len() - done,
    {
        let Some((rank, ranked)) = iter.next() else {
            break ;
        };
        assert(sorted[done] == (rank, ranked));
        order.insert(rank, ranked);
        proof {
            done = done + 1;
        }
    }
    proof {
        assert forall|i: int| 0 <= i < before.len() implies order@.contains_key((#[trigger] before[i]).0) && order@[before[i].0]
            == before[i].1 by {
            assert(sorted.contains(before[i]));
        }
    }
    order
}

/// These transactions of the lane include this one.
pub open spec fn is_listed_in<T>(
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
pub open spec fn is_shifted<T>(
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

/// Moves the lane's transactions from start on.
fn move_authorities<T>(
    from: &mut AuthorityIndex,
    to: &mut AuthorityIndex,
    txs: &Vec<LaneTx<T>>,
    start: usize,
    all: &Vec<Fees>,
    base_fee: u64,
)
    requires
        old(from).wf(),
        old(to).wf(),
        start + all.len() <= txs.len(),
        all@.no_duplicates(),
        forall|j: int| 0 <= j < all.len() ==> {
            &&& old(from)@.contains_key(#[trigger] all@[j])
            &&& old(from)@[all@[j]] == txs@[start + j].stored@.tx.authorities
            &&& !old(to)@.contains_key(all@[j])
        },
    ensures
        final(from).wf(),
        final(to).wf(),
        final(from)@ == old(from)@.remove_keys(all@.to_set()),
        final(to)@ == old(to)@.union_prefer_right(old(from)@.restrict(all@.to_set())),
{
    let mut i = 0;
    proof {
        assert(all@.take(0).to_set() =~= Set::empty());
        assert(from@.remove_keys(Set::empty()) =~= from@);
        assert(to@.union_prefer_right(from@.restrict(Set::empty())) =~= to@);
    }
    while i < all.len()
        invariant
            i <= all.len(),
            from.wf(),
            to.wf(),
            start + all.len() <= txs.len(),
            all@.no_duplicates(),
            forall|j: int| 0 <= j < all.len() ==> {
                &&& old(from)@.contains_key(#[trigger] all@[j])
                &&& old(from)@[all@[j]] == txs@[start + j].stored@.tx.authorities
                &&& !old(to)@.contains_key(all@[j])
            },
            from@ == old(from)@.remove_keys(all@.take(i as int).to_set()),
            to@ == old(to)@.union_prefer_right(old(from)@.restrict(all@.take(i as int).to_set())),
        decreases all.len() - i,
    {
        proof {
            from.lemma_lawful();
        }
        let authorities = &txs[start + i].stored.tx.facts.authorities;
        let mut end = i + 1;
        while end < all.len() && is_same(&txs[start + end].stored.tx.facts.authorities, authorities)
            invariant
                keys_are_lawful(),
                i < end <= all.len(),
                start + all.len() <= txs.len(),
                *authorities == txs@[start + i].stored@.tx.authorities,
                forall|j: int| i <= j < end ==> #[trigger] txs@[start + j].stored@.tx.authorities == *authorities,
            decreases all.len() - end,
        {
            end = end + 1;
        }
        let ghost done = all@.take(i as int);
        let ghost run = all@.subrange(i as int, end as int);
        proof {
            assert forall|j: int| i <= j < end implies !done.contains(#[trigger] all@[j]) by {
                if done.contains(all@[j]) {
                    let k = done.index_of(all@[j]);
                    assert(all@[k] == all@[j]);
                }
            }
            assert forall|j: int| i <= j < end implies from@.contains_key(#[trigger] all@[j]) && from@[all@[j]]
                == *authorities && !to@.contains_key(all@[j]) by {
                assert(txs@[start + j].stored@.tx.authorities == *authorities);
            }
        }
        let ghost from_mid = from@;
        let ghost to_mid = to@;
        from.move_to(to, all, i, end, authorities, base_fee);
        proof {
            let now = all@.take(end as int);
            assert(now =~= done + run);
            assert forall|one: Fees| #[trigger] now.contains(one) <==> done.contains(one) || run.contains(one) by {
                if done.contains(one) {
                    assert(now[done.index_of(one)] == one);
                }
                if run.contains(one) {
                    assert(now[i + run.index_of(one)] == one);
                }
            }
            assert(now.to_set() =~= done.to_set().union(run.to_set()));
            assert forall|one: Fees| #[trigger] run.contains(one) implies !done.contains(one) by {
                assert(all@[i + run.index_of(one)] == one);
            }
            assert(from@ =~= old(from)@.remove_keys(now.to_set()));
            assert(to@ =~= old(to)@.union_prefer_right(old(from)@.restrict(now.to_set())));
        }
        i = end;
    }
    assert(all@.take(all.len() as int) =~= all@);
}

/// Moves the lane's transactions from start up to end between the subpools.
pub fn shift<T>(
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
    let mut all: Vec<Fees> = Vec::with_capacity(end - start);
    let mut i = start;
    proof {
        assert(all@.to_set() =~= Set::empty());
        assert(from.authorities@.remove_keys(Set::empty()) =~= from.authorities@);
        assert(to.authorities@.union_prefer_right(from.authorities@.restrict(Set::empty())) =~= to.authorities@);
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
            all.len() == i - start,
            all@.no_duplicates(),
            forall|j: int| 0 <= j < all.len() ==> {
                &&& from.authorities@.contains_key(#[trigger] all@[j])
                &&& from.authorities@[all@[j]] == txs@[start + j].stored@.tx.authorities
                &&& !to.authorities@.contains_key(all@[j])
            },
            is_index_of(from.authorities@.remove_keys(all@.to_set()), from.order@, base_fee),
            is_index_of(
                to.authorities@.union_prefer_right(from.authorities@.restrict(all@.to_set())),
                to.order@,
                base_fee,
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
        let fees = Fees::new(&entry.stored);
        let rank = fees.rank(base_fee);
        let size = entry.stored.tx.facts.size;
        let ghost done = all@.to_set();
        let ghost from_listed = from.authorities@.remove_keys(done);
        let ghost to_listed = to.authorities@.union_prefer_right(from.authorities@.restrict(done));
        assert(from.order@.contains_key(rank));
        let mut ranked = from.unlink(rank, size, Ghost(key), Ghost(base_fee));
        let ghost authorities = ranked.stored@.tx.authorities;
        ranked.ready = entry.nonce == next;
        to.link(rank, ranked, size, Ghost(base_fee));
        proof {
            let listed = from.authorities@;
            assert(from_listed.contains_key(fees));
            assert(!done.contains(fees) && listed.contains_key(fees) && listed[fees] == authorities);
            assert(!all@.contains(fees));
            assert(!to_listed.contains_key(fees));
            assert forall|one: Fees| #[trigger] all@.push(fees).contains(one) <==> all@.contains(one) || one == fees by {
                if all@.contains(one) {
                    assert(all@.push(fees)[all@.index_of(one)] == one);
                }
                assert(all@.push(fees)[all.len() as int] == fees);
            }
            assert(all@.push(fees).to_set() =~= done.insert(fees));
            assert(from_listed.remove(fees) =~= listed.remove_keys(done.insert(fees)));
            assert(to_listed.insert(fees, authorities) =~= to.authorities@.union_prefer_right(
                listed.restrict(done.insert(fees)),
            ));
        }
        all.push(fees);
        i = i + 1;
    }
    move_authorities(&mut from.authorities, &mut to.authorities, txs, start, &all, base_fee);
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
