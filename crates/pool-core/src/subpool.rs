//! One subpool, pending or queued, in eviction order.

#[cfg(verus_keep_ghost)]
use crate::lemmas::*;
use crate::{lane::*, spec::*};
use std::{collections::BTreeMap, sync::Arc};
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

pub struct Ranked<SequenceId, Address, T> {
    pub stored: Arc<Stored<SequenceId, Address, T>>,
    /// It has its lane's next nonce, or has no lane. Only kept up to date in pending.
    pub ready: bool,
}

impl<SequenceId, Address, T> Ranked<SequenceId, Address, T> {
    pub open spec fn pooled(self) -> PooledTx<Address, T> {
        self.stored.pooled
    }
}

/// Transactions in eviction order.
pub struct Ranking<SequenceId, Address, T> {
    pub order: BTreeMap<Rank, Ranked<SequenceId, Address, T>>,
    pub size: u128,
    pub txs: Ghost<Map<TxKey<SequenceId>, PooledTx<Address, T>>>,
    pub ready: Ghost<Set<TxKey<SequenceId>>>,
}

pub open spec fn rank<Address, T>(tx: PooledTx<Address, T>, base_fee: u64) -> Rank {
    (tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee), (u64::MAX - tx.id) as u64)
}

pub open spec fn size_of<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
) -> spec_fn(TxKey<SequenceId>) -> nat {
    |key: TxKey<SequenceId>| txs[key].tx.size as nat
}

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

pub open spec fn is_ranked<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    ranked: Ranked<SequenceId, Address, T>,
) -> bool {
    &&& txs.contains_key(ranked.stored.key)
    &&& txs[ranked.stored.key] == ranked.stored.pooled
}

impl<SequenceId, Address, T> View for Ranking<SequenceId, Address, T> {
    type V = Map<TxKey<SequenceId>, PooledTx<Address, T>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<SequenceId, Address, T> Ranking<SequenceId, Address, T> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& btree_map_inv(&self.order)
        &&& forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) ==> {
            let rank = rank(self@[key], base_fee);
            self.order@.contains_key(rank) && self.order@[rank].stored.key == key
        }
        &&& forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> self.is_entry(r, base_fee)
        &&& self.order@.len() == self@.len()
        &&& self.size == sum(self@.dom(), size_of(self@))
        &&& forall|key: TxKey<SequenceId>| #[trigger] self.ready().contains(key) ==> self@.contains_key(key)
    }

    pub closed spec fn ready(self) -> Set<TxKey<SequenceId>> {
        self.ready@
    }

    pub open spec fn is_entry(self, r: Rank, base_fee: u64) -> bool {
        let ranked = self.order@[r];
        &&& is_ranked(self@, ranked)
        &&& r == rank(ranked.stored.pooled, base_fee)
        &&& ranked.ready == self.ready().contains(ranked.stored.key)
    }
}

impl<SequenceId: Copy, Address, T> Ranking<SequenceId, Address, T> {
    pub proof fn lemma_order(self, base_fee: u64)
        requires
            self.wf(base_fee),
        ensures
            btree_map_inv(&self.order),
            forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) ==> {
                let rank = rank(self@[key], base_fee);
                self.order@.contains_key(rank) && self.order@[rank].stored.key == key
            },
            forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> self.is_entry(r, base_fee),
            forall|key: TxKey<SequenceId>| #[trigger] self.ready().contains(key) ==> self@.contains_key(key),
    {
    }

    pub fn new() -> (subpool: Self)
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
            subpool.ready() == Set::<TxKey<SequenceId>>::empty(),
    {
        Ranking { order: BTreeMap::new(), size: 0, txs: Ghost(Map::empty()), ready: Ghost(Set::empty()) }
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
    pub fn list(&self, Ghost(base_fee): Ghost<u64>) -> (txs: Vec<&Stored<SequenceId, Address, T>>)
        requires
            self.wf(base_fee),
        ensures
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).no_duplicates(),
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).to_set() == self@.dom(),
            forall|i: int| 0 <= i < txs.len() ==> self@.contains_key((#[trigger] txs@[i]).key) && self@[txs@[i].key]
                == txs@[i].pooled,
    {
        let mut txs: Vec<&Stored<SequenceId, Address, T>> = Vec::with_capacity(self.order.len());
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        loop
            invariant
                self.wf(base_fee),
                iter.obeys_prophetic_iter_laws(),
                txs.len() <= entries.len(),
                iter.remaining() =~= entries.skip(txs.len() as int),
                entries.no_duplicates(),
                forall|i: int| 0 <= i < entries.len() ==> #[trigger] self.order@.contains_key(*entries[i].0)
                    && self.order@[*entries[i].0] == *entries[i].1,
                forall|r: Rank| #[trigger] self.order@.contains_key(r) ==> entries.contains(
                    (&r, &self.order@[r]),
                ),
                forall|i: int| 0 <= i < txs.len() ==> *#[trigger] txs@[i] == *entries[i].1.stored,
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
            let keys = txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key);
            assert forall|i: int| 0 <= i < txs.len() implies self.order@.contains_key(*entries[i].0) && #[trigger] keys[i]
                == entries[i].1.stored.key && *txs@[i] == *entries[i].1.stored by {}
            assert forall|i: int, j: int| 0 <= i < keys.len() && 0 <= j < keys.len() && i != j implies keys[i] != keys[j] by {
                if keys[i] == keys[j] {
                    assert(entries[i] == entries[j]);
                }
            }
            assert forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) implies keys.contains(key) by {
                let r = rank(self@[key], base_fee);
                let i = entries.index_of((&r, &self.order@[r]));
                assert(keys[i] == key);
            }
            assert(keys.to_set() =~= self@.dom());
            assert forall|i: int| 0 <= i < txs.len() implies self@.contains_key((#[trigger] txs@[i]).key) && self@[txs@[i].key]
                == txs@[i].pooled by {
                assert(keys[i] == entries[i].1.stored.key);
            }
        }
        txs
    }

    pub fn insert(&mut self, stored: &Arc<Stored<SequenceId, Address, T>>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(stored.key),
            forall|other: TxKey<SequenceId>| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != stored.pooled.id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(stored.key, stored.pooled),
            final(self).ready() == if ready {
                old(self).ready().insert(stored.key)
            } else {
                old(self).ready()
            },
    {
        let tx = &stored.pooled.tx;
        let rank = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ranked = Ranked {
            stored: stored.clone(),
            ready,
        };
        self.put(rank, ranked, tx.size, Ghost(base_fee));
    }

    fn put(&mut self, rank: Rank, ranked: Ranked<SequenceId, Address, T>, size: u64, Ghost(base_fee): Ghost<u64>)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(ranked.stored.key),
            forall|other: TxKey<SequenceId>| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != ranked.stored.pooled.id,
            rank == self::rank(ranked.stored.pooled, base_fee),
            size == ranked.stored.pooled.tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(ranked.stored.key, ranked.stored.pooled),
            final(self).ready() == if ranked.ready {
                old(self).ready().insert(ranked.stored.key)
            } else {
                old(self).ready()
            },
    {
        let ghost key = ranked.stored.key;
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

    pub fn remove(&mut self, stored: &Stored<SequenceId, Address, T>, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.key),
            old(self)@[stored.key] == stored.pooled,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(stored.key),
            final(self).ready() == old(self).ready().remove(stored.key),
    {
        let tx = &stored.pooled.tx;
        let rank = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
        self.pull(rank, tx.size, Ghost(stored.key), Ghost(base_fee));
    }

    fn pull(
        &mut self,
        rank: Rank,
        size: u64,
        Ghost(key): Ghost<TxKey<SequenceId>>,
        Ghost(base_fee): Ghost<u64>,
    ) -> (ranked: Ranked<SequenceId, Address, T>)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(key),
            rank == self::rank(old(self)@[key], base_fee),
            size == old(self)@[key].tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(key),
            final(self).ready() == old(self).ready().remove(key),
            ranked.stored.key == key,
            ranked.ready == old(self).ready().contains(key),
            is_ranked(old(self)@, ranked),
    {
        let ghost txs = self@.remove(key);
        proof {
            lemma_sum_remove(self@.dom(), size_of(self@), key);
            lemma_sum_same(txs.dom(), size_of(self@), size_of(txs));
            assert(txs.dom() =~= self@.dom().remove(key));
        }
        let ranked = self.order.remove(&rank).unwrap();
        self.size = self.size - size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(self.ready@.remove(key));
        ranked
    }

    /// Takes out the transaction without a lane that has this id, given its rank.
    pub fn remove_unordered(&mut self, id: u64, rank: Rank, Ghost(base_fee): Ghost<u64>) -> (removed: Option<
        Arc<Stored<SequenceId, Address, T>>,
    >)
        requires
            old(self).wf(base_fee),
        ensures
            final(self).wf(base_fee),
            ({
                let key = TxKey::<SequenceId>::Unordered(id);
                match removed {
                    Some(removed) => {
                        &&& removed.key == key
                        &&& old(self)@.contains_key(key) && old(self)@[key] == removed.pooled
                        &&& self::rank(removed.pooled, base_fee) == rank
                        &&& final(self)@ == old(self)@.remove(key)
                        &&& final(self).ready() == old(self).ready().remove(key)
                    },
                    None => {
                        &&& old(self)@.contains_key(key) ==> self::rank(old(self)@[key], base_fee) != rank
                        &&& final(self)@ == old(self)@ && final(self).ready() == old(self).ready()
                    },
                }
            }),
    {
        let ghost key = TxKey::<SequenceId>::Unordered(id);
        let ghost order = self.order@;
        let ranked = self.order.remove(&rank)?;
        let found = match ranked.stored.key {
            TxKey::Unordered(other) => other == id,
            TxKey::Lane(..) => false,
        };
        if !found {
            self.order.insert(rank, ranked);
            assert(self.order@ =~= order);
            return None;
        }
        let ghost txs = self@.remove(key);
        proof {
            lemma_sum_remove(self@.dom(), size_of(self@), key);
            lemma_sum_same(txs.dom(), size_of(self@), size_of(txs));
            assert(txs.dom() =~= self@.dom().remove(key));
        }
        self.size = self.size - ranked.stored.pooled.tx.size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(self.ready@.remove(key));
        Some(ranked.stored)
    }

    /// Whether it has the transaction without a lane that has this id, given its rank.
    pub fn has_unordered(&self, id: u64, rank: Rank, Ghost(base_fee): Ghost<u64>) -> (found: bool)
        requires
            self.wf(base_fee),
        ensures
            ({
                let key = TxKey::<SequenceId>::Unordered(id);
                found == (self@.contains_key(key) && self::rank(self@[key], base_fee) == rank)
            }),
    {
        match self.order.get(&rank) {
            Some(ranked) => match ranked.stored.key {
                TxKey::Unordered(other) => other == id,
                TxKey::Lane(..) => false,
            },
            None => false,
        }
    }

    /// Notes whether the transaction can execute right away.
    pub fn mark(&mut self, stored: &Stored<SequenceId, Address, T>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.key),
            old(self)@[stored.key] == stored.pooled,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
            final(self).ready() == if ready {
                old(self).ready().insert(stored.key)
            } else {
                old(self).ready().remove(stored.key)
            },
    {
        let tx = &stored.pooled.tx;
        let rank = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
        if let Some(ranked) = self.order.get_mut(&rank) {
            ranked.ready = ready;
        }
        self.ready = Ghost(
            if ready {
                self.ready@.insert(stored.key)
            } else {
                self.ready@.remove(stored.key)
            },
        );
    }

    /// The same transactions, ranked at another base fee.
    pub fn at(&self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64) -> (subpool: Self)
        requires
            self.wf(old_base_fee),
            forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] self@.contains_key(a) && #[trigger]
                self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
        ensures
            subpool.wf(base_fee),
            subpool@ == self@,
            subpool.ready() == self.ready(),
    {
        let mut order: BTreeMap<Rank, Ranked<SequenceId, Address, T>> = BTreeMap::new();
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                self.wf(old_base_fee),
                forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] self@.contains_key(a) && #[trigger]
                    self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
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
                    let rank = rank(self@[(#[trigger] entries[i]).1.stored.key], base_fee);
                    order@.contains_key(rank) && order@[rank] == *entries[i].1
                },
                forall|r: Rank| #[trigger] order@.contains_key(r) ==> exists|i: int| 0 <= i < done
                    && #[trigger] rank(self@[entries[i].1.stored.key], base_fee) == r,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            match iter.next() {
                Some((old_rank, ranked)) => {
                    let tx = &ranked.stored.pooled.tx;
                    let new_rank = rank_of(ranked.stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
                    proof {
                        assert(entries[done] == (old_rank, ranked));
                        assert(self.order@.contains_key(*entries[done].0));
                        assert(new_rank == rank(self@[ranked.stored.key], base_fee));
                        assert(!order@.contains_key(new_rank)) by {
                            if order@.contains_key(new_rank) {
                                let i = choose|i: int| 0 <= i < done && #[trigger] rank(
                                    self@[entries[i].1.stored.key],
                                    base_fee,
                                ) == new_rank;
                                assert(self.order@.contains_key(*entries[i].0));
                                assert(self@[entries[i].1.stored.key].id == self@[ranked.stored.key].id);
                                assert(entries[i] == entries[done]);
                            }
                        }
                    }
                    let ghost before = order@;
                    order.insert(
                        new_rank,
                        Ranked {
                            stored: ranked.stored.clone(),
                            ready: ranked.ready,
                        },
                    );
                    proof {
                        done = done + 1;
                        assert forall|r: Rank| #[trigger] order@.contains_key(r) implies exists|i: int| 0 <= i
                            < done && #[trigger] rank(self@[entries[i].1.stored.key], base_fee) == r by {
                            if before.contains_key(r) {
                                let i = choose|i: int| 0 <= i < done - 1 && #[trigger] rank(
                                    self@[entries[i].1.stored.key],
                                    base_fee,
                                ) == r;
                                assert(rank(self@[entries[i].1.stored.key], base_fee) == r);
                            } else {
                                assert(rank(self@[entries[done - 1].1.stored.key], base_fee) == r);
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
            assert forall|key: TxKey<SequenceId>| #[trigger] self@.contains_key(key) implies {
                let rank = rank(self@[key], base_fee);
                order@.contains_key(rank) && order@[rank].stored.key == key
            } by {
                let r = rank(self@[key], old_base_fee);
                assert(self.order@.contains_key(r));
                let i = entries.index_of((&r, &self.order@[r]));
                assert(entries[i].1.stored.key == key);
            }
            assert forall|r: Rank| #[trigger] order@.contains_key(r) implies {
                let ranked = order@[r];
                &&& is_ranked(self@, ranked)
                &&& r == rank(ranked.stored.pooled, base_fee)
                &&& ranked.ready == self.ready().contains(ranked.stored.key)
            } by {
                let i = choose|i: int| 0 <= i < done && #[trigger] rank(self@[entries[i].1.stored.key], base_fee) == r;
                assert(self.order@.contains_key(*entries[i].0));
            }
        }
        Ranking { order, size: self.size, txs: Ghost(self@), ready: Ghost(self.ready()) }
    }

    /// The rank and key of the transaction that ranks below all others.
    pub fn lowest(&self, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<(Rank, TxKey<SequenceId>)>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some((rank, key)) => self@.contains_key(key) && rank == self::rank(self@[key], base_fee) && forall|other: TxKey<SequenceId>| #[trigger]
                    self@.contains_key(other) && other != key
                        ==> ranks_below(self@[key], self@[other], base_fee),
                None => self@ == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
            },
    {
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        match iter.next() {
            Some((lowest, ranked)) => {
                proof {
                    let ranks = entries.map_values(|kv: (&Rank, &Ranked<SequenceId, Address, T>)| *kv.0);
                    assert(entries[0] == (lowest, ranked));
                    assert(self.order@.contains_key(*entries[0].0));
                    assert forall|other: TxKey<SequenceId>| #[trigger] self@.contains_key(other) && other
                        != ranked.stored.key implies ranks_below(self@[ranked.stored.key], self@[other], base_fee) by {
                        let r = rank(self@[other], base_fee);
                        assert(entries.contains((&r, &self.order@[r])));
                        let i = entries.index_of((&r, &self.order@[r]));
                        assert(ranks[0].cmp_spec(&ranks[i]) is Less);
                    }
                }
                Some((*lowest, ranked.stored.key))
            },
            None => None,
        }
    }
}

pub open spec fn oversized_of<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
) -> Map<TxKey<SequenceId>, PooledTx<Address, T>> {
    txs.restrict(txs.dom().filter(|key: TxKey<SequenceId>| txs[key].tx.oversized))
}

pub open spec fn ranked<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    oversized: bool,
) -> Map<TxKey<SequenceId>, PooledTx<Address, T>> {
    if oversized { oversized_of(txs) } else { txs }
}

/// The transactions of a subpool, with the oversized ones also ranked on their own.
pub struct Subpool<SequenceId, Address, T> {
    all: Ranking<SequenceId, Address, T>,
    /// None is noted as ready here.
    oversized: Ranking<SequenceId, Address, T>,
}

impl<SequenceId, Address, T> View for Subpool<SequenceId, Address, T> {
    type V = Map<TxKey<SequenceId>, PooledTx<Address, T>>;

    closed spec fn view(&self) -> Self::V {
        self.all@
    }
}

impl<SequenceId, Address, T> Subpool<SequenceId, Address, T> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& self.all.wf(base_fee)
        &&& self.oversized.wf(base_fee)
        &&& self.oversized@ == oversized_of(self@)
        &&& self.oversized.ready() == Set::<TxKey<SequenceId>>::empty()
    }

    pub closed spec fn ready(self) -> Set<TxKey<SequenceId>> {
        self.all.ready()
    }
}

impl<SequenceId: Copy, Address, T> Subpool<SequenceId, Address, T> {
    pub proof fn lemma_ready(self, base_fee: u64)
        requires
            self.wf(base_fee),
        ensures
            forall|key: TxKey<SequenceId>| #[trigger] self.ready().contains(key) ==> self@.contains_key(key),
    {
        self.all.lemma_order(base_fee);
    }

    pub fn new() -> (subpool: Self)
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
            subpool.ready() == Set::<TxKey<SequenceId>>::empty(),
    {
        let subpool = Subpool { all: Ranking::new(), oversized: Ranking::new() };
        assert(subpool.oversized@ =~= oversized_of(subpool@));
        subpool
    }

    /// All its transactions.
    pub fn ranking(&self, Ghost(base_fee): Ghost<u64>) -> (ranking: &Ranking<SequenceId, Address, T>)
        requires
            self.wf(base_fee),
        ensures
            ranking.wf(base_fee),
            ranking@ == self@,
            ranking.ready() == self.ready(),
    {
        &self.all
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

    /// Its transactions, lowest first.
    pub fn list(&self, Ghost(base_fee): Ghost<u64>) -> (txs: Vec<&Stored<SequenceId, Address, T>>)
        requires
            self.wf(base_fee),
        ensures
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).no_duplicates(),
            txs@.map_values(|tx: &Stored<SequenceId, Address, T>| tx.key).to_set() == self@.dom(),
            forall|i: int| 0 <= i < txs.len() ==> self@.contains_key((#[trigger] txs@[i]).key) && self@[txs@[i].key]
                == txs@[i].pooled,
    {
        self.all.list(Ghost(base_fee))
    }

    pub fn insert(&mut self, stored: &Arc<Stored<SequenceId, Address, T>>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(stored.key),
            forall|other: TxKey<SequenceId>| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != stored.pooled.id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(stored.key, stored.pooled),
            final(self).ready() == if ready {
                old(self).ready().insert(stored.key)
            } else {
                old(self).ready()
            },
    {
        self.all.insert(stored, ready, base_fee);
        if stored.pooled.tx.oversized {
            self.oversized.insert(stored, false, base_fee);
        }
        assert(self.oversized@ =~= oversized_of(self@));
    }

    pub fn remove(&mut self, stored: &Stored<SequenceId, Address, T>, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.key),
            old(self)@[stored.key] == stored.pooled,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(stored.key),
            final(self).ready() == old(self).ready().remove(stored.key),
    {
        self.all.remove(stored, base_fee);
        if stored.pooled.tx.oversized {
            self.oversized.remove(stored, base_fee);
        }
        assert(self.oversized@ =~= oversized_of(self@));
        assert(self.oversized.ready() =~= Set::<TxKey<SequenceId>>::empty());
    }

    /// Takes out the transaction without a lane that has this id, given its rank.
    pub fn remove_unordered(&mut self, id: u64, rank: Rank, Ghost(base_fee): Ghost<u64>) -> (removed: Option<
        Arc<Stored<SequenceId, Address, T>>,
    >)
        requires
            old(self).wf(base_fee),
        ensures
            final(self).wf(base_fee),
            ({
                let key = TxKey::<SequenceId>::Unordered(id);
                match removed {
                    Some(removed) => {
                        &&& removed.key == key
                        &&& old(self)@.contains_key(key) && old(self)@[key] == removed.pooled
                        &&& final(self)@ == old(self)@.remove(key)
                        &&& final(self).ready() == old(self).ready().remove(key)
                    },
                    None => {
                        &&& old(self)@.contains_key(key) ==> self::rank(old(self)@[key], base_fee) != rank
                        &&& final(self)@ == old(self)@ && final(self).ready() == old(self).ready()
                    },
                }
            }),
    {
        let removed = self.all.remove_unordered(id, rank, Ghost(base_fee))?;
        if removed.pooled.tx.oversized {
            self.oversized.remove_unordered(id, rank, Ghost(base_fee));
        }
        assert(self.oversized@ =~= oversized_of(self@));
        assert(self.oversized.ready() =~= Set::<TxKey<SequenceId>>::empty());
        Some(removed)
    }

    /// Whether it has the transaction without a lane that has this id, given its rank.
    pub fn has_unordered(&self, id: u64, rank: Rank, Ghost(base_fee): Ghost<u64>) -> (found: bool)
        requires
            self.wf(base_fee),
        ensures
            ({
                let key = TxKey::<SequenceId>::Unordered(id);
                found == (self@.contains_key(key) && self::rank(self@[key], base_fee) == rank)
            }),
    {
        self.all.has_unordered(id, rank, Ghost(base_fee))
    }

    /// Notes whether the transaction can execute right away.
    pub fn mark(&mut self, stored: &Stored<SequenceId, Address, T>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.key),
            old(self)@[stored.key] == stored.pooled,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
            final(self).ready() == if ready {
                old(self).ready().insert(stored.key)
            } else {
                old(self).ready().remove(stored.key)
            },
    {
        self.all.mark(stored, ready, base_fee);
    }

    /// The same transactions, ranked at another base fee.
    pub fn at(&self, Ghost(old_base_fee): Ghost<u64>, base_fee: u64) -> (subpool: Self)
        requires
            self.wf(old_base_fee),
            forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] self@.contains_key(a) && #[trigger]
                self@.contains_key(b) && self@[a].id == self@[b].id ==> a == b,
        ensures
            subpool.wf(base_fee),
            subpool@ == self@,
            subpool.ready() == self.ready(),
    {
        Subpool {
            all: self.all.at(Ghost(old_base_fee), base_fee),
            oversized: self.oversized.at(Ghost(old_base_fee), base_fee),
        }
    }

    /// The rank and key of the transaction that ranks below all others, or below all other oversized ones.
    pub fn lowest(&self, oversized: bool, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<(Rank, TxKey<SequenceId>)>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some((rank, key)) => ranked(self@, oversized).contains_key(key) && rank == self::rank(self@[key], base_fee) && forall|other: TxKey<SequenceId>| #[trigger]
                    ranked(self@, oversized).contains_key(other) && other != key
                        ==> ranks_below(ranked(self@, oversized)[key], ranked(self@, oversized)[other], base_fee),
                None => ranked(self@, oversized) == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
            },
    {
        if oversized { self.oversized.lowest(Ghost(base_fee)) } else { self.all.lowest(Ghost(base_fee)) }
    }
}

/// These transactions of the lane include this one.
pub open spec fn is_listed_in<SequenceId, Address, T>(
    key: TxKey<SequenceId>,
    lane: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    start: int,
    end: int,
) -> bool {
    key matches TxKey::Lane(l, n) && l == lane && exists|i: int| start <= i < end && (#[trigger] txs[i]).nonce == n
}

/// No two transactions in the maps have the same key or id.
#[verifier::opaque]
pub open spec fn ids_distinct<SequenceId, Address, T>(
    from: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
) -> bool {
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] from.contains_key(a) && #[trigger] to.contains_key(b) ==> a != b
        && from[a].id != to[b].id
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] from.contains_key(a) && #[trigger] from.contains_key(b)
        && from[a].id == from[b].id ==> a == b
}

#[verifier::opaque]
pub open spec fn is_shifted<SequenceId, Address, T>(
    from: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    from_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    to_after: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    lane: SequenceId,
    txs: Seq<LaneTx<SequenceId, Address, T>>,
    start: int,
    end: int,
) -> bool {
    &&& forall|key: TxKey<SequenceId>| #[trigger] from_after.contains_key(key) <==> from.contains_key(key) && !is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey<SequenceId>| #[trigger] from_after.contains_key(key) ==> from_after[key] == from[key]
    &&& forall|key: TxKey<SequenceId>| #[trigger] to_after.contains_key(key) <==> to.contains_key(key) || is_listed_in(
        key,
        lane,
        txs,
        start,
        end,
    )
    &&& forall|key: TxKey<SequenceId>| #[trigger] to_after.contains_key(key) ==> to_after[key] == if to.contains_key(key) {
        to[key]
    } else {
        from[key]
    }
}

/// Moves the lane's transactions from start up to end between the subpools.
pub fn shift<SequenceId: Copy, Address, T>(
    from: &mut Subpool<SequenceId, Address, T>,
    to: &mut Subpool<SequenceId, Address, T>,
    lane: SequenceId,
    txs: &Vec<LaneTx<SequenceId, Address, T>>,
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
            txs@[i].stored.key == key && old(from)@.contains_key(key) && old(from)@[key] == txs@[i].stored.pooled
        },
        ids_distinct(old(from)@, old(to)@),
    ensures
        final(from).wf(base_fee),
        final(to).wf(base_fee),
        is_shifted(old(from)@, final(from)@, old(to)@, final(to)@, lane, txs@, start as int, end as int),
        forall|key: TxKey<SequenceId>| #[trigger] final(from).ready().contains(key) <==> old(from).ready().contains(key)
            && !is_listed_in(key, lane, txs@, start as int, end as int),
        forall|key: TxKey<SequenceId>| #[trigger] final(to).ready().contains(key) <==> old(to).ready().contains(key)
            || is_listed_in(key, lane, txs@, start as int, end as int) && key->Lane_1 == next,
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
                txs@[i].stored.key == key && old(from)@.contains_key(key) && old(from)@[key] == txs@[i].stored.pooled
            },
            forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(to)@.contains_key(b) ==> a != b && old(from)@[a].id != old(to)@[b].id,
            forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] old(from)@.contains_key(a) && #[trigger]
                old(from)@.contains_key(b) && old(from)@[a].id == old(from)@[b].id ==> a == b,
            forall|key: TxKey<SequenceId>| #[trigger] from@.contains_key(key) <==> old(from)@.contains_key(key)
                && !is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey<SequenceId>| #[trigger] from@.contains_key(key) ==> from@[key] == old(from)@[key],
            forall|key: TxKey<SequenceId>| #[trigger] to@.contains_key(key) <==> old(to)@.contains_key(key)
                || is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey<SequenceId>| #[trigger] to@.contains_key(key) ==> to@[key] == if old(to)@.contains_key(key) {
                old(to)@[key]
            } else {
                old(from)@[key]
            },
            forall|key: TxKey<SequenceId>| #[trigger] from.ready().contains(key) <==> old(from).ready().contains(key)
                && !is_listed_in(key, lane, txs@, start as int, i as int),
            forall|key: TxKey<SequenceId>| #[trigger] to.ready().contains(key) <==> old(to).ready().contains(key)
                || is_listed_in(key, lane, txs@, start as int, i as int) && key->Lane_1 == next,
        decreases end - i,
    {
        let entry = &txs[i];
        let ghost key = TxKey::Lane(lane, entry.nonce);
        proof {
            assert(old(from)@.contains_key(TxKey::Lane(lane, txs@[i as int].nonce)));
            assert(!is_listed_in(key, lane, txs@, start as int, i as int));
            assert(from@.contains_key(key));
            assert forall|other: TxKey<SequenceId>| #[trigger] to@.contains_key(other) implies to@[other].id != entry.stored.pooled.id by {
                if !old(to)@.contains_key(other) {
                    assert(old(from)@.contains_key(other));
                    assert(other != key);
                }
            }
            assert forall|other: TxKey<SequenceId>| #[trigger] is_listed_in(other, lane, txs@, start as int, i + 1)
                <==> is_listed_in(other, lane, txs@, start as int, i as int) || other == key by {
                if other == key {
                    assert(txs@[i as int].nonce == entry.nonce);
                }
            }
        }
        let tx = &entry.stored.pooled.tx;
        let rank = rank_of(entry.stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ghost before = (from.ready(), to.ready());
        let mut ranked = from.all.pull(rank, tx.size, Ghost(key), Ghost(base_fee));
        ranked.ready = entry.nonce == next;
        to.all.put(rank, ranked, tx.size, Ghost(base_fee));
        if tx.oversized {
            let ranked = from.oversized.pull(rank, tx.size, Ghost(key), Ghost(base_fee));
            to.oversized.put(rank, ranked, tx.size, Ghost(base_fee));
        }
        proof {
            assert(from.oversized@ =~= oversized_of(from@));
            assert(to.oversized@ =~= oversized_of(to@));
            assert(from.oversized.ready() =~= Set::<TxKey<SequenceId>>::empty());
            assert(from.ready() == before.0.remove(key));
            assert(to.ready() == if entry.nonce == next { before.1.insert(key) } else { before.1 });
        }
        i = i + 1;
    }
}

} // verus!
