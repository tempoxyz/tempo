//! One subpool, pending or queued, in eviction order.

use crate::{authorities::*, spec::*};
#[cfg(verus_keep_ghost)]
use crate::{lane::*, lemmas::*, spec::trusted::is_lawful_key};
use alloy_primitives::Address;
use std::{collections::BTreeMap, hash::BuildHasher, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::*,
    laws_eq::*,
    std_specs::{btree::*, cmp::OrdSpec, hash::builds_valid_hashers, iter::IteratorSpec},
};

verus! {

broadcast use {vstd::std_specs::btree::group_btree_axioms, group_laws_cmp, group_laws_eq};

/// Sorts by tip, then newest first. Ids are unique, so ranks are too.
pub type Rank = (Option<u64>, u64);

pub struct Ranked<T> {
    pub stored: Arc<PooledTx<T>>,
    /// It has its lane's next nonce, or has no lane. Only kept up to date in pending.
    pub ready: bool,
}

impl<T> Ranked<T> {
    pub open spec fn pooled(self) -> PooledTx<T> {
        *self.stored
    }
}

#[verifier::reject_recursive_types(S)]
pub struct Subpool<T, S> {
    pub order: BTreeMap<Rank, Ranked<T>>,
    pub authorities: AuthorityIndex<S>,
    pub size: u128,
    pub txs: Ghost<Map<TxKey, PooledTx<T>>>,
    pub ready: Ghost<Set<TxKey>>,
}

pub open spec fn rank<T>(tx: PooledTx<T>, base_fee: u64) -> Rank {
    (tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee), (u64::MAX - tx.id) as u64)
}

pub open spec fn size_of<T>(
    txs: Map<TxKey, PooledTx<T>>,
) -> spec_fn(TxKey) -> nat {
    |key: TxKey| txs[key].tx.size as nat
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

pub open spec fn is_ranked<T>(
    txs: Map<TxKey, PooledTx<T>>,
    ranked: Ranked<T>,
) -> bool {
    &&& txs.contains_key(ranked.stored.tx.key)
    &&& txs[ranked.stored.tx.key] == *ranked.stored
}

/// The map has exactly these transactions, each at its rank.
pub open spec fn is_order_of<T>(
    order: BTreeMap<Rank, Ranked<T>>,
    txs: Map<TxKey, PooledTx<T>>,
    ready: Set<TxKey>,
    base_fee: u64,
) -> bool {
    &&& btree_map_inv(&order)
    &&& forall|key: TxKey| #[trigger] txs.contains_key(key) ==> {
        let rank = rank(txs[key], base_fee);
        order@.contains_key(rank) && order@[rank].stored.tx.key == key
    }
    &&& forall|r: Rank| #[trigger] order@.contains_key(r) ==> is_entry(order@[r], txs, ready, r, base_fee)
    &&& order@.len() == txs.len()
}

pub open spec fn is_entry<T>(
    ranked: Ranked<T>,
    txs: Map<TxKey, PooledTx<T>>,
    ready: Set<TxKey>,
    r: Rank,
    base_fee: u64,
) -> bool {
    &&& is_ranked(txs, ranked)
    &&& r == rank(*ranked.stored, base_fee)
    &&& ranked.ready == ready.contains(ranked.stored.tx.key)
}

pub open spec fn listed_in<T>(order: Map<Rank, Ranked<T>>) -> Map<Rank, Listed> {
    order.map_values(|ranked: Ranked<T>| ranked.stored.tx.authorities.0)
}

pub open spec fn named_by<T>(
    txs: Map<TxKey, PooledTx<T>>,
    authority: Address,
) -> Set<TxKey> {
    txs.dom().filter(|key: TxKey| names(txs[key].tx, authority))
}

/// It is one of these keys, and the transactions with the others rank higher.
pub open spec fn is_lowest_of<T>(
    lowest: PooledTx<T>,
    txs: Map<TxKey, PooledTx<T>>,
    keys: Set<TxKey>,
    base_fee: u64,
) -> bool {
    &&& keys.contains(lowest.tx.key) && txs[lowest.tx.key] == lowest
    &&& forall|other: TxKey| #[trigger] keys.contains(other) && other != lowest.tx.key ==> ranks_below(
        lowest,
        txs[other],
        base_fee,
    )
}

impl<T, S> View for Subpool<T, S> {
    type V = Map<TxKey, PooledTx<T>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<T, S> Subpool<T, S> {
    pub closed spec fn ready(self) -> Set<TxKey> {
        self.ready@
    }
}

impl<T, S: BuildHasher + Default> Subpool<T, S> {
    pub closed spec fn wf(self, base_fee: u64) -> bool {
        &&& is_order_of(self.order, self@, self.ready(), base_fee)
        &&& self.size == sum(self@.dom(), size_of(self@))
        &&& self.authorities.wf()
        &&& self.authorities@ == listed_in(self.order@)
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
            is_lawful_key::<Address>(),
            builds_valid_hashers::<S>(),
        ensures
            forall|base_fee: u64| #[trigger] subpool.wf(base_fee),
            subpool@ == Map::<TxKey, PooledTx<T>>::empty(),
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
    pub fn list(&self, Ghost(base_fee): Ghost<u64>) -> (txs: Vec<&PooledTx<T>>)
        requires
            self.wf(base_fee),
        ensures
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).no_duplicates(),
            txs@.map_values(|tx: &PooledTx<T>| tx.tx.key).to_set() == self@.dom(),
            forall|i: int| 0 <= i < txs.len() ==> self@.contains_key((#[trigger] txs@[i]).tx.key) && self@[txs@[i].tx.key]
                == *txs@[i],
            forall|i: int, j: int| 0 <= i < j < txs.len() ==> ranks_below(*#[trigger] txs@[i], *#[trigger] txs@[j], base_fee),
    {
        let mut txs: Vec<&PooledTx<T>> = Vec::with_capacity(self.order.len());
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
            let keys = txs@.map_values(|tx: &PooledTx<T>| tx.tx.key);
            assert forall|i: int| 0 <= i < txs.len() implies self.order@.contains_key(*entries[i].0) && #[trigger] keys[i]
                == entries[i].1.stored.tx.key && *txs@[i] == *entries[i].1.stored by {}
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
            assert forall|i: int| 0 <= i < txs.len() implies self@.contains_key((#[trigger] txs@[i]).tx.key) && self@[txs@[i].tx.key]
                == *txs@[i] by {
                assert(keys[i] == entries[i].1.stored.tx.key);
            }
            assert forall|i: int, j: int| 0 <= i < j < txs.len() implies ranks_below(
                *#[trigger] txs@[i],
                *#[trigger] txs@[j],
                base_fee,
            ) by {
                assert(ranks[i].cmp_spec(&ranks[j]) is Less);
                assert(self.order@.contains_key(*entries[i].0) && self.order@.contains_key(*entries[j].0));
                assert(ranks[i] == rank(*txs@[i], base_fee) && ranks[j] == rank(*txs@[j], base_fee));
            }
        }
        txs
    }

    pub fn insert(&mut self, stored: &Arc<PooledTx<T>>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(stored.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != stored.id,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(stored.tx.key, **stored),
            final(self).ready() == if ready {
                old(self).ready().insert(stored.tx.key)
            } else {
                old(self).ready()
            },
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ranked = Ranked {
            stored: stored.clone(),
            ready,
        };
        self.put(rank, ranked, tx.size, Ghost(base_fee));
    }

    fn put(&mut self, rank: Rank, ranked: Ranked<T>, size: u64, Ghost(base_fee): Ghost<u64>)
        requires
            old(self).wf(base_fee),
            !old(self)@.contains_key(ranked.stored.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other)
                ==> old(self)@[other].id != ranked.stored.id,
            rank == self::rank(*ranked.stored, base_fee),
            size == ranked.stored.tx.size,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.insert(ranked.stored.tx.key, *ranked.stored),
            final(self).ready() == if ranked.ready {
                old(self).ready().insert(ranked.stored.tx.key)
            } else {
                old(self).ready()
            },
    {
        let ghost key = ranked.stored.tx.key;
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
        let ghost order = self.order@;
        self.authorities.insert(rank, &ranked.stored.tx.authorities.0);
        self.order.insert(rank, ranked);
        assert(listed_in(self.order@) =~= listed_in(order).insert(rank, ranked.stored.tx.authorities.0));
        self.size = self.size + size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(ready);
    }

    pub fn remove(&mut self, stored: &PooledTx<T>, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.tx.key),
            old(self)@[stored.tx.key] == *stored,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@.remove(stored.tx.key),
            final(self).ready() == old(self).ready().remove(stored.tx.key),
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee, tx.max_priority_fee, base_fee);
        self.pull(rank, tx.size, Ghost(stored.tx.key), Ghost(base_fee));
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
            ranked.stored.tx.key == key,
            is_ranked(old(self)@, ranked),
    {
        let ghost txs = self@.remove(key);
        proof {
            lemma_sum_remove(self@.dom(), size_of(self@), key);
            lemma_sum_same(txs.dom(), size_of(self@), size_of(txs));
            assert(txs.dom() =~= self@.dom().remove(key));
        }
        let ghost order = self.order@;
        let ranked = self.order.remove(&rank).unwrap();
        self.authorities.remove(rank, &ranked.stored.tx.authorities.0);
        assert(listed_in(self.order@) =~= listed_in(order).remove(rank));
        self.size = self.size - size as u128;
        self.txs = Ghost(txs);
        self.ready = Ghost(self.ready@.remove(key));
        ranked
    }

    /// Notes whether the transaction can execute right away.
    pub fn mark(&mut self, stored: &PooledTx<T>, ready: bool, base_fee: u64)
        requires
            old(self).wf(base_fee),
            old(self)@.contains_key(stored.tx.key),
            old(self)@[stored.tx.key] == *stored,
        ensures
            final(self).wf(base_fee),
            final(self)@ == old(self)@,
            final(self).ready() == if ready {
                old(self).ready().insert(stored.tx.key)
            } else {
                old(self).ready().remove(stored.tx.key)
            },
    {
        let tx = &stored.tx;
        let rank = rank_of(stored.id, tx.max_fee, tx.max_priority_fee, base_fee);
        let ghost order = self.order@;
        if let Some(ranked) = self.order.get_mut(&rank) {
            ranked.ready = ready;
        }
        assert(listed_in(self.order@) =~= listed_in(order));
        self.ready = Ghost(
            if ready {
                self.ready@.insert(stored.tx.key)
            } else {
                self.ready@.remove(stored.tx.key)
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
        let mut order: BTreeMap<Rank, Ranked<T>> = BTreeMap::new();
        let mut iter = self.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                self.wf(old_base_fee),
                forall|a: TxKey, b: TxKey| #[trigger] self@.contains_key(a) && #[trigger]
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
                    let rank = rank(self@[(#[trigger] entries[i]).1.stored.tx.key], base_fee);
                    order@.contains_key(rank) && order@[rank] == *entries[i].1
                },
                forall|r: Rank| #[trigger] order@.contains_key(r) ==> exists|i: int| 0 <= i < done
                    && #[trigger] rank(self@[entries[i].1.stored.tx.key], base_fee) == r,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            match iter.next() {
                Some((old_rank, ranked)) => {
                    let tx = &ranked.stored.tx;
                    let new_rank = rank_of(ranked.stored.id, tx.max_fee, tx.max_priority_fee, base_fee);
                    proof {
                        assert(entries[done] == (old_rank, ranked));
                        assert(self.order@.contains_key(*entries[done].0));
                        assert(new_rank == rank(self@[ranked.stored.tx.key], base_fee));
                        assert(!order@.contains_key(new_rank)) by {
                            if order@.contains_key(new_rank) {
                                let i = choose|i: int| 0 <= i < done && #[trigger] rank(
                                    self@[entries[i].1.stored.tx.key],
                                    base_fee,
                                ) == new_rank;
                                assert(self.order@.contains_key(*entries[i].0));
                                assert(self@[entries[i].1.stored.tx.key].id == self@[ranked.stored.tx.key].id);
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
                            < done && #[trigger] rank(self@[entries[i].1.stored.tx.key], base_fee) == r by {
                            if before.contains_key(r) {
                                let i = choose|i: int| 0 <= i < done - 1 && #[trigger] rank(
                                    self@[entries[i].1.stored.tx.key],
                                    base_fee,
                                ) == r;
                                assert(rank(self@[entries[i].1.stored.tx.key], base_fee) == r);
                            } else {
                                assert(rank(self@[entries[done - 1].1.stored.tx.key], base_fee) == r);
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
                order@.contains_key(rank) && order@[rank].stored.tx.key == key
            } by {
                let r = rank(self@[key], old_base_fee);
                assert(self.order@.contains_key(r));
                let i = entries.index_of((&r, &self.order@[r]));
                assert(entries[i].1.stored.tx.key == key);
            }
            assert forall|r: Rank| #[trigger] order@.contains_key(r) implies {
                let ranked = order@[r];
                &&& is_ranked(self@, ranked)
                &&& r == rank(*ranked.stored, base_fee)
                &&& ranked.ready == self.ready().contains(ranked.stored.tx.key)
            } by {
                let i = choose|i: int| 0 <= i < done && #[trigger] rank(self@[entries[i].1.stored.tx.key], base_fee) == r;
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
            self.authorities.insert(*rank, &ranked.stored.tx.authorities.0);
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
    pub fn lowest(&self, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(lowest) => is_lowest_of(**lowest, self@, self@.dom(), base_fee),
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
                        != ranked.stored.tx.key implies ranks_below(self@[ranked.stored.tx.key], self@[other], base_fee) by {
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
    pub fn lowest_of(&self, authority: &Address, Ghost(base_fee): Ghost<u64>) -> (lowest: Option<&Arc<PooledTx<T>>>)
        requires
            self.wf(base_fee),
        ensures
            match lowest {
                Some(lowest) => is_lowest_of(**lowest, self@, named_by(self@, *authority), base_fee),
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
                != lowest.tx.key implies ranks_below(**lowest, self@[other], base_fee) by {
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
                self.order@[r].stored.tx.key,
            ),
    {
        let ranks = ranks_of(self.authorities@, authority);
        let keys = named_by(self@, authority);
        let key_at = |r: Rank| self.order@[r].stored.tx.key;
        assert forall|r: Rank| #[trigger] self.order@.contains_key(r) implies names(self.order@[r].stored.tx, authority)
            == listed_in(self.order@)[r]@.contains(Some(authority)) by {
            lemma_names(self.order@[r].stored.tx.authorities, authority);
        }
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
pub open spec fn ids_distinct<T>(
    from: Map<TxKey, PooledTx<T>>,
    to: Map<TxKey, PooledTx<T>>,
) -> bool {
    &&& forall|a: TxKey, b: TxKey| #[trigger] from.contains_key(a) && #[trigger] to.contains_key(b) ==> a != b
        && from[a].id != to[b].id
    &&& forall|a: TxKey, b: TxKey| #[trigger] from.contains_key(a) && #[trigger] from.contains_key(b)
        && from[a].id == from[b].id ==> a == b
}

#[verifier::opaque]
pub open spec fn is_shifted<T>(
    from: Map<TxKey, PooledTx<T>>,
    from_after: Map<TxKey, PooledTx<T>>,
    to: Map<TxKey, PooledTx<T>>,
    to_after: Map<TxKey, PooledTx<T>>,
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

/// Moves the lane's transactions from start up to end between the subpools.
pub fn shift<T, S: BuildHasher + Default>(
    from: &mut Subpool<T, S>,
    to: &mut Subpool<T, S>,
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
            txs@[i].stored.tx.key == key && old(from)@.contains_key(key) && old(from)@[key] == *txs@[i].stored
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
                txs@[i].stored.tx.key == key && old(from)@.contains_key(key) && old(from)@[key] == *txs@[i].stored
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
        let rank = rank_of(entry.stored.id, tx.max_fee, tx.max_priority_fee, base_fee);
        let mut ranked = from.pull(rank, tx.size, Ghost(key), Ghost(base_fee));
        ranked.ready = entry.nonce == next;
        to.put(rank, ranked, tx.size, Ghost(base_fee));
        i = i + 1;
    }
}

} // verus!
