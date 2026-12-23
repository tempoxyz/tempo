//! How many pooled transactions name each authority.

use crate::spec::*;
use std::{
    collections::{HashMap, hash_map::Entry},
    hash::{BuildHasher, Hash},
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_eq::*,
    std_specs::{cmp::PartialEqSpec, hash::*},
};

verus! {

broadcast use {group_hash_axioms, group_laws_eq};

#[verifier::reject_recursive_types(S)]
pub struct Authorities<SequenceId, Address, T, S> {
    counts: HashMap<Address, usize, S>,
    txs: Ghost<Map<TxKey<SequenceId>, PooledTx<Address, T>>>,
}

/// Hash and Eq of the type behave, which Verus can't check for a type defined elsewhere.
pub open spec fn is_lawful_key<K: Eq + Hash>() -> bool {
    &&& obeys_key_model::<K>()
    &&& obeys_concrete_eq::<K>()
}

pub open spec fn named_by<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    authority: Address,
) -> Set<TxKey<SequenceId>> {
    txs.dom().filter(|key: TxKey<SequenceId>| names(txs[key].tx, authority))
}

pub proof fn lemma_named_by_insert<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    key: TxKey<SequenceId>,
    tx: PooledTx<Address, T>,
    authority: Address,
)
    requires
        !txs.contains_key(key),
    ensures
        named_by(txs.insert(key, tx), authority).len() == named_by(txs, authority).len() + if names(
            tx.tx,
            authority,
        ) {
            1int
        } else {
            0
        },
{
    let after = named_by(txs.insert(key, tx), authority);
    if names(tx.tx, authority) {
        assert(after =~= named_by(txs, authority).insert(key));
    } else {
        assert(after =~= named_by(txs, authority));
    }
}

pub proof fn lemma_named_by_remove<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    key: TxKey<SequenceId>,
    authority: Address,
)
    requires
        txs.contains_key(key),
    ensures
        named_by(txs, authority).len() == named_by(txs.remove(key), authority).len() + if names(
            txs[key].tx,
            authority,
        ) {
            1int
        } else {
            0
        },
{
    lemma_named_by_insert(txs.remove(key), key, txs[key], authority);
    assert(txs.remove(key).insert(key, txs[key]) =~= txs);
}

/// The authority is among the first listed ones.
fn is_listed<Address: Copy + Eq + Hash>(
    authorities: &[Option<Address>; 4],
    first: usize,
    authority: Address,
) -> (listed: bool)
    requires
        is_lawful_key::<Address>(),
        first <= 4,
    ensures
        listed == authorities@.subrange(0, first as int).contains(Some(authority)),
{
    for i in 0..first
        invariant
            is_lawful_key::<Address>(),
            first <= 4,
            forall|j: int| 0 <= j < i ==> authorities[j] != Some(authority),
    {
        proof {
            reveal(obeys_concrete_eq);
        }
        if let Some(other) = authorities[i] {
            if other == authority {
                assert(authorities@.subrange(0, first as int)[i as int] == Some(authority));
                return true;
            }
        }
    }
    false
}

impl<SequenceId, Address: Copy + Eq + Hash, T, S: BuildHasher + Default> Authorities<SequenceId, Address, T, S> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<Address>()
        &&& builds_valid_hashers::<S>()
        &&& hash_map_inv(&self.counts)
        &&& forall|a: Address| #[trigger] self.counts@.contains_key(a) <==> named_by(self@, a).len() > 0
        &&& forall|a: Address| #[trigger] self.counts@.contains_key(a) ==> self.counts@[a] == named_by(self@, a).len()
    }

    pub fn new() -> (authorities: Self)
        requires
            is_lawful_key::<Address>(),
            builds_valid_hashers::<S>(),
        ensures
            authorities.wf(),
            authorities@ == Map::<TxKey<SequenceId>, PooledTx<Address, T>>::empty(),
    {
        let authorities = Authorities { counts: HashMap::default(), txs: Ghost(Map::empty()) };
        assert forall|a: Address| #[trigger] named_by(authorities@, a).len() == 0 by {
            assert(named_by(authorities@, a) =~= Set::empty());
        }
        authorities
    }

    pub fn count(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == named_by(self@, *authority).len(),
    {
        match self.counts.get(authority) {
            Some(count) => *count,
            None => 0,
        }
    }

    /// The first authority of tx that has max transactions left once freed is gone.
    pub fn first_blocking(&self, tx: &Tx<Address, T>, freed: Option<&Tx<Address, T>>, max: usize) -> (index: Option<usize>)
        requires
            self.wf(),
            freed matches Some(freed) ==> forall|a: Address| #[trigger] names(*freed, a) ==> named_by(self@, a).len() > 0,
        ensures
            match index {
                Some(i) => i < 4 && blocks_without(self@, *tx, freed, max, i as int) && forall|j: int|
                    0 <= j < i ==> !blocks_without(self@, *tx, freed, max, j),
                None => forall|j: int| 0 <= j < 4 ==> !blocks_without(self@, *tx, freed, max, j),
            },
    {
        for i in 0..4usize
            invariant
                self.wf(),
                freed matches Some(freed) ==> forall|a: Address| #[trigger] names(*freed, a) ==> named_by(self@, a).len()
                    > 0,
                forall|j: int| 0 <= j < i ==> !blocks_without(self@, *tx, freed, max, j),
        {
            if let Some(authority) = tx.authorities[i] {
                let mut count = self.count(&authority);
                if let Some(freed) = freed {
                    if is_listed(&freed.authorities, 4, authority) {
                        assert(names(*freed, authority));
                        count = count - 1;
                    }
                    assert(freed.authorities@.subrange(0, 4) =~= freed.authorities@);
                }
                if count >= max {
                    return Some(i);
                }
            }
        }
        None
    }

    pub fn insert(&mut self, Ghost(key): Ghost<TxKey<SequenceId>>, tx: &Tx<Address, T>, Ghost(id): Ghost<u64>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(key),
            forall|a: Address| #[trigger] names(*tx, a) ==> named_by(old(self)@, a).len() < usize::MAX,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(key, PooledTx { tx: *tx, id }),
    {
        let ghost before = self@;
        for i in 0..4usize
            invariant
                self@ == before,
                is_lawful_key::<Address>(),
                builds_valid_hashers::<S>(),
                hash_map_inv(&self.counts),
                forall|a: Address| #[trigger] names(*tx, a) ==> named_by(before, a).len() < usize::MAX,
                forall|a: Address| #[trigger]
                    self.counts@.contains_key(a) <==> named_by(before, a).len() > 0
                        || tx.authorities@.subrange(0, i as int).contains(Some(a)),
                forall|a: Address| #[trigger]
                    self.counts@.contains_key(a) ==> self.counts@[a] == named_by(before, a).len()
                        + if tx.authorities@.subrange(0, i as int).contains(Some(a)) { 1int } else { 0 },
        {
            proof {
                lemma_prefix_contains(tx.authorities@, i as int);
            }
            if let Some(authority) = tx.authorities[i] {
                if !is_listed(&tx.authorities, i, authority) {
                    assert(names(*tx, authority)) by {
                        assert(tx.authorities@[i as int] == Some(authority));
                    }
                    match self.counts.entry(authority) {
                        Entry::Occupied(mut count) => {
                            let count = count.get_mut();
                            *count = *count + 1;
                        },
                        Entry::Vacant(count) => {
                            count.insert(1);
                        },
                    }
                }
            }
        }
        proof {
            assert(tx.authorities@.subrange(0, 4) =~= tx.authorities@);
            assert forall|a: Address| true implies #[trigger] named_by(before.insert(key, PooledTx { tx: *tx, id }), a).len()
                == named_by(before, a).len() + if names(*tx, a) { 1int } else { 0 } by {
                lemma_named_by_insert(before, key, PooledTx { tx: *tx, id }, a);
            }
            self.txs@ = before.insert(key, PooledTx { tx: *tx, id });
        }
    }

    pub fn remove(&mut self, Ghost(key): Ghost<TxKey<SequenceId>>, tx: &Tx<Address, T>)
        requires
            old(self).wf(),
            old(self)@.contains_key(key),
            old(self)@[key].tx == *tx,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(key),
    {
        let ghost before = self@;
        let ghost after = self@.remove(key);
        proof {
            assert forall|a: Address| true implies #[trigger] named_by(before, a).len()
                == named_by(after, a).len() + if names(*tx, a) { 1int } else { 0 } by {
                lemma_named_by_remove(before, key, a);
            }
        }
        for i in 0..4usize
            invariant
                self@ == before,
                is_lawful_key::<Address>(),
                builds_valid_hashers::<S>(),
                hash_map_inv(&self.counts),
                forall|a: Address| #[trigger] named_by(before, a).len()
                    == named_by(after, a).len() + if names(*tx, a) { 1int } else { 0 },
                forall|a: Address| #[trigger]
                    self.counts@.contains_key(a) <==> named_by(before, a).len() - (
                        if tx.authorities@.subrange(0, i as int).contains(Some(a)) { 1int } else { 0 }) > 0,
                forall|a: Address| #[trigger]
                    self.counts@.contains_key(a) ==> self.counts@[a] == named_by(before, a).len()
                        - if tx.authorities@.subrange(0, i as int).contains(Some(a)) { 1int } else { 0 },
        {
            proof {
                lemma_prefix_contains(tx.authorities@, i as int);
            }
            if let Some(authority) = tx.authorities[i] {
                if !is_listed(&tx.authorities, i, authority) {
                    assert(names(*tx, authority)) by {
                        assert(tx.authorities@[i as int] == Some(authority));
                    }
                    assert(named_by(before, authority).len() > 0);
                    assert(self.counts@.contains_key(authority));
                    if let Entry::Occupied(mut count) = self.counts.entry(authority) {
                        if *count.get() > 1 {
                            let count = count.get_mut();
                            *count = *count - 1;
                        } else {
                            count.remove();
                        }
                    }
                }
            }
        }
        proof {
            assert(tx.authorities@.subrange(0, 4) =~= tx.authorities@);
            self.txs@ = after;
        }
    }
}

impl<SequenceId, Address, T, S> View for Authorities<SequenceId, Address, T, S> {
    type V = Map<TxKey<SequenceId>, PooledTx<Address, T>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

/// The authority at this index has max transactions left once freed is gone.
pub open spec fn blocks_without<SequenceId, Address, T>(
    txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    tx: Tx<Address, T>,
    freed: Option<&Tx<Address, T>>,
    max: usize,
    index: int,
) -> bool {
    tx.authorities[index] matches Some(authority) && named_by(txs, authority).len() - (if freed is Some && names(
        *freed->0,
        authority,
    ) {
        1int
    } else {
        0
    }) >= max
}

proof fn lemma_prefix_contains<Address>(authorities: Seq<Option<Address>>, i: int)
    requires
        0 <= i < authorities.len(),
    ensures
        forall|a: Option<Address>| #[trigger] authorities.subrange(0, i + 1).contains(a)
            <==> authorities.subrange(0, i).contains(a) || a == authorities[i],
{
    assert(authorities.subrange(0, i + 1) =~= authorities.subrange(0, i).push(authorities[i]));
    assert forall|a: Option<Address>| authorities.subrange(0, i).contains(a) || a == authorities[i] implies #[trigger] authorities.subrange(
        0,
        i + 1,
    ).contains(a) by {
        if authorities.subrange(0, i).contains(a) {
            let j = authorities.subrange(0, i).index_of(a);
            assert(authorities.subrange(0, i + 1)[j] == a);
        } else {
            assert(authorities.subrange(0, i + 1)[i] == a);
        }
    }
}

} // verus!
