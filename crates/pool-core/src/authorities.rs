//! The ranks of each authority's transactions in a subpool.

#[cfg(verus_keep_ghost)]
use crate::lemmas::lemma_prefix_contains;
use crate::subpool::Rank;
use alloy_primitives::Address;
#[cfg(verus_keep_ghost)]
use std::hash::Hash;
use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    hash::BuildHasher,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::*,
    laws_eq::*,
    std_specs::{
        btree::*,
        cmp::{OrdSpec, PartialEqSpec},
        hash::*,
        iter::IteratorSpec,
    },
};

verus! {

broadcast use {group_hash_axioms, vstd::std_specs::btree::group_btree_axioms, group_laws_cmp, group_laws_eq};

/// The authorities a transaction lists.
pub type Listed = [Option<Address>; 4];

#[verifier::reject_recursive_types(S)]
pub struct Authorities<S> {
    ranks: HashMap<Address, Ranks, S>,
    listed: Ghost<Map<Rank, Listed>>,
}

/// Most authorities have one transaction, which needs no tree.
enum Ranks {
    One(Rank),
    Many(BTreeMap<Rank, ()>),
}

impl View for Ranks {
    type V = Set<Rank>;

    closed spec fn view(&self) -> Self::V {
        match self {
            Ranks::One(rank) => set![*rank],
            Ranks::Many(ranks) => ranks@.dom(),
        }
    }
}

impl Ranks {
    spec fn wf(self) -> bool {
        self@.len() > 0 && (self matches Ranks::Many(ranks) ==> btree_map_inv(&ranks))
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        match self {
            Ranks::One(_) => 1,
            Ranks::Many(ranks) => ranks.len(),
        }
    }

    fn lowest(&self) -> (lowest: Rank)
        requires
            self.wf(),
        ensures
            is_first(self@, lowest),
    {
        match self {
            Ranks::One(rank) => *rank,
            Ranks::Many(ranks) => {
                let mut iter = ranks.iter();
                let ghost entries = iter.remaining();
                proof {
                    let rank = self@.choose();
                    assert(ranks@.contains_key(rank));
                    assert(entries.contains((&rank, &ranks@[rank])));
                }
                let (lowest, _) = iter.next().unwrap();
                proof {
                    let sorted = entries.map_values(|kv: (&Rank, &())| *kv.0);
                    assert(entries[0].0 == lowest);
                    assert(ranks@.contains_key(*entries[0].0));
                    assert forall|other: Rank| #[trigger] self@.contains(other) && other != *lowest implies lowest.cmp_spec(
                        &other,
                    ) is Less by {
                        assert(entries.contains((&other, &ranks@[other])));
                        let i = entries.index_of((&other, &ranks@[other]));
                        assert(sorted[0].cmp_spec(&sorted[i]) is Less);
                    }
                }
                *lowest
            },
        }
    }

    fn insert(&mut self, rank: Rank)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank),
    {
        match self {
            Ranks::One(one) => {
                let one = *one;
                let mut ranks = BTreeMap::new();
                ranks.insert(one, ());
                ranks.insert(rank, ());
                assert(ranks@.dom() =~= set![one].insert(rank));
                *self = Ranks::Many(ranks);
            },
            Ranks::Many(ranks) => {
                ranks.insert(rank, ());
                assert(ranks@.dom() =~= old(self)@.insert(rank));
            },
        }
    }

    /// Whether this was the only one, which then stays.
    fn remove(&mut self, rank: Rank) -> (only: bool)
        requires
            old(self).wf(),
            old(self)@.contains(rank),
        ensures
            only ==> old(self)@ == set![rank],
            !only ==> final(self).wf() && final(self)@ == old(self)@.remove(rank),
    {
        match self {
            Ranks::One(_) => {
                assert(self@ =~= set![rank]);
                true
            },
            Ranks::Many(ranks) => {
                if ranks.len() == 1 {
                    proof {
                        assert(self@.remove(rank).len() == 0);
                        assert(self@ =~= set![rank]);
                    }
                    return true;
                }
                ranks.remove(&rank);
                assert(ranks@.dom() =~= old(self)@.remove(rank));
                false
            },
        }
    }
}

pub open spec fn is_first(ranks: Set<Rank>, rank: Rank) -> bool {
    &&& ranks.contains(rank)
    &&& forall|other: Rank| #[trigger] ranks.contains(other) && other != rank ==> rank.cmp_spec(&other) is Less
}

/// Hash and Eq of the type behave, which Verus can't check for a type defined elsewhere.
pub open spec fn is_lawful_key<K: Eq + Hash>() -> bool {
    &&& obeys_key_model::<K>()
    &&& obeys_concrete_eq::<K>()
}

/// The authority is among the first listed ones.
fn is_listed(authorities: &Listed, first: usize, authority: Address) -> (listed: bool)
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

spec fn has(ranks: Map<Address, Ranks>, a: Address, rank: Rank) -> bool {
    ranks.contains_key(a) && ranks[a]@.contains(rank)
}

spec fn all_valid(ranks: Map<Address, Ranks>) -> bool {
    forall|a: Address| #[trigger] ranks.contains_key(a) ==> ranks[a].wf()
}

/// The ranks of those that list the authority.
pub open spec fn ranks_of(listed: Map<Rank, Listed>, a: Address) -> Set<Rank> {
    listed.dom().filter(|rank: Rank| listed[rank]@.contains(Some(a)))
}

impl<S> View for Authorities<S> {
    type V = Map<Rank, Listed>;

    closed spec fn view(&self) -> Self::V {
        self.listed@
    }
}

impl<S: BuildHasher + Default> Authorities<S> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<Address>()
        &&& builds_valid_hashers::<S>()
        &&& hash_map_inv(&self.ranks)
        &&& all_valid(self.ranks@)
        &&& forall|a: Address, rank: Rank| #[trigger] has(self.ranks@, a, rank) <==> ranks_of(self@, a).contains(rank)
    }

    pub fn new() -> (authorities: Self)
        requires
            is_lawful_key::<Address>(),
            builds_valid_hashers::<S>(),
        ensures
            authorities.wf(),
            authorities@ == Map::<Rank, Listed>::empty(),
    {
        Authorities { ranks: HashMap::default(), listed: Ghost(Map::empty()) }
    }

    proof fn lemma_ranks(self, a: Address)
        requires
            self.wf(),
        ensures
            self.ranks@.contains_key(a) ==> self.ranks@[a]@ == ranks_of(self@, a),
            !self.ranks@.contains_key(a) ==> ranks_of(self@, a).len() == 0,
    {
        assert forall|rank: Rank| #[trigger] ranks_of(self@, a).contains(rank) <==> has(self.ranks@, a, rank) by {}
        if self.ranks@.contains_key(a) {
            assert(self.ranks@[a]@ =~= ranks_of(self@, a)) by {
                assert forall|rank: Rank| #[trigger] self.ranks@[a]@.contains(rank) <==> has(self.ranks@, a, rank) by {}
            }
        } else {
            assert(ranks_of(self@, a) =~= Set::empty());
        }
    }

    pub fn count(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == ranks_of(self@, *authority).len(),
    {
        proof {
            self.lemma_ranks(*authority);
        }
        match self.ranks.get(authority) {
            Some(ranks) => ranks.len(),
            None => 0,
        }
    }

    pub fn lowest(&self, authority: &Address) -> (lowest: Option<Rank>)
        requires
            self.wf(),
        ensures
            match lowest {
                Some(lowest) => is_first(ranks_of(self@, *authority), lowest),
                None => ranks_of(self@, *authority).len() == 0,
            },
    {
        proof {
            self.lemma_ranks(*authority);
        }
        match self.ranks.get(authority) {
            Some(ranks) => Some(ranks.lowest()),
            None => None,
        }
    }

    pub fn insert(&mut self, rank: Rank, authorities: &Listed)
        requires
            old(self).wf(),
            !old(self)@.contains_key(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank, *authorities),
    {
        let ghost before = self.ranks@;
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                is_lawful_key::<Address>(),
                builds_valid_hashers::<S>(),
                hash_map_inv(&self.ranks),
                all_valid(self.ranks@),
                forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> has(before, a, r) || r == rank
                    && authorities@.subrange(0, i as int).contains(Some(a)),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                let ghost mid = self.ranks@;
                match self.ranks.entry(authority) {
                    Entry::Occupied(mut entry) => {
                        entry.get_mut().insert(rank);
                    },
                    Entry::Vacant(entry) => {
                        entry.insert(Ranks::One(rank));
                    },
                }
                proof {
                    let now = self.ranks@;
                    assert forall|a: Address, r: Rank| #[trigger] has(now, a, r) <==> has(mid, a, r) || r == rank && a
                        == authority by {}
                }
            }
        }
        proof {
            let listed = self@.insert(rank, *authorities);
            assert(authorities@.subrange(0, 4) =~= authorities@);
            assert forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> ranks_of(listed, a).contains(r) by {
                assert(has(before, a, r) <==> ranks_of(old(self)@, a).contains(r));
            }
            self.listed@ = listed;
        }
    }

    pub fn remove(&mut self, rank: Rank, authorities: &Listed)
        requires
            old(self).wf(),
            old(self)@.contains_key(rank),
            old(self)@[rank] == *authorities,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(rank),
    {
        let ghost before = self.ranks@;
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                self@.contains_key(rank),
                self@[rank] == *authorities,
                is_lawful_key::<Address>(),
                builds_valid_hashers::<S>(),
                hash_map_inv(&self.ranks),
                all_valid(self.ranks@),
                forall|a: Address, r: Rank| #[trigger] has(before, a, r) <==> ranks_of(self@, a).contains(r),
                forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> has(before, a, r) && !(r == rank
                    && authorities@.subrange(0, i as int).contains(Some(a))),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                if !is_listed(authorities, i, authority) {
                    let ghost mid = self.ranks@;
                    proof {
                        assert(authorities@[i as int] == Some(authority));
                        assert(has(before, authority, rank));
                        assert(has(mid, authority, rank));
                    }
                    if let Entry::Occupied(mut entry) = self.ranks.entry(authority) {
                        if entry.get_mut().remove(rank) {
                            entry.remove();
                        }
                    }
                    proof {
                        let now = self.ranks@;
                        assert forall|a: Address, r: Rank| #[trigger] has(now, a, r) <==> has(mid, a, r) && !(r == rank && a
                            == authority) by {}
                    }
                }
            }
        }
        proof {
            let listed = self@.remove(rank);
            assert(authorities@.subrange(0, 4) =~= authorities@);
            assert forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> ranks_of(listed, a).contains(r) by {
                assert(has(before, a, r) <==> ranks_of(old(self)@, a).contains(r));
            }
            self.listed@ = listed;
        }
    }

    /// Forgets all, but keeps the memory.
    pub fn clear(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == Map::<Rank, Listed>::empty(),
    {
        self.ranks.clear();
        self.listed = Ghost(Map::empty());
    }
}

} // verus!
