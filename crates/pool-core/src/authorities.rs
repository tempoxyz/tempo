//! The ranks of each authority's transactions in a subpool.

use crate::subpool::Rank;
#[cfg(verus_keep_ghost)]
use crate::{lemmas::lemma_prefix_contains, spec::trusted::*};
use alloy_primitives::{Address, map::FbBuildHasher};
use std::collections::{BTreeMap, HashMap, hash_map::Entry};
#[cfg(verus_keep_ghost)]
use std::hash::Hash;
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

pub struct AuthorityIndex {
    ranks: HashMap<Address, Ranks, FbBuildHasher<20>>,
    listed: Ghost<Map<Rank, Listed>>,
}

/// For a few, a sorted list is much cheaper to add to than a tree.
enum Ranks {
    One(Rank),
    Few(Few),
    Many(Box<Tree>),
}

/// From the highest to the lowest. With equal tips a new one is the lowest.
struct Few(Vec<Rank>);

/// An authority with more transactions than this gets a tree.
const MAX_FEW: usize = 128;

/// A block's transactions are removed while a builder waits, so a removal only notes the rank as
/// gone. The next insertion takes those out of the tree.
struct Tree {
    ranks: BTreeMap<Rank, ()>,
    gone: Vec<Rank>,
}

/// Bounds how many gone ranks a search for the lowest one skips.
const MAX_GONE: usize = 64;

impl View for Tree {
    type V = Set<Rank>;

    closed spec fn view(&self) -> Self::V {
        self.ranks@.dom().difference(self.gone@.to_set())
    }
}

impl View for Few {
    type V = Set<Rank>;

    closed spec fn view(&self) -> Self::V {
        self.0@.to_set()
    }
}

impl View for Ranks {
    type V = Set<Rank>;

    closed spec fn view(&self) -> Self::V {
        match self {
            Ranks::One(rank) => set![*rank],
            Ranks::Few(few) => few@,
            Ranks::Many(tree) => tree@,
        }
    }
}

/// Whether the rank is in the list.
fn is_in(ranks: &Vec<Rank>, rank: &Rank) -> (found: bool)
    ensures
        found == ranks@.contains(*rank),
{
    for i in 0..ranks.len()
        invariant
            forall|j: int| 0 <= j < i ==> ranks@[j] != *rank,
    {
        if ranks[i].1 == rank.1 && ranks[i].0 == rank.0 {
            assert(ranks@[i as int] == *rank);
            return true;
        }
    }
    false
}

impl Tree {
    spec fn wf(self) -> bool {
        &&& btree_map_inv(&self.ranks)
        &&& self.gone@.no_duplicates()
        &&& forall|rank: Rank| #[trigger] self.gone@.contains(rank) ==> self.ranks@.contains_key(rank)
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        proof {
            let gone = self.gone@.to_set();
            self.gone@.unique_seq_to_set();
            vstd::set_lib::lemma_set_disjoint_lens(self@, gone);
            assert(self@.union(gone) =~= self.ranks@.dom());
        }
        self.ranks.len() - self.gone.len()
    }

    fn lowest(&self) -> (lowest: Rank)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_first(self@, lowest),
    {
        let mut iter = self.ranks.iter();
        let ghost entries = iter.remaining();
        let ghost mut skipped: int = 0;
        proof {
            let sorted = entries.map_values(|kv: (&Rank, &())| *kv.0);
            assert forall|i: int, j: int| 0 <= i < j < entries.len() implies (#[trigger] entries[i]).0.cmp_spec(
                (#[trigger] entries[j]).0,
            ) is Less by {
                assert(sorted[i].cmp_spec(&sorted[j]) is Less);
            }
        }
        loop
            invariant
                self.wf(),
                self@.len() > 0,
                iter.obeys_prophetic_iter_laws(),
                0 <= skipped <= entries.len(),
                iter.remaining() =~= entries.skip(skipped),
                forall|i: int, j: int| 0 <= i < j < entries.len() ==> (#[trigger] entries[i]).0.cmp_spec(
                    (#[trigger] entries[j]).0,
                ) is Less,
                forall|i: int| 0 <= i < entries.len() ==> self.ranks@.contains_key(*(#[trigger] entries[i]).0),
                forall|r: Rank| #[trigger] self.ranks@.contains_key(r) ==> entries.contains((&r, &self.ranks@[r])),
                forall|i: int| 0 <= i < skipped ==> self.gone@.contains(*(#[trigger] entries[i]).0),
            decreases entries.len() - skipped,
        {
            proof {
                if skipped == entries.len() {
                    let rank = self@.choose();
                    assert(self@.contains(rank));
                    assert(self.ranks@.contains_key(rank));
                    let i = entries.index_of((&rank, &self.ranks@[rank]));
                    assert(self.gone@.contains(*entries[i].0));
                }
            }
            let (rank, _) = iter.next().unwrap();
            assert(*entries[skipped].0 == *rank);
            if !is_in(&self.gone, rank) {
                proof {
                    assert forall|other: Rank| #[trigger] self@.contains(other) && other != *rank implies rank.cmp_spec(
                        &other,
                    ) is Less by {
                        assert(self.ranks@.contains_key(other));
                        let i = entries.index_of((&other, &self.ranks@[other]));
                        assert(*entries[i].0 == other);
                        assert(i > skipped);
                    }
                }
                return *rank;
            }
            proof {
                skipped = skipped + 1;
            }
        }
    }

    /// Takes the gone ranks out of the tree.
    fn clean(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@,
            final(self).gone@.len() == 0,
    {
        loop
            invariant
                self.wf(),
                self@ == old(self)@,
            ensures
                self.gone@.len() == 0,
            decreases self.gone@.len(),
        {
            let ghost gone = self.gone@;
            let ghost ranks = self.ranks@;
            let Some(rank) = self.gone.pop() else {
                break ;
            };
            proof {
                assert(gone =~= self.gone@.push(rank));
                assert(gone.contains(rank));
                assert forall|r: Rank| #[trigger] gone.contains(r) <==> self.gone@.contains(r) || r == rank by {
                    if self.gone@.contains(r) {
                        assert(gone[self.gone@.index_of(r)] == r);
                    }
                }
                assert(!self.gone@.contains(rank)) by {
                    if self.gone@.contains(rank) {
                        assert(gone[self.gone@.index_of(rank)] == gone[gone.len() - 1]);
                    }
                }
            }
            self.ranks.remove(&rank);
            proof {
                assert forall|r: Rank| #[trigger] self.gone@.contains(r) implies self.ranks@.contains_key(r) by {
                    assert(gone.contains(r));
                    assert(ranks.contains_key(r));
                }
                assert(ranks.dom().difference(gone.to_set()) == old(self)@);
                assert forall|r: Rank| #[trigger] self@.contains(r) <==> old(self)@.contains(r) by {
                    assert(gone.to_set().contains(r) <==> gone.contains(r));
                    assert(self.gone@.to_set().contains(r) <==> self.gone@.contains(r));
                }
                assert(self@ =~= old(self)@);
            }
        }
        self.gone = Vec::new();
        assert(self@ =~= old(self)@);
    }

    fn insert(&mut self, rank: Rank)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank),
    {
        self.clean();
        self.ranks.insert(rank, ());
        assert(self@ =~= old(self)@.insert(rank));
    }

    fn remove(&mut self, rank: Rank)
        requires
            old(self).wf(),
            old(self)@.contains(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(rank),
    {
        let ghost gone = self.gone@;
        self.gone.push(rank);
        proof {
            assert forall|r: Rank| #[trigger] self.gone@.contains(r) <==> gone.contains(r) || r == rank by {
                if gone.contains(r) {
                    assert(self.gone@[gone.index_of(r)] == r);
                }
                assert(self.gone@[gone.len() as int] == rank);
            }
            assert(self@ =~= old(self)@.remove(rank));
        }
        if self.gone.len() >= MAX_GONE {
            self.clean();
        }
    }
}

spec fn is_above(rank: Rank, other: Rank) -> bool {
    other.cmp_spec(&rank) is Less
}

impl Few {
    spec fn wf(self) -> bool {
        forall|i: int, j: int| 0 <= i < j < self.0.len() ==> is_above(#[trigger] self.0@[i], #[trigger] self.0@[j])
    }

    proof fn lemma_no_duplicates(self)
        requires
            self.wf(),
        ensures
            self.0@.no_duplicates(),
            self@.len() == self.0.len(),
    {
        assert forall|i: int, j: int| 0 <= i < j < self.0.len() implies self.0@[i] != self.0@[j] by {
            assert(is_above(self.0@[i], self.0@[j]));
        }
        self.0@.unique_seq_to_set();
    }

    fn new(one: Rank, other: Rank) -> (few: Self)
        requires
            one != other,
        ensures
            few.wf(),
            few@ == set![one].insert(other),
    {
        let mut few = Few(Vec::with_capacity(4));
        few.0.push(one);
        assert(few@ =~= set![one]) by {
            assert(few.0@[0] == one);
        }
        few.insert(other);
        few
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        proof {
            self.lemma_no_duplicates();
        }
        self.0.len()
    }

    fn lowest(&self) -> (lowest: Rank)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_first(self@, lowest),
    {
        proof {
            self.lemma_no_duplicates();
        }
        self.0[self.0.len() - 1]
    }

    fn insert(&mut self, rank: Rank)
        requires
            old(self).wf(),
            !old(self)@.contains(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank),
    {
        let ghost ranks = self.0@;
        let mut i = self.0.len();
        while i > 0 && self.0[i - 1] < rank
            invariant
                self.0@ == ranks,
                self.wf(),
                i <= ranks.len(),
                forall|j: int| i <= j < ranks.len() ==> (#[trigger] ranks[j]).cmp_spec(&rank) is Less,
            decreases i,
        {
            i = i - 1;
        }
        proof {
            assert forall|j: int| 0 <= j < i implies is_above(#[trigger] ranks[j], rank) by {
                assert(ranks.contains(ranks[j]));
                assert(ranks.contains(ranks[i - 1]));
            }
        }
        self.0.insert(i, rank);
        proof {
            let from = |j: int| if j < i { j } else { j - 1 };
            assert forall|j: int| 0 <= j < self.0.len() && j != i implies #[trigger] self.0@[j] == ranks[from(j)] by {}
            assert forall|r: Rank| #[trigger] self.0@.contains(r) <==> ranks.contains(r) || r == rank by {
                if ranks.contains(r) {
                    let j = ranks.index_of(r);
                    assert(self.0@[if j < i { j } else { j + 1 }] == r);
                }
                assert(self.0@[i as int] == rank);
            }
            assert(self@ =~= old(self)@.insert(rank));
        }
    }

    fn remove(&mut self, rank: Rank)
        requires
            old(self).wf(),
            old(self)@.contains(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(rank),
    {
        let ghost ranks = self.0@;
        proof {
            self.lemma_no_duplicates();
        }
        // An eviction takes the last one, and a block mostly the first ones.
        let last = self.0.len() - 1;
        let mut i = 0;
        if self.0[last].1 == rank.1 && self.0[last].0 == rank.0 {
            i = last;
        } else {
            while self.0[i].1 != rank.1 || self.0[i].0 != rank.0
                invariant
                    self.0@ == ranks,
                    ranks.contains(rank),
                    i < self.0.len(),
                    forall|j: int| 0 <= j < i ==> ranks[j] != rank,
                decreases ranks.len() - i,
            {
                proof {
                    assert(ranks[i as int] != rank);
                    assert(ranks.index_of(rank) > i);
                }
                i = i + 1;
            }
        }
        self.0.remove(i);
        proof {
            assert forall|r: Rank| #[trigger] self.0@.contains(r) <==> ranks.contains(r) && r != rank by {
                if self.0@.contains(r) {
                    let j = self.0@.index_of(r);
                    assert(r == ranks[if j < i { j } else { j + 1 }]);
                }
                if ranks.contains(r) && r != rank {
                    let j = ranks.index_of(r);
                    assert(self.0@[if j < i { j } else { j - 1 }] == r);
                }
            }
            assert(self@ =~= old(self)@.remove(rank));
        }
    }

    /// Puts them in a tree.
    fn sort(&self) -> (tree: Tree)
        ensures
            tree.wf(),
            tree@ == self@,
    {
        let mut ranks = BTreeMap::new();
        for i in 0..self.0.len()
            invariant
                btree_map_inv(&ranks),
                forall|r: Rank| #[trigger] ranks@.contains_key(r) <==> self.0@.take(i as int).contains(r),
        {
            let ghost done = self.0@.take(i as int);
            ranks.insert(self.0[i], ());
            proof {
                let now = self.0@.take(i + 1);
                assert(now =~= done.push(self.0@[i as int]));
                assert forall|r: Rank| #[trigger] now.contains(r) <==> done.contains(r) || r == self.0@[i as int] by {
                    if done.contains(r) {
                        assert(now[done.index_of(r)] == r);
                    }
                    assert(now[i as int] == self.0@[i as int]);
                }
            }
        }
        let tree = Tree { ranks, gone: Vec::new() };
        assert(self.0@.take(self.0.len() as int) =~= self.0@);
        assert(tree@ =~= self@);
        tree
    }
}

impl Ranks {
    spec fn wf(self) -> bool {
        &&& self@.len() > 0
        &&& self matches Ranks::Few(few) ==> few.wf()
        &&& self matches Ranks::Many(tree) ==> tree.wf()
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        match self {
            Ranks::One(_) => 1,
            Ranks::Few(few) => few.len(),
            Ranks::Many(tree) => tree.len(),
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
            Ranks::Few(few) => few.lowest(),
            Ranks::Many(tree) => tree.lowest(),
        }
    }

    fn insert(&mut self, rank: Rank)
        requires
            old(self).wf(),
            !old(self)@.contains(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank),
    {
        match self {
            Ranks::One(one) => {
                *self = Ranks::Few(Few::new(*one, rank));
            },
            Ranks::Few(few) => {
                if few.0.len() < MAX_FEW {
                    few.insert(rank);
                } else {
                    let mut tree = few.sort();
                    tree.insert(rank);
                    *self = Ranks::Many(Box::new(tree));
                }
            },
            Ranks::Many(tree) => {
                tree.insert(rank);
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
            Ranks::Few(few) => {
                if few.len() == 1 {
                    proof {
                        assert(self@.remove(rank).len() == 0);
                        assert(self@ =~= set![rank]);
                    }
                    return true;
                }
                few.remove(rank);
                false
            },
            Ranks::Many(tree) => {
                if tree.len() == 1 {
                    proof {
                        assert(self@.remove(rank).len() == 0);
                        assert(self@ =~= set![rank]);
                    }
                    return true;
                }
                tree.remove(rank);
                false
            },
        }
    }
}

spec fn ranks_in(ranks: Option<Ranks>) -> Set<Rank> {
    match ranks {
        Some(ranks) => ranks@,
        None => Set::empty(),
    }
}

/// Moves the ranks from start up to end from one set to the other.
fn move_ranks(from: Ranks, to: Option<Ranks>, ranks: &Vec<Rank>, start: usize, end: usize) -> (moved: (Option<Ranks>, Ranks))
    requires
        from.wf(),
        to matches Some(to) ==> to.wf(),
        start < end <= ranks.len(),
        ranks@.no_duplicates(),
        forall|r: Rank| #[trigger] ranks@.subrange(start as int, end as int).to_set().contains(r) ==> from@.contains(r)
            && !ranks_in(to).contains(r),
    ensures
        moved.0 matches Some(rest) ==> rest.wf(),
        ranks_in(moved.0) == from@.difference(ranks@.subrange(start as int, end as int).to_set()),
        moved.1.wf(),
        moved.1@ == ranks_in(to).union(ranks@.subrange(start as int, end as int).to_set()),
{
    let ghost run = ranks@.subrange(start as int, end as int);
    proof {
        assert(run.no_duplicates());
        run.unique_seq_to_set();
    }
    if to.is_none() && from.len() == end - start {
        // They are all it has.
        proof {
            vstd::set_lib::lemma_subset_equality(run.to_set(), from@);
            assert(from@.difference(run.to_set()) =~= Set::empty());
            assert(Set::<Rank>::empty().union(run.to_set()) =~= from@);
        }
        return (None, from);
    }
    let ghost to_before = ranks_in(to);
    let ghost from_before = from@;
    let mut rest = Some(from);
    let mut more = to;
    let mut i = start;
    proof {
        assert(ranks@.subrange(start as int, start as int).to_set() =~= Set::empty());
        assert(from_before.difference(Set::empty()) =~= from_before);
        assert(to_before.union(Set::empty()) =~= to_before);
    }
    while i < end
        invariant
            start <= i <= end <= ranks.len(),
            i == start ==> rest is Some,
            i > start ==> more is Some,
            ranks@.no_duplicates(),
            run == ranks@.subrange(start as int, end as int),
            forall|r: Rank| #[trigger] run.to_set().contains(r) ==> from_before.contains(r) && !to_before.contains(r),
            rest matches Some(rest) ==> rest.wf(),
            more matches Some(more) ==> more.wf(),
            ranks_in(rest) == from_before.difference(ranks@.subrange(start as int, i as int).to_set()),
            ranks_in(more) == to_before.union(ranks@.subrange(start as int, i as int).to_set()),
        decreases end - i,
    {
        let rank = ranks[i];
        proof {
            let done = ranks@.subrange(start as int, i as int);
            assert(ranks@.subrange(start as int, i + 1) =~= done.push(rank));
            assert(done.push(rank).to_set() =~= done.to_set().insert(rank)) by {
                assert forall|r: Rank| #[trigger] done.push(rank).contains(r) <==> done.contains(r) || r == rank by {
                    if done.contains(r) {
                        assert(done.push(rank)[done.index_of(r)] == r);
                    }
                    assert(done.push(rank)[done.len() as int] == rank);
                }
            }
            assert(run[i - start] == rank);
            assert(run.to_set().contains(rank));
            assert(!done.to_set().contains(rank)) by {
                if done.contains(rank) {
                    let j = done.index_of(rank);
                    assert(ranks@[start + j] == ranks@[i as int]);
                }
            }
            assert(from_before.difference(done.to_set()).contains(rank));
            assert(from_before.difference(done.to_set()).remove(rank) =~= from_before.difference(done.to_set().insert(rank)));
            assert(to_before.union(done.to_set()).insert(rank) =~= to_before.union(done.to_set().insert(rank)));
        }
        let mut left = rest.unwrap();
        if left.remove(rank) {
            rest = None;
            assert(set![rank].remove(rank) =~= Set::empty());
        } else {
            rest = Some(left);
        }
        more = Some(
            match more {
                Some(mut more) => {
                    more.insert(rank);
                    more
                },
                None => {
                    assert(Set::<Rank>::empty().insert(rank) =~= set![rank]);
                    assert(set![rank].len() == 1);
                    Ranks::One(rank)
                },
            },
        );
        i = i + 1;
    }
    (rest, more.unwrap())
}

/// Whether they are the same, in the same order.
pub fn is_same(a: &Listed, b: &Listed) -> (same: bool)
    requires
        keys_are_lawful(),
    ensures
        same ==> *a == *b,
{
    for i in 0..4usize
        invariant
            keys_are_lawful(),
            forall|j: int| 0 <= j < i ==> a[j] == b[j],
    {
        proof {
            reveal(obeys_concrete_eq);
        }
        match (a[i], b[i]) {
            (None, None) => {},
            (Some(one), Some(other)) if one == other => {},
            _ => {
                return false;
            },
        }
    }
    assert(a@ =~= b@);
    true
}

pub open spec fn is_first(ranks: Set<Rank>, rank: Rank) -> bool {
    &&& ranks.contains(rank)
    &&& forall|other: Rank| #[trigger] ranks.contains(other) && other != rank ==> rank.cmp_spec(&other) is Less
}

/// The authority is among the first listed ones.
fn is_listed(authorities: &Listed, first: usize, authority: Address) -> (listed: bool)
    requires
        keys_are_lawful(),
        first <= 4,
    ensures
        listed == authorities@.subrange(0, first as int).contains(Some(authority)),
{
    for i in 0..first
        invariant
            keys_are_lawful(),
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

spec fn is_at(authorities: Listed, i: int, a: Address) -> bool {
    authorities@[i] == Some(a)
}

spec fn has_most(ranks: Map<Address, Ranks>, a: Address, most: usize) -> bool {
    ranks.contains_key(a) && ranks[a]@.len() <= most
}

spec fn all_valid(ranks: Map<Address, Ranks>) -> bool {
    forall|a: Address| #[trigger] ranks.contains_key(a) ==> ranks[a].wf()
}

/// The ranks of those that list the authority.
pub open spec fn ranks_of(listed: Map<Rank, Listed>, a: Address) -> Set<Rank> {
    listed.dom().filter(|rank: Rank| listed[rank]@.contains(Some(a)))
}

impl View for AuthorityIndex {
    type V = Map<Rank, Listed>;

    closed spec fn view(&self) -> Self::V {
        self.listed@
    }
}

impl AuthorityIndex {
    pub closed spec fn wf(self) -> bool {
        &&& keys_are_lawful()
        &&& hash_map_inv(&self.ranks)
        &&& all_valid(self.ranks@)
        &&& forall|a: Address, rank: Rank| #[trigger] has(self.ranks@, a, rank) <==> ranks_of(self@, a).contains(rank)
    }

    pub proof fn lemma_lawful(self)
        requires
            self.wf(),
        ensures
            keys_are_lawful(),
    {
    }

    pub fn new() -> (authorities: Self)
        requires
            keys_are_lawful(),
        ensures
            authorities.wf(),
            authorities@ == Map::<Rank, Listed>::empty(),
    {
        AuthorityIndex { ranks: HashMap::default(), listed: Ghost(Map::empty()) }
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

    #[inline]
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

    /// Returns the most ranks that any of its authorities now has.
    #[inline(always)]
    pub fn insert(&mut self, rank: Rank, authorities: &Listed) -> (most: usize)
        requires
            old(self).wf(),
            !old(self)@.contains_key(rank),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(rank, *authorities),
            forall|a: Address| #[trigger] authorities@.contains(Some(a)) ==> ranks_of(final(self)@, a).len() <= most,
    {
        let ghost before = self.ranks@;
        let mut most = 1usize;
        assert forall|a: Address| !(#[trigger] has(before, a, rank)) by {
            assert(!ranks_of(self@, a).contains(rank));
        }
        for i in 0..4usize
            invariant
                1 <= most,
                forall|a: Address| !(#[trigger] has(before, a, rank)),
                forall|a: Address, j: int| 0 <= j < i && #[trigger] is_at(*authorities, j, a) ==> has_most(self.ranks@, a, most),
                self@ == old(self)@,
                keys_are_lawful(),
                hash_map_inv(&self.ranks),
                all_valid(self.ranks@),
                forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> has(before, a, r) || r == rank
                    && authorities@.subrange(0, i as int).contains(Some(a)),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            let ghost start = self.ranks@;
            let ghost start_most = most;
            if let Some(authority) = authorities[i] {
                let ghost mid = self.ranks@;
                let again = is_listed(authorities, i, authority);
                proof {
                    assert(has(mid, authority, rank) == again);
                    if again {
                        let j = authorities@.subrange(0, i as int).index_of(Some(authority));
                        assert(is_at(*authorities, j, authority));
                    }
                }
                if !again {
                    match self.ranks.entry(authority) {
                        Entry::Occupied(mut entry) => {
                            let ranks = entry.get_mut();
                            ranks.insert(rank);
                            let len = ranks.len();
                            if len > most {
                                most = len;
                            }
                        },
                        Entry::Vacant(entry) => {
                            entry.insert(Ranks::One(rank));
                        },
                    }
                }
                proof {
                    let now = self.ranks@;
                    assert forall|a: Address, r: Rank| #[trigger] has(now, a, r) <==> has(mid, a, r) || r == rank && a
                        == authority by {}
                    assert(now.contains_key(authority));
                    if !mid.contains_key(authority) {
                        assert(now[authority]@ == Set::<Rank>::empty().insert(rank));
                        assert(now[authority]@.len() == 1);
                    }
                    assert(has_most(now, authority, most));
                    assert(now =~= mid.insert(authority, now[authority]));
                }
            }
            proof {
                assert forall|a: Address, j: int| 0 <= j < i + 1 && #[trigger] is_at(*authorities, j, a) implies has_most(
                    self.ranks@,
                    a,
                    most,
                ) by {
                    if Some(a) != authorities@[i as int] {
                        assert(has_most(start, a, start_most));
                        assert(self.ranks@[a] == start[a]);
                    }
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
            assert forall|a: Address| #[trigger] authorities@.contains(Some(a)) implies ranks_of(self@, a).len() <= most by {
                let j = authorities@.index_of(Some(a));
                assert(is_at(*authorities, j, a));
                assert(has_most(self.ranks@, a, most));
                self.lemma_ranks(a);
            }
        }
        most
    }

    #[inline]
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
                keys_are_lawful(),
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

    /// Moves these ranks, which all list the same authorities, to another index.
    pub fn move_to(&mut self, to: &mut Self, ranks: &Vec<Rank>, start: usize, end: usize, authorities: &Listed)
        requires
            old(self).wf(),
            old(to).wf(),
            start < end <= ranks.len(),
            ranks@.no_duplicates(),
            forall|i: int| start <= i < end ==> old(self)@.contains_key(#[trigger] ranks@[i]) && old(self)@[ranks@[i]]
                == *authorities && !old(to)@.contains_key(ranks@[i]),
        ensures
            final(self).wf(),
            final(to).wf(),
            final(self)@ == old(self)@.remove_keys(ranks@.subrange(start as int, end as int).to_set()),
            final(to)@ == old(to)@.union_prefer_right(
                old(self)@.restrict(ranks@.subrange(start as int, end as int).to_set()),
            ),
    {
        let ghost before = self.ranks@;
        let ghost to_before = to.ranks@;
        let ghost run = ranks@.subrange(start as int, end as int);
        let ghost moved = run.to_set();
        proof {
            assert forall|r: Rank| #[trigger] moved.contains(r) implies self@.contains_key(r) && self@[r] == *authorities
                && !to@.contains_key(r) by {
                let j = run.index_of(r);
                assert(run[j] == ranks@[start + j]);
            }
            assert(moved.contains(run[0]));
        }
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                to@ == old(to)@,
                start < end <= ranks.len(),
                ranks@.no_duplicates(),
                run == ranks@.subrange(start as int, end as int),
                moved == run.to_set(),
                forall|r: Rank| #[trigger] moved.contains(r) ==> self@.contains_key(r) && self@[r] == *authorities
                    && !to@.contains_key(r),
                keys_are_lawful(),
                hash_map_inv(&self.ranks),
                hash_map_inv(&to.ranks),
                all_valid(self.ranks@),
                all_valid(to.ranks@),
                forall|a: Address, r: Rank| #[trigger] has(before, a, r) <==> ranks_of(self@, a).contains(r),
                forall|a: Address, r: Rank| #[trigger] has(to_before, a, r) <==> ranks_of(to@, a).contains(r),
                forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> has(before, a, r) && !(moved.contains(r)
                    && authorities@.subrange(0, i as int).contains(Some(a))),
                forall|a: Address, r: Rank| #[trigger] has(to.ranks@, a, r) <==> has(to_before, a, r) || moved.contains(r)
                    && authorities@.subrange(0, i as int).contains(Some(a)),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                if !is_listed(authorities, i, authority) {
                    let ghost mid = self.ranks@;
                    let ghost to_mid = to.ranks@;
                    proof {
                        assert(authorities@[i as int] == Some(authority));
                        assert forall|r: Rank| #[trigger] moved.contains(r) implies has(mid, authority, r) && !(has(
                            to_mid,
                            authority,
                            r,
                        )) by {
                            assert(has(before, authority, r));
                            assert(!(has(to_before, authority, r)));
                        }
                        assert(moved.contains(run[0]));
                        assert(has(mid, authority, run[0]));
                    }
                    let from_ranks = self.ranks.remove(&authority).unwrap();
                    let to_ranks = to.ranks.remove(&authority);
                    let (rest, more) = move_ranks(from_ranks, to_ranks, ranks, start, end);
                    let ghost left = ranks_in(rest);
                    assert(left == mid[authority]@.difference(moved));
                    if let Some(rest) = rest {
                        self.ranks.insert(authority, rest);
                    }
                    to.ranks.insert(authority, more);
                    proof {
                        let now = self.ranks@;
                        let to_now = to.ranks@;
                        assert forall|a: Address, r: Rank| #[trigger] has(now, a, r) <==> has(mid, a, r) && !(moved.contains(r)
                            && a == authority) by {
                            if a != authority {
                                assert(now.contains_key(a) == mid.contains_key(a));
                            } else {
                                assert(has(now, a, r) <==> left.contains(r));
                                assert(has(mid, a, r) <==> mid[a]@.contains(r));
                            }
                        }
                        assert forall|a: Address, r: Rank| #[trigger] has(to_now, a, r) <==> has(to_mid, a, r) || moved.contains(r)
                            && a == authority by {
                            if a != authority {
                                assert(to_now.contains_key(a) == to_mid.contains_key(a));
                            }
                        }
                    }
                }
            }
        }
        proof {
            let listed = self@.remove_keys(moved);
            let to_listed = to@.union_prefer_right(self@.restrict(moved));
            assert(authorities@.subrange(0, 4) =~= authorities@);
            assert forall|a: Address, r: Rank| #[trigger] has(self.ranks@, a, r) <==> ranks_of(listed, a).contains(r) by {
                assert(has(before, a, r) <==> ranks_of(old(self)@, a).contains(r));
            }
            assert forall|a: Address, r: Rank| #[trigger] has(to.ranks@, a, r) <==> ranks_of(to_listed, a).contains(r) by {
                assert(has(to_before, a, r) <==> ranks_of(old(to)@, a).contains(r));
            }
            self.listed@ = listed;
            to.listed@ = to_listed;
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
