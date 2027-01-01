//! Each authority's transactions in a subpool.

#[cfg(verus_keep_ghost)]
use crate::{lemmas::lemma_prefix_contains, subpool::rank, trusted::*};
use crate::{spec::*, subpool::Rank};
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

/// A transaction in the index. It has no rank, which would change with the base fee, but what the
/// rank depends on.
#[derive(Clone, Copy)]
pub struct Fees {
    pub id: u64,
    /// The most it tips.
    pub tip: u64,
    /// The highest base fee at which it tips that much. Above it, the base fee cuts the tip.
    pub until: u64,
}

pub open spec fn fees(tx: PooledTx) -> Fees {
    let most = least(least(tx.tx.max_fee, tx.tx.max_priority_fee), u64::MAX as u128);
    Fees { id: tx.id, tip: most as u64, until: least((tx.tx.max_fee - most) as u128, u64::MAX as u128) as u64 }
}

pub open spec fn least(a: u128, b: u128) -> u128 {
    if a < b { a } else { b }
}

pub open spec fn rank_at(fees: Fees, base_fee: u64) -> Rank {
    let tip = if base_fee <= fees.until {
        Some(fees.tip)
    } else if base_fee - fees.until <= fees.tip {
        Some((fees.tip - (base_fee - fees.until)) as u64)
    } else {
        None
    };
    (tip, (u64::MAX - fees.id) as u64)
}

pub broadcast proof fn lemma_fees(tx: PooledTx, base_fee: u64)
    ensures
        #[trigger] rank_at(fees(tx), base_fee) == rank(tx, base_fee),
{
}

impl Fees {
    #[inline]
    pub fn new<T>(stored: &Stored<T>) -> (fees: Self)
        ensures
            fees == self::fees(stored@),
    {
        let max_fee = stored.tx.facts.max_fee;
        let max_priority_fee = stored.tx.facts.max_priority_fee;
        let most = if max_fee < max_priority_fee { max_fee } else { max_priority_fee };
        let tip = if most < u64::MAX as u128 { most as u64 } else { u64::MAX };
        let until = max_fee - tip as u128;
        Fees { id: stored.id, tip, until: if until < u64::MAX as u128 { until as u64 } else { u64::MAX } }
    }

    #[inline]
    pub fn rank(&self, base_fee: u64) -> (rank: Rank)
        ensures
            rank == rank_at(*self, base_fee),
    {
        let tip = if base_fee <= self.until {
            Some(self.tip)
        } else {
            let cut = base_fee - self.until;
            if cut <= self.tip { Some(self.tip - cut) } else { None }
        };
        (tip, u64::MAX - self.id)
    }

    #[inline]
    fn is(&self, other: &Self) -> (same: bool)
        ensures
            same == (*self == *other),
    {
        self.id == other.id && self.tip == other.tip && self.until == other.until
    }
}

pub struct AuthorityIndex {
    groups: HashMap<Address, Group, FbBuildHasher<20>>,
    listed: Ghost<Map<Fees, Listed>>,
}

/// For a few, a list is much cheaper to add to than a tree, and quick to search.
enum Group {
    One(Fees),
    Few(Few),
    Many(Box<Many>),
}

/// Mostly, the newest is the last.
struct Few(Vec<Fees>);

/// An authority with more transactions than this gets a tree.
const MAX_FEW: usize = 128;

/// They are sorted by their rank at this base fee, which may be an old one. The next insertion at
/// another base fee sorts them again.
struct Many {
    tree: Tree,
    base_fee: u64,
}

/// The rank, then the fees.
type Key = (Rank, (u64, u64));

/// A block's transactions are removed while a builder waits, so a removal only notes the key as
/// gone. The next insertion takes those out of the tree.
struct Tree {
    keys: BTreeMap<Key, ()>,
    gone: Vec<Key>,
}

/// Bounds how many gone keys a search for the lowest one skips.
const MAX_GONE: usize = 64;

impl View for Tree {
    type V = Set<Key>;

    closed spec fn view(&self) -> Self::V {
        self.keys@.dom().difference(self.gone@.to_set())
    }
}

impl View for Many {
    type V = Set<Fees>;

    closed spec fn view(&self) -> Self::V {
        self.tree@.map(|key: Key| fees_in(key))
    }
}

impl View for Few {
    type V = Set<Fees>;

    closed spec fn view(&self) -> Self::V {
        self.0@.to_set()
    }
}

impl View for Group {
    type V = Set<Fees>;

    closed spec fn view(&self) -> Self::V {
        match self {
            Group::One(fees) => set![*fees],
            Group::Few(few) => few@,
            Group::Many(many) => many@,
        }
    }
}

spec fn key_at(fees: Fees, base_fee: u64) -> Key {
    (rank_at(fees, base_fee), (fees.tip, fees.until))
}

spec fn fees_in(key: Key) -> Fees {
    Fees { id: (u64::MAX - key.0.1) as u64, tip: key.1.0, until: key.1.1 }
}

fn key_of(fees: &Fees, base_fee: u64) -> (key: Key)
    ensures
        key == key_at(*fees, base_fee),
{
    (fees.rank(base_fee), (fees.tip, fees.until))
}

fn fees_of(key: &Key) -> (fees: Fees)
    ensures
        fees == fees_in(*key),
{
    Fees { id: u64::MAX - key.0.1, tip: key.1.0, until: key.1.1 }
}

/// Whether the key is in the list.
fn is_in(keys: &Vec<Key>, key: &Key) -> (found: bool)
    ensures
        found == keys@.contains(*key),
{
    for i in 0..keys.len()
        invariant
            forall|j: int| 0 <= j < i ==> keys@[j] != *key,
    {
        if keys[i].0.1 == key.0.1 && keys[i].0.0 == key.0.0 && keys[i].1.0 == key.1.0 && keys[i].1.1 == key.1.1 {
            assert(keys@[i as int] == *key);
            return true;
        }
    }
    false
}

impl Tree {
    spec fn wf(self) -> bool {
        &&& btree_map_inv(&self.keys)
        &&& self.gone@.no_duplicates()
        &&& forall|key: Key| #[trigger] self.gone@.contains(key) ==> self.keys@.contains_key(key)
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
            assert(self@.union(gone) =~= self.keys@.dom());
        }
        self.keys.len() - self.gone.len()
    }

    fn lowest(&self) -> (lowest: Key)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_least(self@, lowest),
    {
        let mut iter = self.keys.iter();
        let ghost entries = iter.remaining();
        let ghost mut skipped: int = 0;
        proof {
            let sorted = entries.map_values(|kv: (&Key, &())| *kv.0);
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
                forall|i: int| 0 <= i < entries.len() ==> self.keys@.contains_key(*(#[trigger] entries[i]).0),
                forall|r: Key| #[trigger] self.keys@.contains_key(r) ==> entries.contains((&r, &self.keys@[r])),
                forall|i: int| 0 <= i < skipped ==> self.gone@.contains(*(#[trigger] entries[i]).0),
            decreases entries.len() - skipped,
        {
            proof {
                if skipped == entries.len() {
                    let key = self@.choose();
                    assert(self@.contains(key));
                    assert(self.keys@.contains_key(key));
                    let i = entries.index_of((&key, &self.keys@[key]));
                    assert(self.gone@.contains(*entries[i].0));
                }
            }
            let (key, _) = iter.next().unwrap();
            assert(*entries[skipped].0 == *key);
            if !is_in(&self.gone, key) {
                proof {
                    assert forall|other: Key| #[trigger] self@.contains(other) && other != *key implies key.cmp_spec(
                        &other,
                    ) is Less by {
                        assert(self.keys@.contains_key(other));
                        let i = entries.index_of((&other, &self.keys@[other]));
                        assert(*entries[i].0 == other);
                        assert(i > skipped);
                    }
                }
                return *key;
            }
            proof {
                skipped = skipped + 1;
            }
        }
    }

    /// Takes the gone keys out of the tree.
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
            let ghost keys = self.keys@;
            let Some(key) = self.gone.pop() else {
                break ;
            };
            proof {
                assert(gone =~= self.gone@.push(key));
                assert(gone.contains(key));
                assert forall|r: Key| #[trigger] gone.contains(r) <==> self.gone@.contains(r) || r == key by {
                    if self.gone@.contains(r) {
                        assert(gone[self.gone@.index_of(r)] == r);
                    }
                }
                assert(!self.gone@.contains(key)) by {
                    if self.gone@.contains(key) {
                        assert(gone[self.gone@.index_of(key)] == gone[gone.len() - 1]);
                    }
                }
            }
            self.keys.remove(&key);
            proof {
                assert forall|r: Key| #[trigger] self.gone@.contains(r) implies self.keys@.contains_key(r) by {
                    assert(gone.contains(r));
                    assert(keys.contains_key(r));
                }
                assert(keys.dom().difference(gone.to_set()) == old(self)@);
                assert forall|r: Key| #[trigger] self@.contains(r) <==> old(self)@.contains(r) by {
                    assert(gone.to_set().contains(r) <==> gone.contains(r));
                    assert(self.gone@.to_set().contains(r) <==> self.gone@.contains(r));
                }
                assert(self@ =~= old(self)@);
            }
        }
        self.gone = Vec::new();
        assert(self@ =~= old(self)@);
    }

    fn insert(&mut self, key: Key)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(key),
    {
        self.clean();
        self.keys.insert(key, ());
        assert(self@ =~= old(self)@.insert(key));
    }

    fn remove(&mut self, key: Key)
        requires
            old(self).wf(),
            old(self)@.contains(key),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(key),
    {
        let ghost gone = self.gone@;
        self.gone.push(key);
        proof {
            assert forall|r: Key| #[trigger] self.gone@.contains(r) <==> gone.contains(r) || r == key by {
                if gone.contains(r) {
                    assert(self.gone@[gone.index_of(r)] == r);
                }
                assert(self.gone@[gone.len() as int] == key);
            }
            assert(self@ =~= old(self)@.remove(key));
        }
        if self.gone.len() >= MAX_GONE {
            self.clean();
        }
    }

    /// Without the gone ones.
    fn list(&self) -> (all: Vec<Fees>)
        requires
            self.wf(),
        ensures
            all@.to_set() == self@.map(|key: Key| fees_in(key)),
    {
        let mut all = Vec::with_capacity(self.keys.len());
        let mut iter = self.keys.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        loop
            invariant
                self.wf(),
                iter.obeys_prophetic_iter_laws(),
                0 <= done <= entries.len(),
                iter.remaining() =~= entries.skip(done),
                forall|i: int| 0 <= i < entries.len() ==> self.keys@.contains_key(*(#[trigger] entries[i]).0),
                forall|i: int| 0 <= i < done ==> self.gone@.contains(*(#[trigger] entries[i]).0) || all@.contains(
                    fees_in(*entries[i].0),
                ),
                forall|fees: Fees| #[trigger] all@.contains(fees) ==> exists|key: Key| #[trigger] self@.contains(key)
                    && fees_in(key) == fees,
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            let Some((key, _)) = iter.next() else {
                break ;
            };
            assert(*entries[done].0 == *key);
            let ghost before = all@;
            if !is_in(&self.gone, key) {
                all.push(fees_of(key));
                proof {
                    assert(self@.contains(*key));
                    assert(all@[before.len() as int] == fees_in(*key));
                    assert forall|fees: Fees| #[trigger] before.contains(fees) implies all@.contains(fees) by {
                        assert(all@[before.index_of(fees)] == fees);
                    }
                    assert forall|fees: Fees| #[trigger] all@.contains(fees) implies exists|key: Key| #[trigger] self@.contains(
                        key,
                    ) && fees_in(key) == fees by {
                        if !before.contains(fees) {
                            assert(fees == all@[before.len() as int]);
                        }
                    }
                }
            }
            proof {
                done = done + 1;
            }
        }
        proof {
            let mapped = self@.map(|key: Key| fees_in(key));
            assert forall|fees: Fees| #[trigger] mapped.contains(fees) implies all@.contains(fees) by {
                let key = choose|key: Key| #[trigger] self@.contains(key) && fees_in(key) == fees;
                let i = entries.index_of((&key, &self.keys@[key]));
                assert(*entries[i].0 == key);
            }
            assert(all@.to_set() =~= mapped);
        }
        all
    }
}

spec fn is_least(keys: Set<Key>, key: Key) -> bool {
    &&& keys.contains(key)
    &&& forall|other: Key| #[trigger] keys.contains(other) && other != key ==> key.cmp_spec(&other) is Less
}

impl Many {
    spec fn wf(self) -> bool {
        &&& self.tree.wf()
        &&& forall|key: Key| #[trigger] self.tree@.contains(key) ==> key == key_at(fees_in(key), self.base_fee)
    }

    proof fn lemma_keys(self)
        requires
            self.wf(),
        ensures
            forall|fees: Fees| #[trigger] self@.contains(fees) <==> self.tree@.contains(key_at(fees, self.base_fee)),
            self@.len() == self.tree@.len(),
    {
        let fees_at = |key: Key| fees_in(key);
        assert forall|fees: Fees| #[trigger] self@.contains(fees) <==> self.tree@.contains(key_at(fees, self.base_fee)) by {
            assert(fees_at(key_at(fees, self.base_fee)) == fees);
            if self@.contains(fees) {
                let key = choose|key: Key| #[trigger] self.tree@.contains(key) && fees_at(key) == fees;
            }
        }
        assert(self.tree@.injective_on(fees_at)) by {
            assert forall|a: Key, b: Key| self.tree@.contains(a) && self.tree@.contains(b) && #[trigger] fees_at(a)
                == #[trigger] fees_at(b) implies a == b by {}
        }
        vstd::set_lib::lemma_map_size(self.tree@, self@, fees_at);
    }

    fn new(all: &Vec<Fees>, base_fee: u64) -> (many: Self)
        ensures
            many.wf(),
            many.base_fee == base_fee,
            many@ == all@.to_set(),
    {
        let mut keys = BTreeMap::new();
        for i in 0..all.len()
            invariant
                btree_map_inv(&keys),
                forall|key: Key| #[trigger] keys@.contains_key(key) <==> key == key_at(fees_in(key), base_fee)
                    && all@.take(i as int).contains(fees_in(key)),
        {
            let ghost done = all@.take(i as int);
            keys.insert(key_of(&all[i], base_fee), ());
            proof {
                let now = all@.take(i + 1);
                assert(now =~= done.push(all@[i as int]));
                assert forall|fees: Fees| #[trigger] now.contains(fees) <==> done.contains(fees) || fees == all@[i as int] by {
                    if done.contains(fees) {
                        assert(now[done.index_of(fees)] == fees);
                    }
                    assert(now[i as int] == all@[i as int]);
                }
            }
        }
        let many = Many { tree: Tree { keys, gone: Vec::new() }, base_fee };
        assert(all@.take(all.len() as int) =~= all@);
        proof {
            many.lemma_keys();
            assert(many@ =~= all@.to_set()) by {
                assert forall|fees: Fees| #[trigger] many@.contains(fees) <==> all@.contains(fees) by {
                    assert(fees_in(key_at(fees, base_fee)) == fees);
                }
            }
        }
        many
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        proof {
            self.lemma_keys();
        }
        self.tree.len()
    }

    fn lowest(&self, base_fee: u64) -> (lowest: Fees)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_first(self@, lowest, base_fee),
    {
        if self.base_fee != base_fee {
            return Many::new(&self.tree.list(), base_fee).lowest_sorted();
        }
        self.lowest_sorted()
    }

    fn lowest_sorted(&self) -> (lowest: Fees)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_first(self@, lowest, self.base_fee),
    {
        proof {
            self.lemma_keys();
        }
        let key = self.tree.lowest();
        proof {
            assert forall|other: Fees| #[trigger] self@.contains(other) && other != fees_in(key) implies !(rank_at(
                other,
                self.base_fee,
            ).cmp_spec(&rank_at(fees_in(key), self.base_fee)) is Less) by {
                assert(self.tree@.contains(key_at(other, self.base_fee)));
                assert(fees_in(key_at(other, self.base_fee)) == other);
                assert(key.cmp_spec(&key_at(other, self.base_fee)) is Less);
            }
        }
        fees_of(&key)
    }

    fn insert(&mut self, fees: Fees, base_fee: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(fees),
    {
        if self.base_fee != base_fee {
            *self = Many::new(&self.tree.list(), base_fee);
        }
        let ghost before = *self;
        self.tree.insert(key_of(&fees, base_fee));
        proof {
            assert(fees_in(key_at(fees, base_fee)) == fees);
            before.lemma_keys();
            self.lemma_keys();
            assert(self@ =~= old(self)@.insert(fees));
        }
    }

    fn remove(&mut self, fees: Fees)
        requires
            old(self).wf(),
            old(self)@.contains(fees),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(fees),
    {
        proof {
            self.lemma_keys();
        }
        self.tree.remove(key_of(&fees, self.base_fee));
        proof {
            self.lemma_keys();
            assert forall|other: Fees| other != fees implies #[trigger] key_at(other, self.base_fee) != key_at(
                fees,
                self.base_fee,
            ) by {
                assert(fees_in(key_at(other, self.base_fee)) == other);
                assert(fees_in(key_at(fees, self.base_fee)) == fees);
            }
            assert(self@ =~= old(self)@.remove(fees));
        }
    }
}

impl Few {
    spec fn wf(self) -> bool {
        self.0@.no_duplicates()
    }

    fn new(one: Fees, other: Fees) -> (few: Self)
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
            self.0@.unique_seq_to_set();
        }
        self.0.len()
    }

    fn lowest(&self, base_fee: u64) -> (lowest: Fees)
        requires
            self.wf(),
            self@.len() > 0,
        ensures
            is_first(self@, lowest, base_fee),
    {
        proof {
            self.0@.unique_seq_to_set();
        }
        let mut lowest = 0;
        let mut rank = self.0[0].rank(base_fee);
        for i in 1..self.0.len()
            invariant
                lowest < self.0.len(),
                rank == rank_at(self.0@[lowest as int], base_fee),
                forall|j: int| 0 <= j < i ==> !(rank_at(#[trigger] self.0@[j], base_fee).cmp_spec(&rank) is Less),
        {
            let other = self.0[i].rank(base_fee);
            if other < rank {
                lowest = i;
                rank = other;
            }
        }
        self.0[lowest]
    }

    fn insert(&mut self, fees: Fees)
        requires
            old(self).wf(),
            !old(self)@.contains(fees),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(fees),
    {
        let ghost all = self.0@;
        self.0.push(fees);
        proof {
            assert forall|one: Fees| #[trigger] self.0@.contains(one) <==> all.contains(one) || one == fees by {
                if all.contains(one) {
                    assert(self.0@[all.index_of(one)] == one);
                }
                assert(self.0@[all.len() as int] == fees);
            }
            assert(self@ =~= old(self)@.insert(fees));
        }
    }

    fn remove(&mut self, fees: Fees)
        requires
            old(self).wf(),
            old(self)@.contains(fees),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(fees),
    {
        let ghost all = self.0@;
        // An eviction mostly takes the last one, and a block the first ones.
        let last = self.0.len() - 1;
        let mut i = 0;
        if self.0[last].is(&fees) {
            i = last;
        } else {
            while !self.0[i].is(&fees)
                invariant
                    self.0@ == all,
                    all.contains(fees),
                    i < self.0.len(),
                    forall|j: int| 0 <= j < i ==> all[j] != fees,
                decreases all.len() - i,
            {
                proof {
                    assert(all[i as int] != fees);
                    assert(all.index_of(fees) > i);
                }
                i = i + 1;
            }
        }
        self.0.swap_remove(i);
        proof {
            assert forall|one: Fees| #[trigger] self.0@.contains(one) <==> all.contains(one) && one != fees by {
                if self.0@.contains(one) {
                    let j = self.0@.index_of(one);
                    assert(one == all[if j == i { all.len() - 1 } else { j }]);
                }
                if all.contains(one) && one != fees {
                    let j = all.index_of(one);
                    assert(self.0@[if j == all.len() - 1 { i as int } else { j }] == one);
                }
            }
            assert(self@ =~= old(self)@.remove(fees));
        }
    }
}

impl Group {
    spec fn wf(self) -> bool {
        &&& self@.len() > 0
        &&& self matches Group::Few(few) ==> few.wf()
        &&& self matches Group::Many(many) ==> many.wf()
    }

    fn len(&self) -> (len: usize)
        requires
            self.wf(),
        ensures
            len == self@.len(),
    {
        match self {
            Group::One(_) => 1,
            Group::Few(few) => few.len(),
            Group::Many(many) => many.len(),
        }
    }

    fn lowest(&self, base_fee: u64) -> (lowest: Fees)
        requires
            self.wf(),
        ensures
            is_first(self@, lowest, base_fee),
    {
        match self {
            Group::One(fees) => *fees,
            Group::Few(few) => few.lowest(base_fee),
            Group::Many(many) => many.lowest(base_fee),
        }
    }

    fn insert(&mut self, fees: Fees, base_fee: u64)
        requires
            old(self).wf(),
            !old(self)@.contains(fees),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(fees),
    {
        match self {
            Group::One(one) => {
                *self = Group::Few(Few::new(*one, fees));
            },
            Group::Few(few) => {
                if few.0.len() < MAX_FEW {
                    few.insert(fees);
                } else {
                    let mut many = Many::new(&few.0, base_fee);
                    many.insert(fees, base_fee);
                    *self = Group::Many(Box::new(many));
                }
            },
            Group::Many(many) => {
                many.insert(fees, base_fee);
            },
        }
    }

    /// Whether this was the only one, which then stays.
    fn remove(&mut self, fees: Fees) -> (only: bool)
        requires
            old(self).wf(),
            old(self)@.contains(fees),
        ensures
            only ==> old(self)@ == set![fees],
            !only ==> final(self).wf() && final(self)@ == old(self)@.remove(fees),
    {
        match self {
            Group::One(_) => {
                assert(self@ =~= set![fees]);
                true
            },
            Group::Few(few) => {
                if few.len() == 1 {
                    proof {
                        assert(self@.remove(fees).len() == 0);
                        assert(self@ =~= set![fees]);
                    }
                    return true;
                }
                few.remove(fees);
                false
            },
            Group::Many(many) => {
                if many.len() == 1 {
                    proof {
                        assert(self@.remove(fees).len() == 0);
                        assert(self@ =~= set![fees]);
                    }
                    return true;
                }
                many.remove(fees);
                false
            },
        }
    }
}

spec fn fees_among(all: Option<Group>) -> Set<Fees> {
    match all {
        Some(all) => all@,
        None => Set::empty(),
    }
}

/// Moves those from start up to end from one set to the other.
fn move_group(from: Group, to: Option<Group>, all: &Vec<Fees>, start: usize, end: usize, base_fee: u64) -> (moved: (Option<Group>, Group))
    requires
        from.wf(),
        to matches Some(to) ==> to.wf(),
        start < end <= all.len(),
        all@.no_duplicates(),
        forall|one: Fees| #[trigger] all@.subrange(start as int, end as int).to_set().contains(one) ==> from@.contains(one)
            && !fees_among(to).contains(one),
    ensures
        moved.0 matches Some(rest) ==> rest.wf(),
        fees_among(moved.0) == from@.difference(all@.subrange(start as int, end as int).to_set()),
        moved.1.wf(),
        moved.1@ == fees_among(to).union(all@.subrange(start as int, end as int).to_set()),
{
    let ghost run = all@.subrange(start as int, end as int);
    proof {
        assert(run.no_duplicates());
        run.unique_seq_to_set();
    }
    if to.is_none() && from.len() == end - start {
        // They are all it has.
        proof {
            vstd::set_lib::lemma_subset_equality(run.to_set(), from@);
            assert(from@.difference(run.to_set()) =~= Set::empty());
            assert(Set::<Fees>::empty().union(run.to_set()) =~= from@);
        }
        return (None, from);
    }
    let ghost to_before = fees_among(to);
    let ghost from_before = from@;
    let mut rest = Some(from);
    let mut more = to;
    let mut i = start;
    proof {
        assert(all@.subrange(start as int, start as int).to_set() =~= Set::empty());
        assert(from_before.difference(Set::empty()) =~= from_before);
        assert(to_before.union(Set::empty()) =~= to_before);
    }
    while i < end
        invariant
            start <= i <= end <= all.len(),
            i == start ==> rest is Some,
            i > start ==> more is Some,
            all@.no_duplicates(),
            run == all@.subrange(start as int, end as int),
            forall|one: Fees| #[trigger] run.to_set().contains(one) ==> from_before.contains(one) && !to_before.contains(one),
            rest matches Some(rest) ==> rest.wf(),
            more matches Some(more) ==> more.wf(),
            fees_among(rest) == from_before.difference(all@.subrange(start as int, i as int).to_set()),
            fees_among(more) == to_before.union(all@.subrange(start as int, i as int).to_set()),
        decreases end - i,
    {
        let fees = all[i];
        proof {
            let done = all@.subrange(start as int, i as int);
            assert(all@.subrange(start as int, i + 1) =~= done.push(fees));
            assert(done.push(fees).to_set() =~= done.to_set().insert(fees)) by {
                assert forall|one: Fees| #[trigger] done.push(fees).contains(one) <==> done.contains(one) || one == fees by {
                    if done.contains(one) {
                        assert(done.push(fees)[done.index_of(one)] == one);
                    }
                    assert(done.push(fees)[done.len() as int] == fees);
                }
            }
            assert(run[i - start] == fees);
            assert(run.to_set().contains(fees));
            assert(!done.to_set().contains(fees)) by {
                if done.contains(fees) {
                    let j = done.index_of(fees);
                    assert(all@[start + j] == all@[i as int]);
                }
            }
            assert(from_before.difference(done.to_set()).contains(fees));
            assert(from_before.difference(done.to_set()).remove(fees) =~= from_before.difference(done.to_set().insert(fees)));
            assert(to_before.union(done.to_set()).insert(fees) =~= to_before.union(done.to_set().insert(fees)));
        }
        let mut left = rest.unwrap();
        if left.remove(fees) {
            rest = None;
            assert(set![fees].remove(fees) =~= Set::empty());
        } else {
            rest = Some(left);
        }
        more = Some(
            match more {
                Some(mut more) => {
                    more.insert(fees, base_fee);
                    more
                },
                None => {
                    assert(Set::<Fees>::empty().insert(fees) =~= set![fees]);
                    assert(set![fees].len() == 1);
                    Group::One(fees)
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

/// None of the others ranks below it.
pub open spec fn is_first(all: Set<Fees>, fees: Fees, base_fee: u64) -> bool {
    &&& all.contains(fees)
    &&& forall|other: Fees| #[trigger] all.contains(other) && other != fees ==> !(rank_at(other, base_fee).cmp_spec(
        &rank_at(fees, base_fee),
    ) is Less)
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

spec fn has(groups: Map<Address, Group>, a: Address, fees: Fees) -> bool {
    groups.contains_key(a) && groups[a]@.contains(fees)
}

spec fn is_at(authorities: Listed, i: int, a: Address) -> bool {
    authorities@[i] == Some(a)
}

spec fn has_most(groups: Map<Address, Group>, a: Address, most: usize) -> bool {
    groups.contains_key(a) && groups[a]@.len() <= most
}

spec fn all_valid(groups: Map<Address, Group>) -> bool {
    forall|a: Address| #[trigger] groups.contains_key(a) ==> groups[a].wf()
}

/// Those that list the authority.
pub open spec fn listed_by(listed: Map<Fees, Listed>, a: Address) -> Set<Fees> {
    listed.dom().filter(|fees: Fees| listed[fees]@.contains(Some(a)))
}

impl View for AuthorityIndex {
    type V = Map<Fees, Listed>;

    closed spec fn view(&self) -> Self::V {
        self.listed@
    }
}

impl AuthorityIndex {
    pub closed spec fn wf(self) -> bool {
        &&& keys_are_lawful()
        &&& hash_map_inv(&self.groups)
        &&& all_valid(self.groups@)
        &&& forall|a: Address, fees: Fees| #[trigger] has(self.groups@, a, fees) <==> listed_by(self@, a).contains(fees)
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
            authorities@ == Map::<Fees, Listed>::empty(),
    {
        AuthorityIndex { groups: HashMap::default(), listed: Ghost(Map::empty()) }
    }

    proof fn lemma_group(self, a: Address)
        requires
            self.wf(),
        ensures
            self.groups@.contains_key(a) ==> self.groups@[a]@ == listed_by(self@, a),
            !self.groups@.contains_key(a) ==> listed_by(self@, a).len() == 0,
    {
        assert forall|fees: Fees| #[trigger] listed_by(self@, a).contains(fees) <==> has(self.groups@, a, fees) by {}
        if self.groups@.contains_key(a) {
            assert(self.groups@[a]@ =~= listed_by(self@, a)) by {
                assert forall|fees: Fees| #[trigger] self.groups@[a]@.contains(fees) <==> has(self.groups@, a, fees) by {}
            }
        } else {
            assert(listed_by(self@, a) =~= Set::empty());
        }
    }

    #[inline]
    pub fn count(&self, authority: &Address) -> (count: usize)
        requires
            self.wf(),
        ensures
            count == listed_by(self@, *authority).len(),
    {
        proof {
            self.lemma_group(*authority);
        }
        match self.groups.get(authority) {
            Some(group) => group.len(),
            None => 0,
        }
    }

    pub fn lowest(&self, authority: &Address, base_fee: u64) -> (lowest: Option<Fees>)
        requires
            self.wf(),
        ensures
            match lowest {
                Some(lowest) => is_first(listed_by(self@, *authority), lowest, base_fee),
                None => listed_by(self@, *authority).len() == 0,
            },
    {
        proof {
            self.lemma_group(*authority);
        }
        match self.groups.get(authority) {
            Some(group) => Some(group.lowest(base_fee)),
            None => None,
        }
    }

    /// Returns the most that any of its authorities now has.
    #[inline(always)]
    pub fn insert(&mut self, fees: Fees, authorities: &Listed, base_fee: u64) -> (most: usize)
        requires
            old(self).wf(),
            !old(self)@.contains_key(fees),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(fees, *authorities),
            forall|a: Address| #[trigger] authorities@.contains(Some(a)) ==> listed_by(final(self)@, a).len() <= most,
    {
        let ghost before = self.groups@;
        let mut most = 1usize;
        assert forall|a: Address| !(#[trigger] has(before, a, fees)) by {
            assert(!listed_by(self@, a).contains(fees));
        }
        for i in 0..4usize
            invariant
                1 <= most,
                forall|a: Address| !(#[trigger] has(before, a, fees)),
                forall|a: Address, j: int| 0 <= j < i && #[trigger] is_at(*authorities, j, a) ==> has_most(self.groups@, a, most),
                self@ == old(self)@,
                keys_are_lawful(),
                hash_map_inv(&self.groups),
                all_valid(self.groups@),
                forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> has(before, a, one) || one == fees
                    && authorities@.subrange(0, i as int).contains(Some(a)),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            let ghost start = self.groups@;
            let ghost start_most = most;
            if let Some(authority) = authorities[i] {
                let ghost mid = self.groups@;
                let again = is_listed(authorities, i, authority);
                proof {
                    assert(has(mid, authority, fees) == again);
                    if again {
                        let j = authorities@.subrange(0, i as int).index_of(Some(authority));
                        assert(is_at(*authorities, j, authority));
                    }
                }
                if !again {
                    match self.groups.entry(authority) {
                        Entry::Occupied(mut entry) => {
                            let group = entry.get_mut();
                            group.insert(fees, base_fee);
                            let len = group.len();
                            if len > most {
                                most = len;
                            }
                        },
                        Entry::Vacant(entry) => {
                            entry.insert(Group::One(fees));
                        },
                    }
                }
                proof {
                    let now = self.groups@;
                    assert forall|a: Address, one: Fees| #[trigger] has(now, a, one) <==> has(mid, a, one) || one == fees && a
                        == authority by {}
                    assert(now.contains_key(authority));
                    if !mid.contains_key(authority) {
                        assert(now[authority]@ == Set::<Fees>::empty().insert(fees));
                        assert(now[authority]@.len() == 1);
                    }
                    assert(has_most(now, authority, most));
                    assert(now =~= mid.insert(authority, now[authority]));
                }
            }
            proof {
                assert forall|a: Address, j: int| 0 <= j < i + 1 && #[trigger] is_at(*authorities, j, a) implies has_most(
                    self.groups@,
                    a,
                    most,
                ) by {
                    if Some(a) != authorities@[i as int] {
                        assert(has_most(start, a, start_most));
                        assert(self.groups@[a] == start[a]);
                    }
                }
            }
        }
        proof {
            let listed = self@.insert(fees, *authorities);
            assert(authorities@.subrange(0, 4) =~= authorities@);
            assert forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> listed_by(listed, a).contains(one) by {
                assert(has(before, a, one) <==> listed_by(old(self)@, a).contains(one));
            }
            self.listed@ = listed;
            assert forall|a: Address| #[trigger] authorities@.contains(Some(a)) implies listed_by(self@, a).len() <= most by {
                let j = authorities@.index_of(Some(a));
                assert(is_at(*authorities, j, a));
                assert(has_most(self.groups@, a, most));
                self.lemma_group(a);
            }
        }
        most
    }

    #[inline]
    pub fn remove(&mut self, fees: Fees, authorities: &Listed)
        requires
            old(self).wf(),
            old(self)@.contains_key(fees),
            old(self)@[fees] == *authorities,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(fees),
    {
        let ghost before = self.groups@;
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                self@.contains_key(fees),
                self@[fees] == *authorities,
                keys_are_lawful(),
                hash_map_inv(&self.groups),
                all_valid(self.groups@),
                forall|a: Address, one: Fees| #[trigger] has(before, a, one) <==> listed_by(self@, a).contains(one),
                forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> has(before, a, one) && !(one == fees
                    && authorities@.subrange(0, i as int).contains(Some(a))),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                if !is_listed(authorities, i, authority) {
                    let ghost mid = self.groups@;
                    proof {
                        assert(authorities@[i as int] == Some(authority));
                        assert(has(before, authority, fees));
                        assert(has(mid, authority, fees));
                    }
                    if let Entry::Occupied(mut entry) = self.groups.entry(authority) {
                        if entry.get_mut().remove(fees) {
                            entry.remove();
                        }
                    }
                    proof {
                        let now = self.groups@;
                        assert forall|a: Address, one: Fees| #[trigger] has(now, a, one) <==> has(mid, a, one) && !(one == fees && a
                            == authority) by {}
                    }
                }
            }
        }
        proof {
            let listed = self@.remove(fees);
            assert(authorities@.subrange(0, 4) =~= authorities@);
            assert forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> listed_by(listed, a).contains(one) by {
                assert(has(before, a, one) <==> listed_by(old(self)@, a).contains(one));
            }
            self.listed@ = listed;
        }
    }

    /// Removes these. Each comes with the authorities it lists.
    pub fn remove_all(&mut self, all: &Vec<(Fees, Listed)>)
        requires
            old(self).wf(),
            forall|i: int, j: int| 0 <= i < j < all.len() ==> (#[trigger] all@[i]).0 != (#[trigger] all@[j]).0,
            forall|i: int| 0 <= i < all.len() ==> old(self)@.contains_key((#[trigger] all@[i]).0) && old(self)@[all@[i].0]
                == all@[i].1,
        ensures
            final(self).wf(),
            forall|one: Fees| #[trigger] final(self)@.contains_key(one) <==> old(self)@.contains_key(one) && forall|i: int|
                0 <= i < all.len() ==> (#[trigger] all@[i]).0 != one,
            forall|one: Fees| #[trigger] final(self)@.contains_key(one) ==> final(self)@[one] == old(self)@[one],
    {
        for i in 0..all.len()
            invariant
                self.wf(),
                forall|i: int, j: int| 0 <= i < j < all.len() ==> (#[trigger] all@[i]).0 != (#[trigger] all@[j]).0,
                forall|j: int| i <= j < all.len() ==> self@.contains_key((#[trigger] all@[j]).0) && self@[all@[j].0]
                    == all@[j].1,
                forall|one: Fees| #[trigger] self@.contains_key(one) <==> old(self)@.contains_key(one) && forall|j: int|
                    0 <= j < i ==> (#[trigger] all@[j]).0 != one,
                forall|one: Fees| #[trigger] self@.contains_key(one) ==> self@[one] == old(self)@[one],
        {
            self.remove(all[i].0, &all[i].1);
        }
    }

    /// Moves these, which all list the same authorities, to another index.
    pub fn move_to(&mut self, to: &mut Self, all: &Vec<Fees>, start: usize, end: usize, authorities: &Listed, base_fee: u64)
        requires
            old(self).wf(),
            old(to).wf(),
            start < end <= all.len(),
            all@.no_duplicates(),
            forall|i: int| start <= i < end ==> old(self)@.contains_key(#[trigger] all@[i]) && old(self)@[all@[i]]
                == *authorities && !old(to)@.contains_key(all@[i]),
        ensures
            final(self).wf(),
            final(to).wf(),
            final(self)@ == old(self)@.remove_keys(all@.subrange(start as int, end as int).to_set()),
            final(to)@ == old(to)@.union_prefer_right(
                old(self)@.restrict(all@.subrange(start as int, end as int).to_set()),
            ),
    {
        let ghost before = self.groups@;
        let ghost to_before = to.groups@;
        let ghost run = all@.subrange(start as int, end as int);
        let ghost moved = run.to_set();
        proof {
            assert forall|one: Fees| #[trigger] moved.contains(one) implies self@.contains_key(one) && self@[one] == *authorities
                && !to@.contains_key(one) by {
                let j = run.index_of(one);
                assert(run[j] == all@[start + j]);
            }
            assert(moved.contains(run[0]));
        }
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                to@ == old(to)@,
                start < end <= all.len(),
                all@.no_duplicates(),
                run == all@.subrange(start as int, end as int),
                moved == run.to_set(),
                forall|one: Fees| #[trigger] moved.contains(one) ==> self@.contains_key(one) && self@[one] == *authorities
                    && !to@.contains_key(one),
                keys_are_lawful(),
                hash_map_inv(&self.groups),
                hash_map_inv(&to.groups),
                all_valid(self.groups@),
                all_valid(to.groups@),
                forall|a: Address, one: Fees| #[trigger] has(before, a, one) <==> listed_by(self@, a).contains(one),
                forall|a: Address, one: Fees| #[trigger] has(to_before, a, one) <==> listed_by(to@, a).contains(one),
                forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> has(before, a, one) && !(moved.contains(one)
                    && authorities@.subrange(0, i as int).contains(Some(a))),
                forall|a: Address, one: Fees| #[trigger] has(to.groups@, a, one) <==> has(to_before, a, one) || moved.contains(one)
                    && authorities@.subrange(0, i as int).contains(Some(a)),
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                if !is_listed(authorities, i, authority) {
                    let ghost mid = self.groups@;
                    let ghost to_mid = to.groups@;
                    proof {
                        assert(authorities@[i as int] == Some(authority));
                        assert forall|one: Fees| #[trigger] moved.contains(one) implies has(mid, authority, one) && !(has(
                            to_mid,
                            authority,
                            one,
                        )) by {
                            assert(has(before, authority, one));
                            assert(!(has(to_before, authority, one)));
                        }
                        assert(moved.contains(run[0]));
                        assert(has(mid, authority, run[0]));
                    }
                    let from_group = self.groups.remove(&authority).unwrap();
                    let to_group = to.groups.remove(&authority);
                    let (rest, more) = move_group(from_group, to_group, all, start, end, base_fee);
                    let ghost left = fees_among(rest);
                    assert(left == mid[authority]@.difference(moved));
                    if let Some(rest) = rest {
                        self.groups.insert(authority, rest);
                    }
                    to.groups.insert(authority, more);
                    proof {
                        let now = self.groups@;
                        let to_now = to.groups@;
                        assert forall|a: Address, one: Fees| #[trigger] has(now, a, one) <==> has(mid, a, one) && !(moved.contains(one)
                            && a == authority) by {
                            if a != authority {
                                assert(now.contains_key(a) == mid.contains_key(a));
                            } else {
                                assert(has(now, a, one) <==> left.contains(one));
                                assert(has(mid, a, one) <==> mid[a]@.contains(one));
                            }
                        }
                        assert forall|a: Address, one: Fees| #[trigger] has(to_now, a, one) <==> has(to_mid, a, one) || moved.contains(one)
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
            assert forall|a: Address, one: Fees| #[trigger] has(self.groups@, a, one) <==> listed_by(listed, a).contains(one) by {
                assert(has(before, a, one) <==> listed_by(old(self)@, a).contains(one));
            }
            assert forall|a: Address, one: Fees| #[trigger] has(to.groups@, a, one) <==> listed_by(to_listed, a).contains(one) by {
                assert(has(to_before, a, one) <==> listed_by(old(to)@, a).contains(one));
            }
            self.listed@ = listed;
            to.listed@ = to_listed;
        }
    }
}

} // verus!
