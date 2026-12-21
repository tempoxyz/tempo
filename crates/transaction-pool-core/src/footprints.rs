//! The footprint index and its proofs against the naive tracker.

#[cfg(verus_keep_ghost)]
use crate::{
    by_key::{deps, no_empty},
    lemmas::{keys_upto, lemma_keys_all, lemma_push_contains},
};
use crate::{
    by_key::{index_add, index_remove},
    spec::*,
};
use vstd::{hash_map::HashMapWithView, prelude::*};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::laws_eq::group_laws_eq};

/// Tracks which keys each transaction read, and finds the transactions that read a given key
/// without scanning all of them.
pub struct FootprintIndex {
    /// The keys each tracked transaction read.
    reads: HashMapWithView<TxId, Vec<Key>>,
    /// The tracked transactions that read each key.
    by_key: HashMapWithView<Key, Vec<TxId>>,
}

/// id is listed under one of the changed keys.
spec fn listed(by_key: Map<Key, Vec<TxId>>, changed: Seq<Key>, id: TxId) -> bool {
    exists|j: int| 0 <= j < changed.len() && #[trigger] deps(by_key, changed[j]).contains(id)
}

/// by_key lists id under k exactly when id is tracked and read k.
spec fn exact(reads: Map<TxId, Vec<Key>>, by_key: Map<Key, Vec<TxId>>) -> bool {
    forall|k: Key, id: TxId| #[trigger]
        deps(by_key, k).contains(id) <==> (reads.contains_key(id) && reads[id]@.contains(k))
}

/// With an exact index, the transactions listed under a changed key are the tracked
/// transactions that read a changed key.
proof fn lemma_listed(
    reads: Map<TxId, Vec<Key>>,
    by_key: Map<Key, Vec<TxId>>,
    changed: Seq<Key>,
    id: TxId,
)
    requires
        exact(reads, by_key),
    ensures
        listed(by_key, changed, id) <==> (reads.contains_key(id) && reads_any(
            reads[id]@,
            changed.to_set(),
        )),
{
    if listed(by_key, changed, id) {
        let j = choose|j: int| 0 <= j < changed.len() && #[trigger] deps(by_key, changed[j]).contains(id);
        assert(reads.contains_key(id) && reads[id]@.contains(changed[j]));
        let i = choose|i: int| 0 <= i < reads[id]@.len() && reads[id]@[i] == changed[j];
        assert(changed.contains(changed[j]));
        assert(changed.to_set().contains(reads[id]@[i]));
    }
    if reads.contains_key(id) && reads_any(reads[id]@, changed.to_set()) {
        let i = choose|i: int|
            0 <= i < reads[id]@.len() && changed.to_set().contains(#[trigger] reads[id]@[i]);
        assert(changed.contains(reads[id]@[i]));
        let j = choose|j: int| 0 <= j < changed.len() && changed[j] == reads[id]@[i];
        assert(reads[id]@.contains(changed[j]));
        assert(deps(by_key, changed[j]).contains(id));
    }
}

impl FootprintIndex {
    /// What is tracked, as the spec sees it. No index.
    pub closed spec fn view(&self) -> Footprints {
        self.reads@.map_values(|reads: Vec<Key>| reads@)
    }

    /// The index is exact and holds no empty lists.
    pub closed spec fn inv(&self) -> bool {
        &&& self.reads.well_formed()
        &&& self.by_key.well_formed()
        &&& no_empty(self.by_key@)
        &&& exact(self.reads@, self.by_key@)
    }

    pub fn new() -> (index: Self)
        ensures
            index.inv(),
            index@ == Map::<TxId, Seq<Key>>::empty(),
    {
        let index = FootprintIndex { reads: HashMapWithView::new(), by_key: HashMapWithView::new() };
        assert(index@ =~= Map::<TxId, Seq<Key>>::empty());
        index
    }

    pub fn contains(&self, id: TxId) -> (present: bool)
        requires
            self.inv(),
        ensures
            present == self@.contains_key(id),
    {
        self.reads.contains_key(&id)
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.inv(),
        ensures
            n == self@.dom().len(),
    {
        assert(self@.dom() =~= self.reads@.dom());
        self.reads.len()
    }

    /// Whether any tracked transaction read key k.
    pub fn has_readers(&self, k: Key) -> (read: bool)
        requires
            self.inv(),
        ensures
            read == exists|id: TxId| self@.contains_key(id) && self@[id].contains(k),
    {
        let read = self.by_key.contains_key(&k);
        proof {
            if read {
                let l = self.by_key@[k]@;
                assert(l.contains(l[0]));
                assert(deps(self.by_key@, k).contains(l[0]));
                assert(self@.contains_key(l[0]) && self@[l[0]].contains(k));
            } else {
                assert forall|id: TxId| !(self@.contains_key(id) && self@[id].contains(k)) by {
                    assert(!deps(self.by_key@, k).contains(id));
                }
            }
        }
        read
    }

    /// Store a transaction's reads and list it under each of them.
    fn put(&mut self, id: TxId, reads: Vec<Key>)
        requires
            old(self).inv(),
            !old(self).reads@.contains_key(id),
        ensures
            final(self).inv(),
            final(self).reads@ == old(self).reads@.insert(id, reads),
    {
        let ghost by_key0 = self.by_key@;
        let mut i: usize = 0;
        while i < reads.len()
            invariant
                0 <= i <= reads.len(),
                self.by_key.well_formed(),
                self.reads.well_formed(),
                no_empty(self.by_key@),
                self.reads == old(self).reads,
                forall|k: Key| #[trigger]
                    deps(self.by_key@, k) == if keys_upto(reads@, i as int).contains(k) {
                        deps(by_key0, k).insert(id)
                    } else {
                        deps(by_key0, k)
                    },
            decreases reads.len() - i,
        {
            let k = reads[i];
            index_add(&mut self.by_key, k, id);
            assert forall|k2: Key| #[trigger]
                deps(self.by_key@, k2) == if keys_upto(reads@, i as int + 1).contains(k2) {
                    deps(by_key0, k2).insert(id)
                } else {
                    deps(by_key0, k2)
                } by {
                if k2 == k {
                    assert(deps(by_key0, k).insert(id).insert(id) =~= deps(by_key0, k).insert(id));
                }
            }
            i += 1;
        }
        self.reads.insert(id, reads);
        assert forall|k: Key, id2: TxId| #[trigger]
            deps(self.by_key@, k).contains(id2) <==> (self.reads@.contains_key(id2)
                && self.reads@[id2]@.contains(k)) by {
            lemma_keys_all(reads@, k);
            assert(deps(by_key0, k).contains(id2) <==> (old(self).reads@.contains_key(id2) && old(
                self,
            ).reads@[id2]@.contains(k)));
        }
    }

    /// Drop a transaction's reads and every listing that points to it.
    fn take(&mut self, id: TxId) -> (reads: Vec<Key>)
        requires
            old(self).inv(),
            old(self).reads@.contains_key(id),
        ensures
            final(self).inv(),
            final(self).reads@ == old(self).reads@.remove(id),
            reads == old(self).reads@[id],
    {
        let ghost by_key0 = self.by_key@;
        let reads = self.reads.remove(&id).unwrap();
        let mut i: usize = 0;
        while i < reads.len()
            invariant
                0 <= i <= reads.len(),
                self.by_key.well_formed(),
                self.reads.well_formed(),
                no_empty(self.by_key@),
                self.reads@ == old(self).reads@.remove(id),
                forall|k: Key| #[trigger]
                    deps(self.by_key@, k) == if keys_upto(reads@, i as int).contains(k) {
                        deps(by_key0, k).remove(id)
                    } else {
                        deps(by_key0, k)
                    },
            decreases reads.len() - i,
        {
            let k = reads[i];
            index_remove(&mut self.by_key, k, id);
            assert forall|k2: Key| #[trigger]
                deps(self.by_key@, k2) == if keys_upto(reads@, i as int + 1).contains(k2) {
                    deps(by_key0, k2).remove(id)
                } else {
                    deps(by_key0, k2)
                } by {
                if k2 == k {
                    assert(deps(by_key0, k).remove(id).remove(id) =~= deps(by_key0, k).remove(id));
                }
            }
            i += 1;
        }
        assert forall|k: Key, id2: TxId| #[trigger]
            deps(self.by_key@, k).contains(id2) <==> (self.reads@.contains_key(id2)
                && self.reads@[id2]@.contains(k)) by {
            lemma_keys_all(reads@, k);
            assert(deps(by_key0, k).contains(id2) <==> (old(self).reads@.contains_key(id2) && old(
                self,
            ).reads@[id2]@.contains(k)));
        }
        reads
    }

    /// Start tracking a transaction with the keys its validation read, unless the id is
    /// already tracked.
    pub fn add(&mut self, id: TxId, reads: Vec<Key>) -> (added: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self)@ == naive_add(old(self)@, id, reads@),
            added == !old(self)@.contains_key(id),
    {
        if self.reads.contains_key(&id) {
            return false;
        }
        self.put(id, reads);
        assert(self@ =~= old(self)@.insert(id, reads@));
        true
    }

    /// Stop tracking a transaction.
    pub fn remove(&mut self, id: TxId) -> (existed: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self)@ == naive_remove(old(self)@, id),
            existed == old(self)@.contains_key(id),
    {
        if !self.reads.contains_key(&id) {
            assert(self@ =~= old(self)@.remove(id));
            return false;
        }
        let _ = self.take(id);
        assert(self@ =~= old(self)@.remove(id));
        true
    }

    /// Every transaction listed under a changed key, and nothing else.
    fn candidates(&self, changed: &Vec<Key>) -> (cands: Vec<TxId>)
        requires
            self.by_key.well_formed(),
        ensures
            forall|id: TxId| listed(self.by_key@, changed@, id) ==> cands@.contains(id),
            forall|c: int| 0 <= c < cands@.len() ==> listed(self.by_key@, changed@, #[trigger] cands@[c]),
    {
        let mut cands: Vec<TxId> = Vec::new();
        let mut i: usize = 0;
        while i < changed.len()
            invariant
                0 <= i <= changed.len(),
                self.by_key.well_formed(),
                forall|j: int, id: TxId|
                    0 <= j < i && #[trigger] deps(self.by_key@, changed@[j]).contains(id)
                        ==> cands@.contains(id),
                forall|c: int|
                    0 <= c < cands@.len() ==> listed(self.by_key@, changed@, #[trigger] cands@[c]),
            decreases changed.len() - i,
        {
            let k = changed[i];
            match self.by_key.get(&k) {
                None => {},
                Some(l) => {
                    let mut j: usize = 0;
                    while j < l.len()
                        invariant
                            0 <= j <= l.len(),
                            0 <= i < changed.len(),
                            k == changed@[i as int],
                            self.by_key@.contains_key(k),
                            l@ == self.by_key@[k]@,
                            forall|jj: int, id: TxId|
                                0 <= jj < i && #[trigger] deps(self.by_key@, changed@[jj]).contains(id)
                                    ==> cands@.contains(id),
                            forall|jj: int| 0 <= jj < j ==> cands@.contains(#[trigger] l@[jj]),
                            forall|c: int|
                                0 <= c < cands@.len() ==> listed(
                                    self.by_key@,
                                    changed@,
                                    #[trigger] cands@[c],
                                ),
                        decreases l.len() - j,
                    {
                        let x = l[j];
                        proof {
                            lemma_push_contains(cands@, x);
                            assert(l@.contains(x));
                            assert(deps(self.by_key@, changed@[i as int]).contains(x));
                        }
                        cands.push(x);
                        j += 1;
                    }
                    assert forall|id: TxId| deps(self.by_key@, k).contains(id) implies cands@.contains(
                        id,
                    ) by {
                        let jj = choose|jj: int| 0 <= jj < l@.len() && l@[jj] == id;
                        assert(cands@.contains(l@[jj]));
                    }
                },
            }
            i += 1;
        }
        cands
    }

    /// Stop tracking every transaction that read one of the changed keys, and return them.
    /// Only the transactions listed under a changed key are visited.
    pub fn take_stale(&mut self, changed: &Vec<Key>) -> (stale: Vec<TxId>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self)@ == naive_take_stale(old(self)@, changed@.to_set()),
            // the returned ids are exactly the removed transactions
            forall|id: TxId|
                stale@.contains(id) <==> old(self)@.contains_key(id) && !final(self)@.contains_key(id),
    {
        let ghost reads0 = self.reads@;
        let ghost by_key0 = self.by_key@;
        let ghost changed_set = changed@.to_set();
        let cands = self.candidates(changed);
        let mut stale: Vec<TxId> = Vec::new();

        assert forall|id: TxId| #[trigger]
            reads0.contains_key(id) && reads_any(reads0[id]@, changed_set) implies exists|c2: int|
            0 <= c2 < cands@.len() && cands@[c2] == id by {
            lemma_listed(reads0, by_key0, changed@, id);
            assert(cands@.contains(id));
        }

        let mut c: usize = 0;
        while c < cands.len()
            invariant
                0 <= c <= cands.len(),
                self.inv(),
                reads0 == old(self).reads@,
                by_key0 == old(self).by_key@,
                exact(reads0, by_key0),
                changed_set == changed@.to_set(),
                forall|id: TxId| listed(by_key0, changed@, id) ==> cands@.contains(id),
                forall|c2: int| 0 <= c2 < cands@.len() ==> listed(by_key0, changed@, #[trigger] cands@[c2]),
                // what is left is unchanged
                forall|id: TxId| #[trigger]
                    self.reads@.contains_key(id) ==> reads0.contains_key(id) && self.reads@[id]
                        == reads0[id],
                // a remaining transaction that read a changed key is still waiting to be visited
                forall|id: TxId| #[trigger]
                    self.reads@.contains_key(id) ==> !reads_any(reads0[id]@, changed_set) || exists|
                        c2: int,
                    |
                        c <= c2 < cands@.len() && cands@[c2] == id,
                // removed means returned, and returned means it read a changed key
                forall|id: TxId|
                    stale@.contains(id) <==> reads0.contains_key(id) && !self.reads@.contains_key(id),
                forall|id: TxId| stale@.contains(id) ==> reads_any(reads0[id]@, changed_set),
            decreases cands.len() - c,
        {
            let id = cands[c];
            let ghost before = self.reads@;
            if self.reads.contains_key(&id) {
                proof {
                    lemma_listed(reads0, by_key0, changed@, id);
                    lemma_push_contains(stale@, id);
                }
                let _ = self.take(id);
                stale.push(id);
            }
            assert forall|id2: TxId| #[trigger] self.reads@.contains_key(id2) implies !reads_any(
                reads0[id2]@,
                changed_set,
            ) || exists|c2: int| c + 1 <= c2 < cands@.len() && cands@[c2] == id2 by {
                assert(before.contains_key(id2));
                if reads_any(reads0[id2]@, changed_set) {
                    let c2 = choose|c2: int| c <= c2 < cands@.len() && cands@[c2] == id2;
                    assert(c + 1 <= c2 < cands@.len() && cands@[c2] == id2);
                }
            }
            c += 1;
        }
        assert(self@ =~= naive_take_stale(old(self)@, changed_set)) by {
            assert forall|id: TxId|
                self@.contains_key(id) <==> (old(self)@.contains_key(id) && !reads_any(
                    old(self)@[id],
                    changed_set,
                )) by {
                if self.reads@.contains_key(id) {
                    assert(reads0.contains_key(id));
                }
                if reads0.contains_key(id) && !self.reads@.contains_key(id) {
                    assert(stale@.contains(id));
                }
            }
        }
        stale
    }
}

/// Verified end-to-end use of the public API. Shows the contracts are strong enough to
/// predict what is tracked.
#[cfg(verus_keep_ghost)]
fn demo() {
    let mut index = FootprintIndex::new();
    let mut reads = Vec::new();
    reads.push(10);
    reads.push(11);
    let added = index.add(7, reads);
    assert(added);
    let mut other = Vec::new();
    other.push(12);
    index.add(8, other);

    let mut changed = Vec::new();
    changed.push(11);
    let ghost before = index@;
    assert(before[7][1] == 11);
    assert(changed@[0] == 11);
    assert(changed@.to_set().contains(11)) by {
        assert(changed@.contains(11));
    }
    assert(reads_any(before[7], changed@.to_set()));
    assert(!reads_any(before[8], changed@.to_set())) by {
        assert forall|k: Key| changed@.to_set().contains(k) implies k == 11 by {
            assert(changed@.contains(k));
        }
    }
    let _ = index.take_stale(&changed);
    assert(!index@.contains_key(7));
    assert(index@.contains_key(8));
}

} // verus!
