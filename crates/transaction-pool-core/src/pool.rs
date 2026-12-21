//! The footprint-indexed pool and its proofs against the naive pool.

#[cfg(verus_keep_ghost)]
use crate::{
    index::{deps, no_empty},
    lemmas::{lemma_holds_frame, lemma_push_contains},
};
use crate::{
    index::{index_add, index_remove},
    recorder::Recorder,
    spec::*,
};
use vstd::{hash_map::HashMapWithView, prelude::*};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::laws_eq::group_laws_eq};

pub struct Pool<V: Validity> {
    v: V,
    txs: HashMapWithView<TxId, Entry<V::Tx>>,
    index: HashMapWithView<Key, Vec<TxId>>,
    tip: Ghost<State>,
}

impl<V: Validity> Pool<V> {
    /// The pool as the spec sees it: a map from id to transaction. No footprints, no index.
    pub closed spec fn view(&self) -> Map<TxId, V::Tx> {
        self.txs@.map_values(|e: Entry<V::Tx>| e.tx)
    }

    pub closed spec fn tip(&self) -> State {
        self.tip@
    }

    pub closed spec fn validator(&self) -> &V {
        &self.v
    }

    /// The index is exact: id is under key k iff id is pooled and its footprint reads k.
    spec fn wf_index(&self) -> bool {
        &&& self.txs.well_formed()
        &&& self.index.well_formed()
        &&& no_empty(self.index@)
        &&& forall|k: Key, id: TxId| #[trigger]
            deps(self.index@, k).contains(id) <==> (self.txs@.contains_key(id) && keys(
                self.txs@[id].fp@,
            ).contains(k))
    }

    /// Every pooled transaction's footprint justifies it and holds on state s.
    spec fn sem(&self, s: State) -> bool {
        forall|id: TxId| #[trigger]
            self.txs@.contains_key(id) ==> fp_rule(&self.v, self.txs@[id]) && holds(
                self.txs@[id].fp@,
                s,
            )
    }

    pub closed spec fn inv(&self) -> bool {
        self.wf_index() && self.sem(self.tip@)
    }

    /// Soundness, as a consequence of the invariant: everything pooled is valid at the tip.
    pub proof fn lemma_all_valid(&self, id: TxId)
        requires
            self.inv(),
            self@.contains_key(id),
        ensures
            self.validator().valid(&self@[id], self.tip()),
    {
        assert(self.txs@.contains_key(id));
    }

    /// An empty pool at the given state.
    pub fn new<S: StateReader>(v: V, state: &S) -> (p: Self)
        ensures
            p.inv(),
            p.tip() == state.snapshot(),
            p@ == Map::<TxId, V::Tx>::empty(),
            *p.validator() == v,
    {
        let p = Pool { v, txs: HashMapWithView::new(), index: HashMapWithView::new(), tip: Ghost(state.snapshot()) };
        assert(p@ =~= Map::<TxId, V::Tx>::empty());
        p
    }

    pub fn contains(&self, id: TxId) -> (b: bool)
        requires
            self.inv(),
        ensures
            b == self@.contains_key(id),
    {
        self.txs.contains_key(&id)
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.inv(),
        ensures
            n == self@.dom().len(),
    {
        assert(self@.dom() =~= self.txs@.dom());
        self.txs.len()
    }

    /// Insert an entry and index every key of its footprint.
    fn put(&mut self, id: TxId, e: Entry<V::Tx>)
        requires
            old(self).wf_index(),
            !old(self).txs@.contains_key(id),
        ensures
            final(self).wf_index(),
            final(self).txs@ == old(self).txs@.insert(id, e),
            final(self).v == old(self).v,
            final(self).tip == old(self).tip,
    {
        let ghost index0 = self.index@;
        let mut i: usize = 0;
        while i < e.fp.len()
            invariant
                0 <= i <= e.fp.len(),
                self.index.well_formed(),
                self.txs.well_formed(),
                no_empty(self.index@),
                self.txs == old(self).txs,
                self.v == old(self).v,
                self.tip == old(self).tip,
                forall|k: Key| #[trigger]
                    deps(self.index@, k) == if keys_upto(e.fp@, i as int).contains(k) {
                        deps(index0, k).insert(id)
                    } else {
                        deps(index0, k)
                    },
            decreases e.fp.len() - i,
        {
            let k = e.fp[i].key_of();
            index_add(&mut self.index, k, id);
            assert forall|k2: Key| #[trigger]
                deps(self.index@, k2) == if keys_upto(e.fp@, i as int + 1).contains(k2) {
                    deps(index0, k2).insert(id)
                } else {
                    deps(index0, k2)
                } by {
                if k2 == k {
                    assert(deps(index0, k).insert(id).insert(id) =~= deps(index0, k).insert(id));
                }
            }
            i += 1;
        }
        self.txs.insert(id, e);
        assert forall|k: Key, id2: TxId| #[trigger]
            deps(self.index@, k).contains(id2) <==> (self.txs@.contains_key(id2) && keys(
                self.txs@[id2].fp@,
            ).contains(k)) by {
            assert(deps(index0, k).contains(id2) <==> (old(self).txs@.contains_key(id2) && keys(
                old(self).txs@[id2].fp@,
            ).contains(k)));
        }
    }

    /// Remove an entry and every index entry that points to it.
    fn take(&mut self, id: TxId) -> (e: Entry<V::Tx>)
        requires
            old(self).wf_index(),
            old(self).txs@.contains_key(id),
        ensures
            final(self).wf_index(),
            final(self).txs@ == old(self).txs@.remove(id),
            e == old(self).txs@[id],
            final(self).v == old(self).v,
            final(self).tip == old(self).tip,
    {
        let ghost index0 = self.index@;
        let e = self.txs.remove(&id).unwrap();
        let mut i: usize = 0;
        while i < e.fp.len()
            invariant
                0 <= i <= e.fp.len(),
                self.index.well_formed(),
                self.txs.well_formed(),
                no_empty(self.index@),
                self.txs@ == old(self).txs@.remove(id),
                self.v == old(self).v,
                self.tip == old(self).tip,
                forall|k: Key| #[trigger]
                    deps(self.index@, k) == if keys_upto(e.fp@, i as int).contains(k) {
                        deps(index0, k).remove(id)
                    } else {
                        deps(index0, k)
                    },
            decreases e.fp.len() - i,
        {
            let k = e.fp[i].key_of();
            index_remove(&mut self.index, k, id);
            assert forall|k2: Key| #[trigger]
                deps(self.index@, k2) == if keys_upto(e.fp@, i as int + 1).contains(k2) {
                    deps(index0, k2).remove(id)
                } else {
                    deps(index0, k2)
                } by {
                if k2 == k {
                    assert(deps(index0, k).remove(id).remove(id) =~= deps(index0, k).remove(id));
                }
            }
            i += 1;
        }
        assert forall|k: Key, id2: TxId| #[trigger]
            deps(self.index@, k).contains(id2) <==> (self.txs@.contains_key(id2) && keys(
                self.txs@[id2].fp@,
            ).contains(k)) by {
            assert(deps(index0, k).contains(id2) <==> (old(self).txs@.contains_key(id2) && keys(
                old(self).txs@[id2].fp@,
            ).contains(k)));
        }
        e
    }

    /// Drop a transaction by id.
    pub fn remove(&mut self, id: TxId) -> (existed: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).tip() == old(self).tip(),
            final(self).validator() == old(self).validator(),
            final(self)@ == old(self)@.remove(id),
            existed == old(self)@.contains_key(id),
    {
        if !self.txs.contains_key(&id) {
            assert(self@ =~= old(self)@.remove(id));
            return false;
        }
        let _ = self.take(id);
        assert(self@ =~= old(self)@.remove(id));
        assert(self.sem(self.tip@)) by {
            assert forall|id2: TxId| #[trigger] self.txs@.contains_key(id2) implies fp_rule(
                &self.v,
                self.txs@[id2],
            ) && holds(self.txs@[id2].fp@, self.tip@) by {
                assert(old(self).txs@.contains_key(id2));
            }
        }
        true
    }

    /// Check a stored footprint against a state without re-running validation.
    fn fp_holds<S: StateReader>(fp: &Vec<Read>, s: &S) -> (b: bool)
        requires
            s.wf(),
        ensures
            b == holds(fp@, s.snapshot()),
    {
        let mut i: usize = 0;
        while i < fp.len()
            invariant
                0 <= i <= fp.len(),
                s.wf(),
                forall|j: int| 0 <= j < i ==> (#[trigger] fp@[j]).ok(s.snapshot()),
            decreases fp.len() - i,
        {
            if !fp[i].check(s) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Every transaction indexed under a changed key.
    fn candidates(&self, changed: &Vec<Key>) -> (cands: Vec<TxId>)
        requires
            self.index.well_formed(),
        ensures
            forall|j: int, id: TxId|
                0 <= j < changed@.len() && #[trigger] deps(self.index@, changed@[j]).contains(id)
                    ==> cands@.contains(id),
    {
        let mut cands: Vec<TxId> = Vec::new();
        let mut i: usize = 0;
        while i < changed.len()
            invariant
                0 <= i <= changed.len(),
                self.index.well_formed(),
                forall|j: int, id: TxId|
                    0 <= j < i && #[trigger] deps(self.index@, changed@[j]).contains(id)
                        ==> cands@.contains(id),
            decreases changed.len() - i,
        {
            let k = changed[i];
            match self.index.get(&k) {
                None => {},
                Some(l) => {
                    let mut j: usize = 0;
                    while j < l.len()
                        invariant
                            0 <= j <= l.len(),
                            forall|jj: int, id: TxId|
                                0 <= jj < i && #[trigger] deps(self.index@, changed@[jj]).contains(id) ==> cands@.contains(id),
                            forall|jj: int| 0 <= jj < j ==> cands@.contains(#[trigger] l@[jj]),
                        decreases l.len() - j,
                    {
                        let x = l[j];
                        proof {
                            lemma_push_contains(cands@, x);
                        }
                        cands.push(x);
                        j += 1;
                    }
                    assert forall|id: TxId| deps(self.index@, k).contains(id) implies cands@.contains(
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

    /// The pool as the spec sees it, with each transaction's recorded reads.
    pub closed spec fn recorded(&self) -> Map<TxId, Recorded<V::Tx>> {
        self.txs@.map_values(|e: Entry<V::Tx>| Recorded { tx: e.tx, reads: e.fp@ })
    }

    /// Admit a transaction validated elsewhere, given the reads that validation made.
    /// The caller promises the reads justify the transaction; this checks they still hold.
    pub fn add_recorded<S: StateReader>(&mut self, id: TxId, tx: V::Tx, fp: Vec<Read>, state: &S) -> (added: bool)
        requires
            old(self).inv(),
            state.wf(),
            state.snapshot() == old(self).tip(),
            fp_rule(old(self).validator(), Entry { tx, fp }),
        ensures
            final(self).inv(),
            final(self).tip() == old(self).tip(),
            final(self).validator() == old(self).validator(),
            final(self).recorded() == naive_add_recorded(
                old(self).recorded(),
                final(self).tip(),
                id,
                tx,
                fp@,
            ),
            added == (!old(self).recorded().contains_key(id) && holds(fp@, final(self).tip())),
            added ==> final(self).validator().valid(&tx, final(self).tip()),
    {
        if self.txs.contains_key(&id) {
            return false;
        }
        if !Self::fp_holds(&fp, state) {
            return false;
        }
        let e = Entry { tx, fp };
        self.put(id, e);
        assert(self.recorded() =~= old(self).recorded().insert(id, Recorded { tx, reads: fp@ }));
        assert(self.sem(self.tip@)) by {
            assert forall|id2: TxId| #[trigger] self.txs@.contains_key(id2) implies fp_rule(
                &self.v,
                self.txs@[id2],
            ) && holds(self.txs@[id2].fp@, self.tip@) by {
                if id2 != id {
                    assert(old(self).txs@.contains_key(id2));
                }
            }
        }
        assert(self.txs@.contains_key(id) && holds(self.txs@[id].fp@, self.tip@));
        true
    }

    /// Whether any pooled transaction's footprint reads key k.
    pub fn has_deps(&self, k: Key) -> (b: bool)
        requires
            self.inv(),
        ensures
            b == exists|id: TxId|
                self.recorded().contains_key(id) && keys(self.recorded()[id].reads).contains(k),
    {
        let b = self.index.contains_key(&k);
        proof {
            if b {
                let l = self.index@[k]@;
                assert(l.len() > 0);
                assert(l.to_set().contains(l[0])) by {
                    assert(l.contains(l[0]));
                }
                assert(deps(self.index@, k).contains(l[0]));
                assert(self.recorded().contains_key(l[0]) && keys(self.recorded()[l[0]].reads).contains(k));
            } else {
                assert forall|id: TxId|
                    !(self.recorded().contains_key(id) && keys(self.recorded()[id].reads).contains(k)) by {
                    assert(!deps(self.index@, k).contains(id));
                }
            }
        }
        b
    }

    /// Advance to a new state and remove every transaction whose recorded reads no longer
    /// hold, without re-validating. The caller passes every key whose value changed.
    pub fn take_stale<S: StateReader>(&mut self, changed: &Vec<Key>, new_state: &S) -> (stale: Vec<TxId>)
        requires
            old(self).inv(),
            new_state.wf(),
            forall|k: Key|
                lookup(new_state.snapshot(), k) != lookup(old(self).tip(), k) ==> changed@.contains(k),
        ensures
            final(self).inv(),
            final(self).tip() == new_state.snapshot(),
            final(self).validator() == old(self).validator(),
            final(self).recorded() == naive_take_stale(old(self).recorded(), new_state.snapshot()),
            // the returned ids are exactly the removed transactions
            forall|id: TxId|
                stale@.contains(id) <==> old(self).recorded().contains_key(id) && !final(
                    self
                ).recorded().contains_key(id),
    {
        let ghost s0 = self.tip@;
        let ghost s1 = new_state.snapshot();
        let cands = self.candidates(changed);
        let mut stale: Vec<TxId> = Vec::new();

        assert forall|id: TxId| #[trigger]
            self.txs@.contains_key(id) && !holds(self.txs@[id].fp@, s1) implies cands@.contains(id) by {
            let fp = self.txs@[id].fp@;
            assert(holds(fp, s0));
            if forall|k: Key| keys(fp).contains(k) ==> lookup(s0, k) == lookup(s1, k) {
                lemma_holds_frame(fp, s0, s1);
            }
            let k = choose|k: Key| keys(fp).contains(k) && lookup(s0, k) != lookup(s1, k);
            assert(changed@.contains(k));
            let j = choose|j: int| 0 <= j < changed@.len() && changed@[j] == k;
            assert(deps(self.index@, k).contains(id));
            assert(deps(self.index@, changed@[j]).contains(id));
        }

        let mut c: usize = 0;
        while c < cands.len()
            invariant
                0 <= c <= cands.len(),
                self.wf_index(),
                self.v == old(self).v,
                self.tip == old(self).tip,
                s0 == old(self).tip@,
                s1 == new_state.snapshot(),
                new_state.wf(),
                // what is left is unchanged
                forall|id: TxId| #[trigger]
                    self.txs@.contains_key(id) ==> old(self).txs@.contains_key(id) && self.txs@[id]
                        == old(self).txs@[id],
                // a remaining broken footprint is still waiting in the candidate list
                forall|id: TxId| #[trigger]
                    self.txs@.contains_key(id) ==> holds(self.txs@[id].fp@, s1) || exists|c2: int|
                        c <= c2 < cands@.len() && cands@[c2] == id,
                // removed means returned, and returned means its footprint broke
                forall|id: TxId|
                    stale@.contains(id) <==> old(self).txs@.contains_key(id) && !self.txs@.contains_key(
                        id,
                    ),
                forall|id: TxId|
                    stale@.contains(id) ==> !holds(old(self).txs@[id].fp@, s1),
            decreases cands.len() - c,
        {
            let id = cands[c];
            let ghost before = self.txs@;
            let broken = match self.txs.get(&id) {
                None => false,
                Some(e) => !Self::fp_holds(&e.fp, new_state),
            };
            if broken {
                let _ = self.take(id);
                proof {
                    lemma_push_contains(stale@, id);
                }
                stale.push(id);
            }
            assert forall|id2: TxId| #[trigger] self.txs@.contains_key(id2) implies holds(
                self.txs@[id2].fp@,
                s1,
            ) || exists|c2: int| c + 1 <= c2 < cands@.len() && cands@[c2] == id2 by {
                assert(before.contains_key(id2));
                if id2 != id && !holds(before[id2].fp@, s1) {
                    let c2 = choose|c2: int| c <= c2 < cands@.len() && cands@[c2] == id2;
                    assert(c + 1 <= c2 < cands@.len() && cands@[c2] == id2);
                }
            }
            c += 1;
        }
        self.tip = Ghost(s1);
        assert(self.sem(s1)) by {
            assert forall|id: TxId| #[trigger] self.txs@.contains_key(id) implies fp_rule(
                &self.v,
                self.txs@[id],
            ) && holds(self.txs@[id].fp@, s1) by {
                assert(old(self).txs@.contains_key(id));
            }
        }
        assert(self.recorded() =~= naive_take_stale(old(self).recorded(), s1)) by {
            assert forall|id: TxId|
                self.recorded().contains_key(id) <==> (old(self).recorded().contains_key(id) && holds(
                    old(self).recorded()[id].reads,
                    s1,
                )) by {
                if self.txs@.contains_key(id) {
                    assert(old(self).txs@.contains_key(id));
                    assert(holds(self.txs@[id].fp@, s1));
                }
                if old(self).txs@.contains_key(id) && !self.txs@.contains_key(id) {
                    assert(stale@.contains(id));
                }
            }
        }
        stale
    }
}

impl<V: Validator> Pool<V> {
    /// Admit a transaction if its id is new and it validates at the tip.
    pub fn add<S: StateReader>(&mut self, id: TxId, tx: V::Tx, state: &S) -> (added: bool)
        requires
            old(self).inv(),
            state.wf(),
            state.snapshot() == old(self).tip(),
        ensures
            final(self).inv(),
            final(self).tip() == old(self).tip(),
            final(self).validator() == old(self).validator(),
            final(self)@ == naive_add(final(self).validator(), old(self)@, final(self).tip(), id, tx),
            added == (!old(self)@.contains_key(id) && final(self).validator().valid(&tx, final(self).tip())),
    {
        if self.txs.contains_key(&id) {
            return false;
        }
        let mut rec = Recorder::new(state);
        let ok = self.v.validate(&tx, &mut rec);
        if !ok {
            return false;
        }
        let fp = rec.finish();
        let e = Entry { tx, fp };
        self.put(id, e);
        assert(self@ =~= old(self)@.insert(id, tx));
        assert(self.sem(self.tip@)) by {
            assert forall|id2: TxId| #[trigger] self.txs@.contains_key(id2) implies fp_rule(
                &self.v,
                self.txs@[id2],
            ) && holds(self.txs@[id2].fp@, self.tip@) by {
                if id2 != id {
                    assert(old(self).txs@.contains_key(id2));
                }
            }
        }
        true
    }

    /// Advance to a new state. The caller passes every key whose value changed.
    /// Only transactions indexed under a changed key are looked at, and only those whose
    /// recorded reads no longer hold are re-validated.
    pub fn on_block<S: StateReader>(&mut self, changed: &Vec<Key>, new_state: &S) -> (evicted: Vec<TxId>)
        requires
            old(self).inv(),
            new_state.wf(),
            forall|k: Key|
                lookup(new_state.snapshot(), k) != lookup(old(self).tip(), k) ==> changed@.contains(k),
        ensures
            final(self).inv(),
            final(self).tip() == new_state.snapshot(),
            final(self).validator() == old(self).validator(),
            final(self)@ == naive_on_block(final(self).validator(), old(self)@, new_state.snapshot()),
            forall|id: TxId|
                evicted@.contains(id) <==> old(self)@.contains_key(id) && !final(self)@.contains_key(id),
    {
        let ghost s0 = self.tip@;
        let ghost s1 = new_state.snapshot();
        let cands = self.candidates(changed);
        let mut evicted: Vec<TxId> = Vec::new();

        // Anything not a candidate still has a footprint that holds on the new state.
        assert forall|id: TxId| #[trigger]
            self.txs@.contains_key(id) && !holds(self.txs@[id].fp@, s1) implies cands@.contains(id) by {
            let fp = self.txs@[id].fp@;
            assert(holds(fp, s0));
            if forall|k: Key| keys(fp).contains(k) ==> lookup(s0, k) == lookup(s1, k) {
                lemma_holds_frame(fp, s0, s1);
            }
            let k = choose|k: Key| keys(fp).contains(k) && lookup(s0, k) != lookup(s1, k);
            assert(changed@.contains(k));
            let j = choose|j: int| 0 <= j < changed@.len() && changed@[j] == k;
            assert(deps(self.index@, k).contains(id));
            assert(deps(self.index@, changed@[j]).contains(id));
        }

        let mut c: usize = 0;
        while c < cands.len()
            invariant
                0 <= c <= cands.len(),
                self.wf_index(),
                self.v == old(self).v,
                self.tip == old(self).tip,
                s0 == old(self).tip@,
                s1 == new_state.snapshot(),
                new_state.wf(),
                // every pooled footprint is justified, and holds on the new state unless
                // its transaction is still waiting in the candidate list
                forall|id: TxId| #[trigger]
                    self.txs@.contains_key(id) ==> fp_rule(&self.v, self.txs@[id]) && (holds(
                        self.txs@[id].fp@,
                        s1,
                    ) || exists|c2: int| c <= c2 < cands@.len() && cands@[c2] == id),
                // nothing is added or altered
                forall|id: TxId| #[trigger]
                    self.txs@.contains_key(id) ==> old(self).txs@.contains_key(id) && self.txs@[id].tx
                        == old(self).txs@[id].tx,
                // only invalid transactions are dropped
                forall|id: TxId| #[trigger]
                    old(self).txs@.contains_key(id) && !self.txs@.contains_key(id) ==> !self.v.valid(
                        &old(self).txs@[id].tx,
                        s1,
                    ),
                forall|id: TxId|
                    evicted@.contains(id) <==> old(self).txs@.contains_key(id) && !self.txs@.contains_key(
                        id,
                    ),
            decreases cands.len() - c,
        {
            let id = cands[c];
            let ghost before = self.txs@;
            let stale = match self.txs.get(&id) {
                None => false,
                Some(e) => !Self::fp_holds(&e.fp, new_state),
            };
            if stale {
                let e = self.take(id);
                let mut rec = Recorder::new(new_state);
                let ok = self.v.validate(&e.tx, &mut rec);
                if ok {
                    let fp = rec.finish();
                    let e2 = Entry { tx: e.tx, fp };
                    self.put(id, e2);
                } else {
                    proof {
                        lemma_push_contains(evicted@, id);
                    }
                    evicted.push(id);
                }
            }
            assert forall|id2: TxId| #[trigger] self.txs@.contains_key(id2) implies fp_rule(
                &self.v,
                self.txs@[id2],
            ) && (holds(self.txs@[id2].fp@, s1) || exists|c2: int|
                c + 1 <= c2 < cands@.len() && cands@[c2] == id2) by {
                if id2 != id {
                    assert(before.contains_key(id2));
                    if !holds(before[id2].fp@, s1) {
                        let c2 = choose|c2: int| c <= c2 < cands@.len() && cands@[c2] == id2;
                        assert(c + 1 <= c2 < cands@.len() && cands@[c2] == id2);
                    }
                } else {
                    assert(before.contains_key(id2));
                }
            }
            c += 1;
        }
        self.tip = Ghost(s1);
        assert(self.sem(s1));
        assert(self@ =~= naive_on_block(&self.v, old(self)@, s1)) by {
            assert forall|id: TxId|
                self@.contains_key(id) <==> (old(self)@.contains_key(id) && self.v.valid(
                    &old(self)@[id],
                    s1,
                )) by {
                if self.txs@.contains_key(id) {
                    assert(old(self).txs@.contains_key(id));
                    assert(holds(self.txs@[id].fp@, s1));
                }
                if old(self).txs@.contains_key(id) && !self.txs@.contains_key(id) {
                }
            }
        }
        evicted
    }
}

} // verus!
