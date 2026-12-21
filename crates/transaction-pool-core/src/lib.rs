//! Footprint-indexed transaction pool core, verified against a naive pool.
//!
//! Spec: the pool is the set of submitted transactions that pass validate(tx, tip).
//! Implementation: each transaction carries the reads its validation made (its footprint);
//! an index maps each state key to the transactions that read it; a block only re-checks the
//! transactions indexed under the keys it changed.
//!
//! Verify with ./verify.sh. A normal build erases the contracts and proofs.

// Parameters read only by erased proof code look unused to rustc.
#![allow(unused_variables)]
#![allow(
    clippy::len_without_is_empty,
    clippy::len_zero,
    clippy::manual_unwrap_or_default,
    clippy::new_without_default,
    clippy::ptr_arg,
    reason = "the forms Verus has specifications for"
)]
use vstd::{hash_map::HashMapWithView, prelude::*};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::laws_eq::group_laws_eq};

pub type Key = u64;
pub type Val = u64;
pub type TxId = u64;
pub type State = Map<Key, Val>;

/// A state maps every key to a value; absent keys read as zero.
pub open spec fn lookup(s: State, k: Key) -> Val {
    if s.contains_key(k) { s[k] } else { 0 }
}

pub trait StateReader {
    spec fn snapshot(&self) -> State;

    /// Whatever the reader needs to hold for get to be meaningful.
    spec fn wf(&self) -> bool;

    fn get(&self, k: Key) -> (v: Val)
        requires
            self.wf(),
        ensures
            v == lookup(self.snapshot(), k),
    ;
}

/// One recorded read: either the exact value of a key, or the outcome of a comparison.
pub enum Read {
    Eq { key: Key, val: Val },
    AtLeast { key: Key, bound: Val, res: bool },
}

impl Read {
    pub open spec fn key(self) -> Key {
        match self {
            Read::Eq { key, .. } => key,
            Read::AtLeast { key, .. } => key,
        }
    }

    /// The read would return the same thing on state s.
    pub open spec fn ok(self, s: State) -> bool {
        match self {
            Read::Eq { key, val } => lookup(s, key) == val,
            Read::AtLeast { key, bound, res } => (lookup(s, key) >= bound) == res,
        }
    }

    pub fn key_of(&self) -> (k: Key)
        ensures
            k == self.key(),
    {
        match self {
            Read::Eq { key, .. } => *key,
            Read::AtLeast { key, .. } => *key,
        }
    }

    pub fn check<S: StateReader>(&self, s: &S) -> (b: bool)
        requires
            s.wf(),
        ensures
            b == self.ok(s.snapshot()),
    {
        match self {
            Read::Eq { key, val } => s.get(*key) == *val,
            Read::AtLeast { key, bound, res } => (s.get(*key) >= *bound) == *res,
        }
    }
}

/// Every recorded read returns the same thing on state s.
pub open spec fn holds(fp: Seq<Read>, s: State) -> bool {
    forall|i: int| 0 <= i < fp.len() ==> (#[trigger] fp[i]).ok(s)
}

/// The keys of the first n reads.
pub open spec fn keys_upto(fp: Seq<Read>, n: int) -> Set<Key>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        keys_upto(fp, n - 1).insert(fp[n - 1].key())
    }
}

pub open spec fn keys(fp: Seq<Read>) -> Set<Key> {
    keys_upto(fp, fp.len() as int)
}

pub proof fn lemma_keys_has(fp: Seq<Read>, n: int, i: int)
    requires
        0 <= i < n <= fp.len(),
    ensures
        keys_upto(fp, n).contains(fp[i].key()),
    decreases n,
{
    if i < n - 1 {
        lemma_keys_has(fp, n - 1, i);
    }
}

pub proof fn lemma_keys_witness(fp: Seq<Read>, n: int, k: Key) -> (i: int)
    requires
        0 <= n <= fp.len(),
        keys_upto(fp, n).contains(k),
    ensures
        0 <= i < n,
        fp[i].key() == k,
    decreases n,
{
    if fp[n - 1].key() == k {
        n - 1
    } else {
        lemma_keys_witness(fp, n - 1, k)
    }
}

/// Frame: two states that agree on every key of a footprint agree on whether it holds.
pub proof fn lemma_holds_frame(fp: Seq<Read>, s1: State, s2: State)
    requires
        holds(fp, s1),
        forall|k: Key| keys(fp).contains(k) ==> lookup(s1, k) == lookup(s2, k),
    ensures
        holds(fp, s2),
{
    assert forall|i: int| 0 <= i < fp.len() implies (#[trigger] fp[i]).ok(s2) by {
        lemma_keys_has(fp, fp.len() as int, i);
        assert(fp[i].ok(s1));
    }
}

/// The only way a validator can read state. Every read is logged.
pub struct Recorder<'a, S: StateReader> {
    state: &'a S,
    log: Vec<Read>,
}

impl<'a, S: StateReader> Recorder<'a, S> {
    /// Every logged read holds on the state it was made against. The fields are private, so
    /// code outside this module can only change a Recorder through read and at_least, which
    /// keep this.
    pub closed spec fn wf(&self) -> bool {
        self.state.wf() && holds(self.log@, self.state.snapshot())
    }

    pub closed spec fn state(&self) -> State {
        self.state.snapshot()
    }

    pub closed spec fn log(&self) -> Seq<Read> {
        self.log@
    }

    pub fn new(state: &'a S) -> (r: Self)
        requires
            state.wf(),
        ensures
            r.state() == state.snapshot(),
            r.log().len() == 0,
            r.wf(),
    {
        Recorder { state, log: Vec::new() }
    }

    pub fn read(&mut self, k: Key) -> (v: Val)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            v == lookup(final(self).state(), k),
            final(self).state() == old(self).state(),
            final(self).log() == old(self).log().push(Read::Eq { key: k, val: v }),
    {
        let v = self.state.get(k);
        self.log.push(Read::Eq { key: k, val: v });
        v
    }

    pub fn at_least(&mut self, k: Key, bound: Val) -> (b: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            b == (lookup(final(self).state(), k) >= bound),
            final(self).state() == old(self).state(),
            final(self).log() == old(self).log().push(Read::AtLeast { key: k, bound, res: b }),
    {
        let b = self.state.get(k) >= bound;
        self.log.push(Read::AtLeast { key: k, bound, res: b });
        b
    }

    pub proof fn lemma_log_holds(&self)
        requires
            self.wf(),
        ensures
            holds(self.log(), self.state()),
    {
    }

    fn finish(self) -> (fp: Vec<Read>)
        requires
            self.wf(),
        ensures
            fp@ == self.log(),
            holds(fp@, self.state()),
    {
        self.log
    }
}

/// The validity predicate. The pool's proofs never look inside it.
pub trait Validity {
    type Tx;

    spec fn valid(&self, tx: &Self::Tx, s: State) -> bool;
}

/// Validity as decided by a validator the pool does not run: an uninterpreted predicate.
pub uninterp spec fn external_valid<T>(tx: T, s: State) -> bool;

/// Marks a pool whose transactions are validated elsewhere and admitted with add_recorded.
pub struct External<T>(pub core::marker::PhantomData<T>);

impl<T> Validity for External<T> {
    type Tx = T;

    open spec fn valid(&self, tx: &T, s: State) -> bool {
        external_valid(*tx, s)
    }
}

/// A validator the pool can run itself.
pub trait Validator: Validity {
    fn validate<S: StateReader>(&self, tx: &Self::Tx, rec: &mut Recorder<'_, S>) -> (ok: bool)
        requires
            old(rec).wf(),
            old(rec).log().len() == 0,
        ensures
            final(rec).wf(),
            final(rec).state() == old(rec).state(),
            ok == self.valid(tx, final(rec).state()),
            // Footprint rule: any state on which the logged reads return the same thing
            // gets the same verdict.
            forall|s2: State| #[trigger] holds(final(rec).log(), s2) ==> self.valid(tx, s2) == ok,
    ;
}

pub struct Entry<T> {
    pub tx: T,
    pub fp: Vec<Read>,
}

/// Transactions indexed under key k.
pub open spec fn deps(index: Map<Key, Vec<TxId>>, k: Key) -> Set<TxId> {
    if index.contains_key(k) { index[k]@.to_set() } else { Set::empty() }
}

pub open spec fn no_empty(index: Map<Key, Vec<TxId>>) -> bool {
    forall|k: Key| index.contains_key(k) ==> (#[trigger] index[k])@.len() > 0
}

proof fn lemma_push_to_set(s: Seq<TxId>, x: TxId)
    ensures
        s.push(x).to_set() =~= s.to_set().insert(x),
{
    let t = s.push(x);
    assert forall|y: TxId| t.to_set().contains(y) <==> s.to_set().insert(x).contains(y) by {
        if t.contains(y) {
            let i = choose|i: int| 0 <= i < t.len() && t[i] == y;
            if i < s.len() {
                assert(s[i] == y);
            }
        }
        if s.contains(y) {
            let i = choose|i: int| 0 <= i < s.len() && s[i] == y;
            assert(t[i] == y);
        }
        if y == x {
            assert(t[s.len() as int] == x);
        }
    }
}

proof fn lemma_push_contains(s: Seq<TxId>, x: TxId)
    ensures
        forall|y: TxId| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)),
{
    lemma_push_to_set(s, x);
    assert forall|y: TxId| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)) by {
        assert(s.push(x).to_set().contains(y) <==> s.to_set().insert(x).contains(y));
    }
}

fn index_add(index: &mut HashMapWithView<Key, Vec<TxId>>, k: Key, id: TxId)
    requires
        old(index).well_formed(),
        no_empty(old(index)@),
    ensures
        final(index).well_formed(),
        no_empty(final(index)@),
        deps(final(index)@, k) == deps(old(index)@, k).insert(id),
        forall|k2: Key| k2 != k ==> deps(final(index)@, k2) == deps(old(index)@, k2),
{
    let mut l = match index.remove(&k) {
        Some(l) => l,
        None => Vec::new(),
    };
    proof {
        lemma_push_to_set(l@, id);
    }
    l.push(id);
    index.insert(k, l);
}

/// Copy of l without id.
fn without(l: &Vec<TxId>, id: TxId) -> (r: Vec<TxId>)
    ensures
        r@.to_set() == l@.to_set().remove(id),
{
    let mut r: Vec<TxId> = Vec::new();
    let mut i: usize = 0;
    while i < l.len()
        invariant
            0 <= i <= l.len(),
            r@.to_set() =~= l@.subrange(0, i as int).to_set().remove(id),
        decreases l.len() - i,
    {
        let x = l[i];
        proof {
            let a = l@.subrange(0, i as int);
            let b = l@.subrange(0, i as int + 1);
            assert(b =~= a.push(x));
            lemma_push_to_set(a, x);
            lemma_push_to_set(r@, x);
        }
        if x != id {
            r.push(x);
        }
        i += 1;
    }
    proof {
        assert(l@.subrange(0, l.len() as int) =~= l@);
    }
    r
}

fn index_remove(index: &mut HashMapWithView<Key, Vec<TxId>>, k: Key, id: TxId)
    requires
        old(index).well_formed(),
        no_empty(old(index)@),
    ensures
        final(index).well_formed(),
        no_empty(final(index)@),
        deps(final(index)@, k) == deps(old(index)@, k).remove(id),
        forall|k2: Key| k2 != k ==> deps(final(index)@, k2) == deps(old(index)@, k2),
{
    match index.remove(&k) {
        None => {
            assert(deps(index@, k) =~= deps(old(index)@, k).remove(id));
        },
        Some(l) => {
            let r = without(&l, id);
            if r.len() > 0 {
                index.insert(k, r);
            } else {
                assert(r@.to_set() =~= Set::<TxId>::empty()) by {
                    assert forall|y: TxId| !r@.to_set().contains(y) by {
                        if r@.contains(y) {
                            let i = choose|i: int| 0 <= i < r@.len() && r@[i] == y;
                        }
                    }
                }
            }
        },
    }
}

pub struct Pool<V: Validity> {
    v: V,
    txs: HashMapWithView<TxId, Entry<V::Tx>>,
    index: HashMapWithView<Key, Vec<TxId>>,
    tip: Ghost<State>,
}

/// A stored footprint justifies its transaction: wherever it holds, the transaction is valid.
pub open spec fn fp_rule<V: Validity>(v: &V, e: Entry<V::Tx>) -> bool {
    forall|s2: State| #[trigger] holds(e.fp@, s2) ==> v.valid(&e.tx, s2)
}

/// The naive pool's block step: keep exactly the transactions still valid on the new state.
pub open spec fn naive_on_block<V: Validity>(v: &V, txs: Map<TxId, V::Tx>, s: State) -> Map<TxId, V::Tx> {
    txs.filter_keys(|id: TxId| v.valid(&txs[id], s))
}

/// The naive pool's add step: admit iff the id is new and the transaction is valid at the tip.
pub open spec fn naive_add<V: Validity>(v: &V, txs: Map<TxId, V::Tx>, s: State, id: TxId, tx: V::Tx) -> Map<TxId, V::Tx> {
    if !txs.contains_key(id) && v.valid(&tx, s) { txs.insert(id, tx) } else { txs }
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

    /// The reads recorded for a pooled transaction.
    pub closed spec fn footprint(&self, id: TxId) -> Seq<Read> {
        self.txs@[id].fp@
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
            added == (!old(self)@.contains_key(id) && holds(fp@, final(self).tip())),
            final(self)@ == if added { old(self)@.insert(id, tx) } else { old(self)@ },
            added ==> final(self).footprint(id) == fp@,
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

    /// Whether any pooled transaction's footprint reads key k.
    pub fn has_deps(&self, k: Key) -> (b: bool)
        requires
            self.inv(),
        ensures
            b == exists|id: TxId| self@.contains_key(id) && keys(self.footprint(id)).contains(k),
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
                assert(self@.contains_key(l[0]) && keys(self.footprint(l[0])).contains(k));
            } else {
                assert forall|id: TxId| !(self@.contains_key(id) && keys(self.footprint(id)).contains(k)) by {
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
            // exactly the transactions whose footprint broke are returned and removed
            forall|id: TxId|
                stale@.contains(id) <==> old(self)@.contains_key(id) && !holds(
                    old(self).footprint(id),
                    new_state.snapshot(),
                ),
            forall|id: TxId|
                final(self)@.contains_key(id) <==> old(self)@.contains_key(id) && !stale@.contains(id),
            forall|id: TxId| #[trigger]
                final(self)@.contains_key(id) ==> final(self)@[id] == old(self)@[id]
                    && final(self).footprint(id) == old(self).footprint(id),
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
        assert forall|id: TxId|
            stale@.contains(id) <==> old(self)@.contains_key(id) && !holds(old(self).footprint(id), s1) by {
            if old(self).txs@.contains_key(id) && !holds(old(self).txs@[id].fp@, s1) {
                if self.txs@.contains_key(id) {
                    assert(holds(self.txs@[id].fp@, s1));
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

/// A simple in-memory state, for tests and benchmarks.
pub struct MapState {
    m: HashMapWithView<Key, Val>,
}

impl MapState {
    pub fn new() -> (s: Self)
        ensures
            s.wf(),
            s.snapshot() == Map::<Key, Val>::empty(),
    {
        MapState { m: HashMapWithView::new() }
    }

    pub fn unset(&mut self, k: Key)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).snapshot() == old(self).snapshot().remove(k),
    {
        self.m.remove(&k);
    }

    pub fn set(&mut self, k: Key, v: Val)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).snapshot() == old(self).snapshot().insert(k, v),
    {
        self.m.insert(k, v);
    }
}

impl StateReader for MapState {
    closed spec fn snapshot(&self) -> State {
        self.m@
    }

    closed spec fn wf(&self) -> bool {
        self.m.well_formed()
    }

    fn get(&self, k: Key) -> (v: Val) {
        match self.m.get(&k) {
            Some(v) => *v,
            None => 0,
        }
    }
}

/// Example transaction: a nonce check, a fee-balance check, and "any of these pools has
/// enough liquidity", the shape of the fee AMM check.
pub struct FeeTx {
    pub nonce_key: Key,
    pub nonce: Val,
    pub bal_key: Key,
    pub fee: Val,
    pub liq_keys: Vec<Key>,
    pub need: Val,
}

pub struct FeeValidator;

impl Validity for FeeValidator {
    type Tx = FeeTx;

    open spec fn valid(&self, tx: &FeeTx, s: State) -> bool {
        &&& lookup(s, tx.nonce_key) == tx.nonce
        &&& lookup(s, tx.bal_key) >= tx.fee
        &&& exists|i: int| 0 <= i < tx.liq_keys@.len() && lookup(s, #[trigger] tx.liq_keys@[i]) >= tx.need
    }
}

impl Validator for FeeValidator {

    /// Stops at the first failing check and at the first pool with enough liquidity. Verus
    /// proves the footprint rule for every exit.
    fn validate<S: StateReader>(&self, tx: &FeeTx, rec: &mut Recorder<'_, S>) -> (ok: bool) {
        let ghost s = rec.state();
        let n = rec.read(tx.nonce_key);
        if n != tx.nonce {
            assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
                assert(rec.log()[0].ok(s2));
            }
            return false;
        }
        let funded = rec.at_least(tx.bal_key, tx.fee);
        if !funded {
            assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
                assert(rec.log()[1].ok(s2));
            }
            return false;
        }
        let mut i: usize = 0;
        while i < tx.liq_keys.len()
            invariant
                0 <= i <= tx.liq_keys.len(),
                rec.wf(),
                rec.state() == s,
                s == old(rec).state(),
                lookup(s, tx.nonce_key) == tx.nonce,
                lookup(s, tx.bal_key) >= tx.fee,
                rec.log().len() == 2 + i,
                rec.log()[0] == (Read::Eq { key: tx.nonce_key, val: tx.nonce }),
                rec.log()[1] == (Read::AtLeast { key: tx.bal_key, bound: tx.fee, res: true }),
                forall|j: int|
                    0 <= j < i ==> #[trigger] rec.log()[2 + j] == (Read::AtLeast {
                        key: tx.liq_keys@[j],
                        bound: tx.need,
                        res: false,
                    }),
                forall|j: int| 0 <= j < i ==> lookup(s, #[trigger] tx.liq_keys@[j]) < tx.need,
            decreases tx.liq_keys.len() - i,
        {
            let hit = rec.at_least(tx.liq_keys[i], tx.need);
            if hit {
                assert(lookup(s, tx.liq_keys@[i as int]) >= tx.need);
                assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies self.valid(tx, s2) by {
                    assert(rec.log()[0].ok(s2));
                    assert(rec.log()[1].ok(s2));
                    assert(rec.log()[2 + i].ok(s2));
                    assert(lookup(s2, tx.liq_keys@[i as int]) >= tx.need);
                }
                return true;
            }
            i += 1;
        }
        assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
            assert forall|j: int| 0 <= j < tx.liq_keys@.len() implies lookup(
                s2,
                #[trigger] tx.liq_keys@[j],
            ) < tx.need by {
                assert(rec.log()[2 + j].ok(s2));
            }
        }
        false
    }
}

#[cfg(verus_keep_ghost)]
/// Verified end-to-end use of the public API. Shows the preconditions can be met together
/// and that the contracts are strong enough to predict the pool's contents.
fn demo()
{
    let mut st = MapState::new();
    st.set(1, 5);  // nonce slot
    st.set(2, 100);  // fee balance
    st.set(10, 0);  // pool A: empty
    st.set(11, 50);  // pool B: liquid
    let mut pool = Pool::new(FeeValidator, &st);

    let mut liq = Vec::new();
    liq.push(10);
    liq.push(11);
    let tx = FeeTx { nonce_key: 1, nonce: 5, bal_key: 2, fee: 30, liq_keys: liq, need: 40 };
    assert(lookup(st.snapshot(), tx.liq_keys@[1]) >= tx.need);
    let added = pool.add(7, tx, &st);
    assert(added);
    assert(pool@.contains_key(7));

    // Drain pool B. The transaction relied on it, so it must go.
    let ghost s0 = st.snapshot();
    st.set(11, 0);
    let mut changed = Vec::new();
    changed.push(11);
    assert forall|k: Key| lookup(st.snapshot(), k) != lookup(s0, k) implies changed@.contains(k) by {
        assert(k == 11);
        assert(changed@[0] == 11);
    }
    let ghost before = pool@;
    let _ = pool.on_block(&changed, &st);
    assert(!FeeValidator.valid(&before[7], st.snapshot()));
    assert(!pool@.contains_key(7));
}

} // verus!
