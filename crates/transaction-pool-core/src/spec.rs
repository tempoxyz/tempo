//! The specification: what a state, a recorded read, validity and the naive pool are.
//!
//! This is the file to review. Everything else in the crate is implementation and proof,
//! checked by Verus against the definitions here.
//!
//! The theorems are the contracts of the functions in pool.rs:
//!
//! - Pool::add: the pool afterwards equals naive_add.
//! - Pool::on_block: the pool afterwards equals naive_on_block.
//! - Pool::add_recorded: the pool afterwards equals naive_add_recorded.
//! - Pool::take_stale: the pool afterwards equals naive_take_stale, and the returned ids are
//!   exactly the removed transactions.
//! - Pool::inv, kept by every operation: a transaction is indexed under a key iff it is pooled
//!   and its recorded reads include that key, and every pooled transaction's recorded reads
//!   hold at the tip and satisfy fp_rule.
//!
//! What they assume of callers: on_block and take_stale are given every key whose value
//! changed, add and add_recorded are given the tip state, and add_recorded's reads satisfy
//! fp_rule.

use crate::recorder::Recorder;
use vstd::prelude::*;

verus! {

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

/// A stored footprint justifies its transaction: wherever it holds, the transaction is valid.
pub open spec fn fp_rule<V: Validity>(v: &V, e: Entry<V::Tx>) -> bool {
    forall|s2: State| #[trigger] holds(e.fp@, s2) ==> v.valid(&e.tx, s2)
}

/// A pooled transaction with the reads its validation made, as the spec sees it.
pub ghost struct Recorded<T> {
    pub tx: T,
    pub reads: Seq<Read>,
}

/// The naive pool's step for a transaction validated elsewhere: admit iff the id is new and
/// the reads its validation made still hold at the tip.
pub open spec fn naive_add_recorded<T>(
    pool: Map<TxId, Recorded<T>>,
    s: State,
    id: TxId,
    tx: T,
    reads: Seq<Read>,
) -> Map<TxId, Recorded<T>> {
    if !pool.contains_key(id) && holds(reads, s) {
        pool.insert(id, Recorded { tx, reads })
    } else {
        pool
    }
}

/// The naive pool's state-change step without re-validation: keep exactly the transactions
/// whose recorded reads still hold on the new state.
pub open spec fn naive_take_stale<T>(pool: Map<TxId, Recorded<T>>, s: State) -> Map<TxId, Recorded<T>> {
    pool.filter_keys(|id: TxId| holds(pool[id].reads, s))
}

/// The naive pool's block step: keep exactly the transactions still valid on the new state.
pub open spec fn naive_on_block<V: Validity>(v: &V, txs: Map<TxId, V::Tx>, s: State) -> Map<TxId, V::Tx> {
    txs.filter_keys(|id: TxId| v.valid(&txs[id], s))
}

/// The naive pool's add step: admit iff the id is new and the transaction is valid at the tip.
pub open spec fn naive_add<V: Validity>(v: &V, txs: Map<TxId, V::Tx>, s: State, id: TxId, tx: V::Tx) -> Map<TxId, V::Tx> {
    if !txs.contains_key(id) && v.valid(&tx, s) { txs.insert(id, tx) } else { txs }
}

} // verus!
