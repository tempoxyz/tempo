//! Helper lemmas about footprints and lists. Proof only.

use crate::spec::*;
use vstd::prelude::*;

verus! {

pub(crate) proof fn lemma_keys_has(fp: Seq<Read>, n: int, i: int)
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

pub(crate) proof fn lemma_keys_witness(fp: Seq<Read>, n: int, k: Key) -> (i: int)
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
pub(crate) proof fn lemma_holds_frame(fp: Seq<Read>, s1: State, s2: State)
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

pub(crate) proof fn lemma_push_to_set(s: Seq<TxId>, x: TxId)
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

pub(crate) proof fn lemma_push_contains(s: Seq<TxId>, x: TxId)
    ensures
        forall|y: TxId| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)),
{
    lemma_push_to_set(s, x);
    assert forall|y: TxId| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)) by {
        assert(s.push(x).to_set().contains(y) <==> s.to_set().insert(x).contains(y));
    }
}

} // verus!
