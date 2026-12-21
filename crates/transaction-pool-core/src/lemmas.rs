//! Helper lemmas about lists and key sets. Proof only.

use crate::spec::*;
use vstd::prelude::*;

verus! {

/// The keys among the first n reads.
pub open spec fn keys_upto(reads: Seq<Key>, n: int) -> Set<Key>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        keys_upto(reads, n - 1).insert(reads[n - 1])
    }
}

proof fn lemma_keys_has(reads: Seq<Key>, n: int, i: int)
    requires
        0 <= i < n <= reads.len(),
    ensures
        keys_upto(reads, n).contains(reads[i]),
    decreases n,
{
    if i < n - 1 {
        lemma_keys_has(reads, n - 1, i);
    }
}

proof fn lemma_keys_witness(reads: Seq<Key>, n: int, k: Key) -> (i: int)
    requires
        0 <= n <= reads.len(),
        keys_upto(reads, n).contains(k),
    ensures
        0 <= i < n,
        reads[i] == k,
    decreases n,
{
    if reads[n - 1] == k {
        n - 1
    } else {
        lemma_keys_witness(reads, n - 1, k)
    }
}

/// The keys among all the reads are the keys the list contains.
pub(crate) proof fn lemma_keys_all(reads: Seq<Key>, k: Key)
    ensures
        keys_upto(reads, reads.len() as int).contains(k) <==> reads.contains(k),
{
    if reads.contains(k) {
        let i = choose|i: int| 0 <= i < reads.len() && reads[i] == k;
        lemma_keys_has(reads, reads.len() as int, i);
    }
    if keys_upto(reads, reads.len() as int).contains(k) {
        let i = lemma_keys_witness(reads, reads.len() as int, k);
        assert(reads[i] == k);
    }
}

pub(crate) proof fn lemma_push_to_set(s: Seq<u64>, x: u64)
    ensures
        s.push(x).to_set() =~= s.to_set().insert(x),
{
    let t = s.push(x);
    assert forall|y: u64| t.to_set().contains(y) <==> s.to_set().insert(x).contains(y) by {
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

pub(crate) proof fn lemma_push_contains(s: Seq<u64>, x: u64)
    ensures
        forall|y: u64| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)),
{
    lemma_push_to_set(s, x);
    assert forall|y: u64| #[trigger] s.push(x).contains(y) <==> (y == x || s.contains(y)) by {
        assert(s.push(x).to_set().contains(y) <==> s.to_set().insert(x).contains(y));
    }
}

} // verus!
