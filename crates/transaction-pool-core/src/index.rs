//! The index from state key to the transactions that read it.

#[cfg(verus_keep_ghost)]
use crate::lemmas::lemma_push_to_set;
use crate::spec::{Key, TxId};
use vstd::{hash_map::HashMapWithView, prelude::*};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::laws_eq::group_laws_eq};

/// Transactions indexed under key k.
pub open spec fn deps(index: Map<Key, Vec<TxId>>, k: Key) -> Set<TxId> {
    if index.contains_key(k) { index[k]@.to_set() } else { Set::empty() }
}

pub open spec fn no_empty(index: Map<Key, Vec<TxId>>) -> bool {
    forall|k: Key| index.contains_key(k) ==> (#[trigger] index[k])@.len() > 0
}

pub(crate) fn index_add(index: &mut HashMapWithView<Key, Vec<TxId>>, k: Key, id: TxId)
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

pub(crate) fn index_remove(index: &mut HashMapWithView<Key, Vec<TxId>>, k: Key, id: TxId)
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

} // verus!
