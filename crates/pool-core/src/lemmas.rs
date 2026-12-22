//! Facts about sets and sums used by the proofs.

use crate::spec::*;
use vstd::prelude::*;

verus! {

pub proof fn lemma_sum_remove<K>(keys: Set<K>, value: spec_fn(K) -> nat, key: K)
    requires
        keys.contains(key),
    ensures
        sum(keys, value) == value(key) + sum(keys.remove(key), value),
    decreases keys.len(),
{
    let first = keys.choose();
    if first != key {
        lemma_sum_remove(keys.remove(first), value, key);
        lemma_sum_remove(keys.remove(key), value, first);
        assert(keys.remove(first).remove(key) =~= keys.remove(key).remove(first));
    }
}

pub proof fn lemma_sum_insert<K>(keys: Set<K>, value: spec_fn(K) -> nat, key: K)
    requires
        !keys.contains(key),
    ensures
        sum(keys.insert(key), value) == value(key) + sum(keys, value),
{
    lemma_sum_remove(keys.insert(key), value, key);
    assert(keys.insert(key).remove(key) =~= keys);
}

pub proof fn lemma_sum_same<K>(keys: Set<K>, a: spec_fn(K) -> nat, b: spec_fn(K) -> nat)
    requires
        forall|key: K| #[trigger] keys.contains(key) ==> a(key) == b(key),
    ensures
        sum(keys, a) == sum(keys, b),
    decreases keys.len(),
{
    if keys.len() != 0 {
        let key = keys.choose();
        assert(keys.contains(key));
        lemma_sum_same(keys.remove(key), a, b);
    }
}

pub proof fn lemma_sum_bound<K>(keys: Set<K>, value: spec_fn(K) -> nat, bound: nat)
    requires
        forall|key: K| #[trigger] keys.contains(key) ==> value(key) <= bound,
    ensures
        sum(keys, value) <= keys.len() * bound,
    decreases keys.len(),
{
    if keys.len() != 0 {
        let key = keys.choose();
        assert(keys.contains(key));
        lemma_sum_bound(keys.remove(key), value, bound);
        assert(keys.len() * bound == (keys.len() - 1) * bound + bound) by (nonlinear_arith);
    } else {
        assert(0 * bound == 0) by (nonlinear_arith);
    }
}

} // verus!
