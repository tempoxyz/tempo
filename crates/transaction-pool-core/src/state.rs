//! A simple in-memory state.

use crate::spec::*;
use vstd::{hash_map::HashMapWithView, prelude::*};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::laws_eq::group_laws_eq};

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

} // verus!
