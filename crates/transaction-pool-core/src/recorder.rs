//! The recorder: the only way a validator reads state.

use crate::spec::*;
use vstd::prelude::*;

verus! {

impl Read {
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

    pub(crate) fn finish(self) -> (fp: Vec<Read>)
        requires
            self.wf(),
        ensures
            fp@ == self.log(),
            holds(fp@, self.state()),
    {
        self.log
    }
}

} // verus!
