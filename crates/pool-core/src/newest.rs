//! The queued transactions of each authority, newest first.

#[cfg(verus_keep_ghost)]
use crate::lemmas::lemma_prefix_contains;
use crate::spec::*;
use alloy_primitives::Address;
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::*,
    laws_eq::*,
    std_specs::{btree::*, cmp::OrdSpec, iter::IteratorSpec},
};

verus! {

broadcast use {vstd::std_specs::btree::group_btree_axioms, group_laws_cmp, group_laws_eq};

pub struct Newest<T> {
    /// By how far the id is from the highest, so that the newest is first.
    by_authority: BTreeMap<Address, BTreeMap<u64, TxKey>>,
    txs: Ghost<Map<TxKey, PooledTx<T>>>,
}

/// Ord of the type behaves, which Verus can't check for a type defined elsewhere.
pub open spec fn is_lawful_order<K: Ord>() -> bool {
    &&& obeys_cmp::<K>()
    &&& obeys_cmp_concrete_eq::<K>()
}

spec fn lists(by_authority: Map<Address, BTreeMap<u64, TxKey>>, a: Address, place: u64) -> bool {
    by_authority.contains_key(a) && by_authority[a]@.contains_key(place)
}

spec fn all_valid(by_authority: Map<Address, BTreeMap<u64, TxKey>>) -> bool {
    forall|a: Address| #[trigger] by_authority.contains_key(a) ==> btree_map_inv(&by_authority[a])
}

impl<T> View for Newest<T> {
    type V = Map<TxKey, PooledTx<T>>;

    closed spec fn view(&self) -> Self::V {
        self.txs@
    }
}

impl<T> Newest<T> {
    pub closed spec fn wf(self) -> bool {
        let by_authority = self.by_authority@;
        &&& is_lawful_order::<Address>()
        &&& btree_map_inv(&self.by_authority)
        &&& all_valid(by_authority)
        &&& forall|a: Address, place: u64| #[trigger] lists(by_authority, a, place) ==> {
            let key = by_authority[a]@[place];
            self@.contains_key(key) && names(self@[key].tx, a) && place == u64::MAX - self@[key].id
        }
        &&& forall|key: TxKey, a: Address| #[trigger] self@.contains_key(key) && #[trigger] names(self@[key].tx, a) ==> {
            let place = (u64::MAX - self@[key].id) as u64;
            lists(by_authority, a, place) && by_authority[a]@[place] == key
        }
    }

    pub fn new() -> (newest: Self)
        ensures
            is_lawful_order::<Address>() ==> newest.wf(),
            newest@ == Map::<TxKey, PooledTx<T>>::empty(),
    {
        Newest { by_authority: BTreeMap::new(), txs: Ghost(Map::empty()) }
    }

    pub fn insert(&mut self, stored: &PooledTx<T>)
        requires
            old(self).wf(),
            !old(self)@.contains_key(stored.tx.key),
            forall|other: TxKey| #[trigger] old(self)@.contains_key(other) ==> old(self)@[other].id != stored.id,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.insert(stored.tx.key, *stored),
    {
        let key = stored.tx.key;
        let place = u64::MAX - stored.id;
        let authorities = &stored.tx.authorities;
        let ghost before = self.by_authority@;
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                is_lawful_order::<Address>(),
                btree_map_inv(&self.by_authority),
                all_valid(self.by_authority@),
                forall|a: Address, p: u64| #[trigger] lists(self.by_authority@, a, p) <==> lists(before, a, p) || p == place
                    && authorities@.subrange(0, i as int).contains(Some(a)),
                forall|a: Address, p: u64| #[trigger] lists(self.by_authority@, a, p) ==> self.by_authority@[a]@[p] == if p
                    == place && authorities@.subrange(0, i as int).contains(Some(a)) {
                    key
                } else {
                    before[a]@[p]
                },
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                let ghost mid = self.by_authority@;
                match self.by_authority.get_mut(&authority) {
                    Some(keys) => {
                        keys.insert(place, key);
                    },
                    None => {
                        let mut keys = BTreeMap::new();
                        keys.insert(place, key);
                        self.by_authority.insert(authority, keys);
                    },
                }
                proof {
                    let now = self.by_authority@;
                    assert forall|a: Address, p: u64| #[trigger] lists(now, a, p) <==> lists(mid, a, p) || p == place && a
                        == authority by {}
                    assert forall|a: Address, p: u64| #[trigger] lists(now, a, p) implies now[a]@[p] == if p == place && a
                        == authority {
                        key
                    } else {
                        mid[a]@[p]
                    } by {}
                }
            }
        }
        proof {
            assert(authorities@.subrange(0, 4) =~= authorities@);
            let txs = self@.insert(key, *stored);
            assert forall|other: TxKey, a: Address| #[trigger] txs.contains_key(other) && #[trigger] names(
                txs[other].tx,
                a,
            ) implies {
                let p = (u64::MAX - txs[other].id) as u64;
                lists(self.by_authority@, a, p) && self.by_authority@[a]@[p] == other
            } by {
                let p = (u64::MAX - txs[other].id) as u64;
                if other != key {
                    assert(self@.contains_key(other) && names(self@[other].tx, a));
                    assert(lists(before, a, p) && before[a]@[p] == other);
                    assert(p != place);
                } else {
                    assert(authorities@.contains(Some(a)));
                }
                assert(lists(self.by_authority@, a, p));
            }
            self.txs@ = txs;
        }
    }

    pub fn remove(&mut self, stored: &PooledTx<T>)
        requires
            old(self).wf(),
            old(self)@.contains_key(stored.tx.key),
            old(self)@[stored.tx.key] == *stored,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.remove(stored.tx.key),
    {
        let place = u64::MAX - stored.id;
        let authorities = &stored.tx.authorities;
        let ghost before = self.by_authority@;
        for i in 0..4usize
            invariant
                self@ == old(self)@,
                is_lawful_order::<Address>(),
                btree_map_inv(&self.by_authority),
                all_valid(self.by_authority@),
                forall|a: Address, p: u64| #[trigger] lists(self.by_authority@, a, p) <==> lists(before, a, p) && !(p == place
                    && authorities@.subrange(0, i as int).contains(Some(a))),
                forall|a: Address, p: u64| #[trigger] lists(self.by_authority@, a, p) ==> self.by_authority@[a]@[p]
                    == before[a]@[p],
        {
            proof {
                lemma_prefix_contains(authorities@, i as int);
            }
            if let Some(authority) = authorities[i] {
                let ghost mid = self.by_authority@;
                let mut is_last = false;
                if let Some(keys) = self.by_authority.get_mut(&authority) {
                    keys.remove(&place);
                    is_last = keys.is_empty();
                }
                let ghost removed = self.by_authority@;
                proof {
                    assert forall|a: Address, p: u64| #[trigger] lists(removed, a, p) <==> lists(mid, a, p) && !(p == place
                        && a == authority) by {}
                    assert forall|a: Address, p: u64| #[trigger] lists(removed, a, p) implies removed[a]@[p] == mid[a]@[p] by {}
                }
                if is_last {
                    self.by_authority.remove(&authority);
                }
                proof {
                    let now = self.by_authority@;
                    assert forall|a: Address, p: u64| #[trigger] lists(now, a, p) <==> lists(removed, a, p) by {}
                    assert forall|a: Address, p: u64| #[trigger] lists(now, a, p) implies now[a]@[p] == removed[a]@[p] by {}
                }
            }
        }
        proof {
            assert(authorities@.subrange(0, 4) =~= authorities@);
            let txs = self@.remove(stored.tx.key);
            assert forall|other: TxKey, a: Address| #[trigger] txs.contains_key(other) && #[trigger] names(
                txs[other].tx,
                a,
            ) implies {
                let p = (u64::MAX - txs[other].id) as u64;
                lists(self.by_authority@, a, p) && self.by_authority@[a]@[p] == other
            } by {
                assert(self@.contains_key(other) && names(self@[other].tx, a));
                let p = (u64::MAX - txs[other].id) as u64;
                assert(lists(before, a, p) && before[a]@[p] == other);
                if p == place && authorities@.contains(Some(a)) {
                    assert(self@.contains_key(stored.tx.key) && names(self@[stored.tx.key].tx, a));
                    assert(before[a]@[place] == stored.tx.key);
                }
                assert(lists(self.by_authority@, a, p));
            }
            assert forall|a: Address, p: u64| #[trigger] lists(self.by_authority@, a, p) implies self.by_authority@[a]@[p]
                != stored.tx.key by {
                assert(lists(before, a, p));
            }
            self.txs@ = txs;
        }
    }

    /// The one that was submitted last of those that name the authority.
    pub fn get(&self, authority: &Address) -> (newest: Option<TxKey>)
        requires
            self.wf(),
        ensures
            match newest {
                Some(key) => {
                    &&& self@.contains_key(key) && names(self@[key].tx, *authority)
                    &&& forall|other: TxKey| #[trigger] self@.contains_key(other) && names(self@[other].tx, *authority)
                        ==> self@[other].id <= self@[key].id
                },
                None => forall|key: TxKey| #[trigger] self@.contains_key(key) ==> !names(self@[key].tx, *authority),
            },
    {
        let keys = self.by_authority.get(authority)?;
        let mut iter = keys.iter();
        let ghost entries = iter.remaining();
        match iter.next() {
            Some((place, key)) => {
                proof {
                    let places = entries.map_values(|kv: (&u64, &TxKey)| *kv.0);
                    assert(entries[0] == (place, key));
                    assert(keys@.contains_key(*entries[0].0));
                    assert(lists(self.by_authority@, *authority, *place));
                    assert forall|other: TxKey| #[trigger] self@.contains_key(other) && names(self@[other].tx, *authority)
                    implies self@[other].id <= self@[*key].id by {
                        let p = (u64::MAX - self@[other].id) as u64;
                        assert(lists(self.by_authority@, *authority, p));
                        assert(entries.contains((&p, &keys@[p])));
                        let i = entries.index_of((&p, &keys@[p]));
                        if i > 0 {
                            assert(places[0].cmp_spec(&places[i]) is Less);
                        }
                    }
                }
                Some(*key)
            },
            None => {
                assert forall|key: TxKey| #[trigger] self@.contains_key(key) implies !names(self@[key].tx, *authority) by {
                    if names(self@[key].tx, *authority) {
                        let p = (u64::MAX - self@[key].id) as u64;
                        assert(lists(self.by_authority@, *authority, p));
                        assert(entries.contains((&p, &keys@[p])));
                    }
                }
                None
            },
        }
    }
}

} // verus!
