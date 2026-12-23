//! The builder's side of the pool: the pending transactions, best first.

#[cfg(verus_keep_ghost)]
use crate::{authorities::*, lemmas::*, moves::*};
use crate::{spec::*, subpool::*};
use std::{
    collections::{BTreeMap, HashMap},
    hash::{BuildHasher, Hash},
    sync::Arc,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::*,
    laws_eq::*,
    std_specs::{btree::*, cmp::OrdSpec, hash::*, iter::IteratorSpec},
};

verus! {

broadcast use {group_btree_axioms, group_hash_axioms, group_laws_cmp, group_laws_eq};

pub struct Listed<SequenceId, Address, T> {
    pub tip: u64,
    pub id: u64,
    pub stored: Arc<Stored<SequenceId, Address, T>>,
    /// It had its lane's next nonce in the pool, or has no lane.
    pub ready: bool,
}

impl<SequenceId, Address, T> Listed<SequenceId, Address, T> {
    pub open spec fn key(self) -> TxKey<SequenceId> {
        self.stored.key
    }

    pub open spec fn pooled(self) -> PooledTx<Address, T> {
        self.stored.pooled
    }
}

/// The next nonce the block can take from a lane.
#[derive(Clone, Copy)]
pub enum Next {
    /// The one the pool had, which the `ready` flags tell.
    Unchanged,
    At(u64),
    Never,
}

pub struct Turn<SequenceId, Address, T> {
    pub next: Next,
    /// What came up before its turn or was added since, by nonce. It overrides `sorted`, also
    /// where it is None: that transaction is gone.
    pub waiting: BTreeMap<u64, Option<Arc<Stored<SequenceId, Address, T>>>>,
}

/// The pool's pending transactions, handed out best first and in nonce order within a lane.
#[verifier::reject_recursive_types(SequenceId)]
#[verifier::reject_recursive_types(S)]
pub struct Best<SequenceId, Address, T, S> {
    /// The pool's order, best last. Transactions that aren't ready are only sorted out when they
    /// come up.
    sorted: Vec<Listed<SequenceId, Address, T>>,
    /// What became ready since, best first.
    unlocked: BTreeMap<Place, Arc<Stored<SequenceId, Address, T>>>,
    lanes: HashMap<SequenceId, Turn<SequenceId, Address, T>, S>,
    /// The unordered transactions added since, with their place in unlocked until they are taken.
    /// It overrides sorted.
    added: HashMap<SequenceId, Option<Place>, S>,
    base_fee: u64,
    last_tip: Option<u64>,
    model: Ghost<Candidates<SequenceId, Address, T>>,
}

impl<SequenceId, Address, T, S> View for Best<SequenceId, Address, T, S> {
    type V = Candidates<SequenceId, Address, T>;

    closed spec fn view(&self) -> Self::V {
        self.model@
    }
}

type Place = (u64, u64);

type Unlocked<SequenceId, Address, T> = Map<Place, Arc<Stored<SequenceId, Address, T>>>;

type Waiting<SequenceId, Address, T> = Map<u64, Option<Arc<Stored<SequenceId, Address, T>>>>;

type Places<SequenceId> = Map<SequenceId, Option<Place>>;

type Turns<SequenceId, Address, T> = Map<SequenceId, Turn<SequenceId, Address, T>>;

spec fn place_in<Address, T>(tx: PooledTx<Address, T>, base_fee: u64) -> Option<Place> {
    match tip_of(tx, base_fee) {
        Some(tip) => Some(((u64::MAX - tip) as u64, tx.id)),
        None => None,
    }
}

spec fn inner<SequenceId, Address, T>(stored: Arc<Stored<SequenceId, Address, T>>) -> Stored<SequenceId, Address, T> {
    *stored
}

// The invariant

spec fn next_of<SequenceId, Address, T>(lanes: Turns<SequenceId, Address, T>, l: SequenceId) -> Next {
    if lanes.contains_key(l) { lanes[l].next } else { Next::Unchanged }
}

spec fn waiting_of<SequenceId, Address, T>(lanes: Turns<SequenceId, Address, T>, l: SequenceId) -> Waiting<SequenceId, Address, T> {
    if lanes.contains_key(l) { lanes[l].waiting@ } else { Map::empty() }
}

spec fn is_listed<SequenceId, Address, T>(sorted: Seq<Listed<SequenceId, Address, T>>, key: TxKey<SequenceId>) -> bool {
    exists|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == key
}

spec fn is_unlocked<SequenceId, Address, T>(unlocked: Unlocked<SequenceId, Address, T>, key: TxKey<SequenceId>) -> bool {
    exists|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key == key
}

/// The next nonce to take from the lane.
spec fn is_next<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    l: SequenceId,
    next: Next,
) -> bool {
    match next {
        Next::Unchanged => !model.touched.contains(l),
        Next::At(n) => model.touched.contains(l) && model.nonces.contains_key(l) && model.nonces[l] == n,
        Next::Never => model.touched.contains(l) && !model.nonces.contains_key(l),
    }
}

/// The waiting transactions of a lane that can still be taken are the ones in the model.
spec fn is_waiting<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    l: SequenceId,
    next: Next,
    waiting: Waiting<SequenceId, Address, T>,
    n: u64,
) -> bool {
    let key = TxKey::Lane(l, n);
    &&& next is Unchanged ==> waiting[n] is Some && !model.is_ready(key)
    &&& is_live(next, n) ==> match waiting[n] {
        Some(stored) => stored.key == key && model.has(*stored),
        None => !model.txs.contains_key(key),
    }
}

/// The lane can still get to this nonce.
spec fn is_live(next: Next, n: u64) -> bool {
    match next {
        Next::Unchanged => true,
        Next::At(at) => at <= n,
        Next::Never => false,
    }
}

/// A listed transaction of a lane is still in the model, unless the lane's turn says otherwise.
spec fn is_current<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    listed: Listed<SequenceId, Address, T>,
    next: Next,
    waiting: Waiting<SequenceId, Address, T>,
) -> bool {
    let n = listed.key()->Lane_1;
    is_live(next, n) ==> {
        &&& !waiting.contains_key(n) ==> model.has(*listed.stored)
        &&& next is Unchanged ==> !waiting.contains_key(n) && listed.ready == model.is_ready(listed.key())
    }
}

spec fn lane_agrees<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    l: SequenceId,
) -> bool {
    let next = next_of(lanes, l);
    let waiting = waiting_of(lanes, l);
    &&& is_next(model, l, next)
    &&& forall|i: int| 0 <= i < sorted.len() && in_lane((#[trigger] sorted[i]).key(), l) ==> is_current(
        model,
        sorted[i],
        next,
        waiting,
    )
    &&& forall|n: u64| #[trigger] waiting.contains_key(n) ==> is_waiting(model, l, next, waiting, n)
    &&& forall|n: u64| #[trigger] model.txs.contains_key(TxKey::Lane(l, n)) && is_live(next, n) ==> waiting.contains_key(n)
        || is_listed(sorted, TxKey::Lane(l, n))
    &&& next matches Next::At(n) ==> waiting.contains_key(n) && waiting[n] is Some ==> is_unlocked(
        unlocked,
        TxKey::Lane(l, n),
    )
    &&& forall|place: Place| #[trigger] unlocked.contains_key(place) && in_lane(unlocked[place].key, l) ==> {
        &&& next == Next::At(unlocked[place].key->Lane_1)
        &&& waiting.contains_key(unlocked[place].key->Lane_1)
    }
}

/// a is evicted before b, by tip and id.
spec fn is_below<SequenceId, Address, T>(a: Listed<SequenceId, Address, T>, b: Listed<SequenceId, Address, T>) -> bool {
    a.tip < b.tip || a.tip == b.tip && a.id > b.id
}

spec fn txs_agree<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
) -> bool {
    &&& forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] model.txs.contains_key(a) && #[trigger] model.txs.contains_key(b)
        && model.txs[a].id == model.txs[b].id ==> a == b
    &&& forall|key: TxKey<SequenceId>| #[trigger] model.txs.contains_key(key) ==> tip_of(model.txs[key], model.base_fee) is Some
    &&& forall|i: int| 0 <= i < sorted.len() ==> tip_of((#[trigger] sorted[i]).pooled(), model.base_fee) == Some(sorted[i].tip)
        && sorted[i].id == sorted[i].pooled().id
    &&& forall|i: int, j: int| 0 <= i < j < sorted.len() ==> is_below(#[trigger] sorted[i], #[trigger] sorted[j])
    &&& forall|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() is Unordered && !added.contains_key(
        sorted[i].key()->Unordered_0,
    ) ==> model.has(*sorted[i].stored)
    &&& forall|place: Place| #[trigger] unlocked.contains_key(place) ==> model.has(*unlocked[place]) && place_in(
        unlocked[place].pooled,
        model.base_fee,
    ) == Some(place)
    &&& forall|id: SequenceId| #[trigger] model.txs.contains_key(TxKey::Unordered(id)) ==> if added.contains_key(id) {
        added[id] is Some
    } else {
        is_listed(sorted, TxKey::Unordered(id))
    }
    &&& forall|id: SequenceId| #[trigger] added.contains_key(id) && added[id] is Some ==> unlocked.contains_key(added[id]->0)
        && unlocked[added[id]->0].key == TxKey::Unordered(id)
    &&& forall|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key is Unordered ==> {
        let id = unlocked[place].key->Unordered_0;
        added.contains_key(id) && added[id] == Some(place)
    }
}

spec fn agrees<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
) -> bool {
    &&& txs_agree(model, added, sorted, unlocked)
    &&& forall|l: SequenceId| #[trigger] lane_agrees(model, sorted, unlocked, lanes, l)
}

/// What `unlock` does.
spec fn with_unlocked<SequenceId, Address, T>(
    unlocked: Unlocked<SequenceId, Address, T>,
    waiting: Waiting<SequenceId, Address, T>,
    n: u64,
    base_fee: u64,
) -> Unlocked<SequenceId, Address, T> {
    if waiting.contains_key(n) && waiting[n] is Some && place_in(waiting[n]->0.pooled, base_fee) is Some {
        unlocked.insert(place_in(waiting[n]->0.pooled, base_fee)->0, waiting[n]->0)
    } else {
        unlocked
    }
}

/// What `lock` does.
spec fn without_unlocked<SequenceId, Address, T>(
    unlocked: Unlocked<SequenceId, Address, T>,
    waiting: Waiting<SequenceId, Address, T>,
    next: Next,
    base_fee: u64,
) -> Unlocked<SequenceId, Address, T> {
    match next {
        Next::At(n) if waiting.contains_key(n) && waiting[n] is Some && place_in(waiting[n]->0.pooled, base_fee)
            is Some => unlocked.remove(place_in(waiting[n]->0.pooled, base_fee)->0),
        _ => unlocked,
    }
}

/// Its place in `unlocked`, or None if it can't pay the base fee.
fn place_of<SequenceId, Address, T>(stored: &Stored<SequenceId, Address, T>, base_fee: u64) -> (place: Option<Place>)
    ensures
        place == place_in(stored.pooled, base_fee),
{
    let tx = &stored.pooled.tx;
    let (tip, _) = rank_of(stored.pooled.id, tx.max_fee, tx.max_priority_fee, base_fee);
    match tip {
        Some(tip) => Some((u64::MAX - tip, stored.pooled.id)),
        None => None,
    }
}

impl<SequenceId: Copy + Eq + Hash, Address, T, S: BuildHasher + Default> Best<SequenceId, Address, T, S> {
    pub closed spec fn wf(self) -> bool {
        &&& is_lawful_key::<SequenceId>()
        &&& builds_valid_hashers::<S>()
        &&& hash_map_inv(&self.lanes)
        &&& hash_map_inv(&self.added)
        &&& btree_map_inv(&self.unlocked)
        &&& forall|l: SequenceId| #[trigger] self.lanes@.contains_key(l) ==> btree_map_inv(&self.lanes@[l].waiting)
        &&& self.base_fee == self@.base_fee
        &&& self.last_tip == self@.last_tip
        &&& agrees(self@, self.added@, self.sorted@, self.unlocked@, self.lanes@)
    }

    /// The transactions of pending, which is ranked at this base fee. nonces has the next nonce of
    /// each of their lanes.
    pub fn new(
        pending: &Subpool<SequenceId, Address, T>,
        base_fee: u64,
        Ghost(nonces): Ghost<Map<SequenceId, u64>>,
    ) -> (best: Self)
        requires
            is_lawful_key::<SequenceId>(),
            builds_valid_hashers::<S>(),
            pending.wf(base_fee),
            forall|a: TxKey<SequenceId>, b: TxKey<SequenceId>| #[trigger] pending@.contains_key(a) && #[trigger]
                pending@.contains_key(b) && pending@[a].id == pending@[b].id ==> a == b,
            forall|key: TxKey<SequenceId>| #[trigger] pending@.contains_key(key) ==> (pending.ready().contains(key)
                <==> match key {
                TxKey::Lane(l, n) => nonces.contains_key(l) && nonces[l] == n,
                TxKey::Unordered(_) => true,
            }),
        ensures
            best.wf(),
            best@ == (Candidates {
                txs: pending@.filter_keys(|key: TxKey<SequenceId>| tip_of(pending@[key], base_fee) is Some),
                nonces,
                touched: Set::empty(),
                base_fee,
                last_tip: None,
            }),
    {
        let mut sorted = Vec::with_capacity(pending.order.len());
        let mut iter = pending.order.iter();
        let ghost entries = iter.remaining();
        let ghost mut done: int = 0;
        let ghost ranks = entries.map_values(|kv: (&Rank, &Ranked<SequenceId, Address, T>)| *kv.0);
        proof {
            pending.lemma_order(base_fee);
        }
        loop
            invariant
                iter.obeys_prophetic_iter_laws(),
                iter.remaining() =~= entries.skip(done),
                0 <= sorted.len() <= done <= entries.len(),
                ranks == entries.map_values(|kv: (&Rank, &Ranked<SequenceId, Address, T>)| *kv.0),
                forall|i: int, j: int| 0 <= i < j < ranks.len() ==> #[trigger] ranks[i].cmp_spec(&#[trigger] ranks[j]) is Less,
                forall|i: int| 0 <= i < entries.len() ==> #[trigger] pending.order@.contains_key(*entries[i].0)
                    && pending.order@[*entries[i].0] == *entries[i].1,
                forall|r: Rank| #[trigger] pending.order@.contains_key(r) ==> pending.is_entry(r, base_fee),
                forall|i: int| 0 <= i < done - sorted.len() ==> (#[trigger] entries[i]).0.0 is None,
                forall|i: int| 0 <= i < sorted.len() ==> is_copy(
                    #[trigger] sorted@[i],
                    *entries[i + done - sorted.len()].0,
                    *entries[i + done - sorted.len()].1,
                ),
            ensures
                done == entries.len(),
            decreases entries.len() - done,
        {
            match iter.next() {
                Some((rank, ranked)) => {
                    proof {
                        assert(entries[done] == (rank, ranked));
                        assert(pending.order@.contains_key(*entries[done].0));
                        if rank.0 is None && sorted.len() > 0 {
                            assert(is_copy(sorted@[sorted.len() - 1], *entries[done - 1].0, *entries[done - 1].1));
                            assert(ranks[done - 1].cmp_spec(&ranks[done]) is Less);
                        }
                    }
                    let ghost before = sorted@;
                    if let Some(tip) = rank.0 {
                        sorted.push(
                            Listed {
                                tip,
                                id: u64::MAX - rank.1,
                                stored: ranked.stored.clone(),
                                ready: ranked.ready,
                            },
                        );
                    }
                    proof {
                        done = done + 1;
                        assert forall|i: int| 0 <= i < sorted.len() implies is_copy(
                            #[trigger] sorted@[i],
                            *entries[i + done - sorted.len()].0,
                            *entries[i + done - sorted.len()].1,
                        ) by {
                            if i < before.len() {
                                assert(sorted@[i] == before[i]);
                            }
                        }
                    }
                },
                None => {
                    break ;
                },
            }
        }
        let ghost model = Candidates {
            txs: pending@.filter_keys(|key: TxKey<SequenceId>| tip_of(pending@[key], base_fee) is Some),
            nonces,
            touched: Set::empty(),
            base_fee,
            last_tip: None,
        };
        let best = Best {
            sorted,
            unlocked: BTreeMap::new(),
            lanes: HashMap::default(),
            added: HashMap::default(),
            base_fee,
            last_tip: None,
            model: Ghost(model),
        };
        proof {
            let start = done - sorted.len();
            assert forall|i: int| 0 <= i < sorted.len() implies pending.order@.contains_key(*entries[i + start].0)
                && is_copy(#[trigger] sorted@[i], *entries[i + start].0, *entries[i + start].1) by {}
            assert forall|i: int, j: int| 0 <= i < j < sorted.len() implies is_below(
                #[trigger] sorted@[i],
                #[trigger] sorted@[j],
            ) by {
                assert(ranks[i + start].cmp_spec(&ranks[j + start]) is Less);
            }
            assert forall|key: TxKey<SequenceId>| #[trigger] model.txs.contains_key(key) implies is_listed(sorted@, key) by {
                let r = rank(pending@[key], base_fee);
                assert(pending.order@.contains_key(r));
                assert(entries.contains((&r, &pending.order@[r])));
                let i = entries.index_of((&r, &pending.order@[r]));
                assert(sorted@[i - start].key() == key);
            }
            assert(txs_agree(model, best.added@, sorted@, best.unlocked@));
            assert forall|l: SequenceId| #[trigger] lane_agrees(model, sorted@, best.unlocked@, best.lanes@, l) by {}
        }
        best
    }

    /// Takes the best transaction that can execute next.
    pub fn next(&mut self) -> (best: Option<Arc<Stored<SequenceId, Address, T>>>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match best {
                Some(stored) => {
                    &&& old(self)@.is_best(stored.key)
                    &&& old(self)@.has(*stored)
                    &&& final(self)@ == old(self)@.take(stored.key)
                },
                None => {
                    &&& forall|key: TxKey<SequenceId>| !#[trigger] old(self)@.is_ready(key)
                    &&& final(self)@ == old(self)@
                },
            },
    {
        let ghost model = self@;
        loop
            invariant
                self.wf(),
                self@ == model,
                model == old(self)@,
            decreases self.sorted.len(),
        {
            let ghost sorted = self.sorted@;
            let ghost unlocked = self.unlocked@;
            let ghost lanes = self.lanes@;
            let ghost added = self.added@;
            let first = self.first_unlocked();
            let from_unlocked = match (&first, self.sorted.last()) {
                (Some(place), Some(last)) => {
                    let tip = u64::MAX - place.0;
                    tip > last.tip || tip == last.tip && place.1 < last.id
                },
                (Some(_), None) => true,
                (None, _) => false,
            };
            if from_unlocked {
                let place = first.unwrap();
                let stored = self.unlocked.remove(&place).unwrap();
                proof {
                    assert(model.has(*unlocked[place]));
                    if let TxKey::Lane(l, _) = stored.key {
                        assert(lane_agrees(model, sorted, unlocked, lanes, l));
                    }
                    lemma_best(model, added, sorted, unlocked, lanes, stored.key);
                }
                match stored.key {
                    TxKey::Lane(l, nonce) => {
                        let turn = self.lanes.remove(&l).unwrap();
                        self.advance(l, turn, nonce);
                        assert(self.lanes@ =~= lanes.insert(l, self.lanes@[l]));
                    },
                    TxKey::Unordered(id) => {
                        self.added.insert(id, None);
                    },
                }
                self.last_tip = Some(u64::MAX - place.0);
                proof {
                    self.model@ = model.take(stored.key);
                    lemma_taken(
                        model,
                        added,
                        self.added@,
                        sorted,
                        self.sorted@,
                        unlocked,
                        unlocked.remove(place),
                        self.unlocked@,
                        lanes,
                        self.lanes@,
                        inner(stored),
                    );
                }
                return Some(stored);
            }
            let Some(listed) = self.sorted.pop() else {
                proof {
                    assert forall|key: TxKey<SequenceId>| !#[trigger] model.is_ready(key) by {
                        if model.is_ready(key) {
                            lemma_located(model, added, sorted, unlocked, lanes, key);
                        }
                    }
                }
                return None;
            };
            let ghost stored = listed.stored;
            let ghost key = stored.key;
            proof {
                assert(sorted[sorted.len() - 1] == listed);
                assert(self.sorted@ =~= sorted.drop_last());
            }
            if let TxKey::Unordered(id) = &listed.stored.key {
                if self.added.contains_key(id) {
                    proof {
                        lemma_overridden(model, added, sorted, unlocked, lanes);
                    }
                    continue ;
                }
            }
            if let TxKey::Lane(l, nonce) = listed.stored.key {
                assert(lane_agrees(model, sorted, unlocked, lanes, l));
                let mut turn = match self.lanes.remove(&l) {
                    Some(turn) => turn,
                    None => Turn { next: Next::Unchanged, waiting: BTreeMap::new() },
                };
                let ready = match turn.next {
                    Next::Unchanged => listed.ready,
                    Next::At(next) => nonce == next,
                    Next::Never => false,
                };
                let overridden = turn.waiting.contains_key(&nonce);
                assert(turn.waiting@ =~= waiting_of(lanes, l));
                if !ready || overridden {
                    if !overridden {
                        turn.waiting.insert(nonce, Some(listed.stored));
                    }
                    self.lanes.insert(l, turn);
                    proof {
                        assert(self.lanes@ =~= lanes.insert(l, turn));
                        lemma_deferred(model, added, sorted, unlocked, lanes, self.lanes@, l, nonce);
                    }
                    continue ;
                }
                assert(model.is_ready(key) && model.has(*stored));
                self.advance(l, turn, nonce);
                assert(self.lanes@ =~= lanes.insert(l, self.lanes@[l]));
            }
            self.last_tip = Some(listed.tip);
            proof {
                lemma_best(model, added, sorted, unlocked, lanes, key);
                self.model@ = model.take(key);
                lemma_taken(
                    model,
                     added,
                    self.added@,
                    sorted,
                    self.sorted@,
                    unlocked,
                    unlocked,
                    self.unlocked@,
                    lanes,
                    self.lanes@,
                    inner(stored),
                );
            }
            return Some(listed.stored);
        }
    }

    fn first_unlocked(&self) -> (first: Option<Place>)
        requires
            btree_map_inv(&self.unlocked),
        ensures
            match first {
                Some(place) => {
                    &&& self.unlocked@.contains_key(place)
                    &&& forall|other: Place| #[trigger] self.unlocked@.contains_key(other) ==> other == place || place.0
                        < other.0 || place.0 == other.0 && place.1 < other.1
                },
                None => forall|place: Place| !#[trigger] self.unlocked@.contains_key(place),
            },
    {
        let mut iter = self.unlocked.iter();
        let ghost entries = iter.remaining();
        let ghost places = entries.map_values(|kv: (&Place, &Arc<Stored<SequenceId, Address, T>>)| *kv.0);
        match iter.next() {
            Some((place, _)) => {
                proof {
                    assert(*entries[0].0 == place);
                    assert(self.unlocked@.contains_key(*entries[0].0));
                    assert forall|other: Place| #[trigger] self.unlocked@.contains_key(other) && other != place implies place.0
                        < other.0 || place.0 == other.0 && place.1 < other.1 by {
                        assert(entries.contains((&other, &self.unlocked@[other])));
                        let i = entries.index_of((&other, &self.unlocked@[other]));
                        assert(places[0].cmp_spec(&places[i]) is Less);
                    }
                }
                Some(*place)
            },
            None => {
                assert forall|place: Place| !#[trigger] self.unlocked@.contains_key(place) by {
                    if self.unlocked@.contains_key(place) {
                        assert(entries.contains((&place, &self.unlocked@[place])));
                    }
                }
                None
            },
        }
    }

    /// Moves the lane past this nonce, which unlocks the next one.
    fn advance(&mut self, l: SequenceId, mut turn: Turn<SequenceId, Address, T>, nonce: u64)
        requires
            is_lawful_key::<SequenceId>(),
            builds_valid_hashers::<S>(),
            hash_map_inv(&old(self).lanes),
            btree_map_inv(&old(self).unlocked),
            btree_map_inv(&turn.waiting),
        ensures
            hash_map_inv(&final(self).lanes),
            btree_map_inv(&final(self).unlocked),
            final(self).sorted == old(self).sorted,
            final(self).base_fee == old(self).base_fee,
            final(self).last_tip == old(self).last_tip,
            final(self).model == old(self).model,
            final(self).added == old(self).added,
            final(self).lanes@ == old(self).lanes@.insert(l, Turn { next: after(nonce), waiting: turn.waiting }),
            final(self).unlocked@ == if nonce < u64::MAX {
                with_unlocked(old(self).unlocked@, turn.waiting@, (nonce + 1) as u64, old(self).base_fee)
            } else {
                old(self).unlocked@
            },
    {
        turn.next = if nonce < u64::MAX { Next::At(nonce + 1) } else { Next::Never };
        if nonce < u64::MAX {
            self.unlock(&turn, nonce + 1);
        }
        self.lanes.insert(l, turn);
    }

    fn unlock(&mut self, turn: &Turn<SequenceId, Address, T>, nonce: u64)
        requires
            btree_map_inv(&old(self).unlocked),
            btree_map_inv(&turn.waiting),
        ensures
            btree_map_inv(&final(self).unlocked),
            final(self).sorted == old(self).sorted,
            final(self).base_fee == old(self).base_fee,
            final(self).last_tip == old(self).last_tip,
            final(self).model == old(self).model,
            final(self).lanes == old(self).lanes,
            final(self).added == old(self).added,
            final(self).unlocked@ == with_unlocked(old(self).unlocked@, turn.waiting@, nonce, old(self).base_fee),
    {
        if let Some(Some(stored)) = turn.waiting.get(&nonce) {
            if let Some(place) = place_of(stored, self.base_fee) {
                self.unlocked.insert(place, stored.clone());
            }
        }
    }

    /// Takes nothing more from the lane.
    pub fn skip(&mut self, l: SequenceId)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.skip(l),
    {
        let ghost lanes = self.lanes@;
        let ghost unlocked = self.unlocked@;
        if let Some(turn) = self.lanes.remove(&l) {
            self.lock(&turn);
        }
        self.lanes.insert(l, Turn { next: Next::Never, waiting: BTreeMap::new() });
        proof {
            assert(self.lanes@ =~= lanes.insert(l, self.lanes@[l]));
            lemma_skipped(self@, self.added@, self.sorted@, unlocked, self.unlocked@, lanes, self.lanes@, l);
            self.model@ = self@.skip(l);
        }
    }

    /// Undoes `unlock`.
    fn lock(&mut self, turn: &Turn<SequenceId, Address, T>)
        requires
            btree_map_inv(&old(self).unlocked),
            btree_map_inv(&turn.waiting),
        ensures
            btree_map_inv(&final(self).unlocked),
            final(self).sorted == old(self).sorted,
            final(self).base_fee == old(self).base_fee,
            final(self).last_tip == old(self).last_tip,
            final(self).model == old(self).model,
            final(self).lanes == old(self).lanes,
            final(self).added == old(self).added,
            final(self).unlocked@ == without_unlocked(old(self).unlocked@, turn.waiting@, turn.next, old(self).base_fee),
    {
        if let Next::At(next) = turn.next {
            if let Some(Some(stored)) = turn.waiting.get(&next) {
                if let Some(place) = place_of(stored, self.base_fee) {
                    self.unlocked.remove(&place);
                }
            }
        }
    }

    /// Adds a transaction that became pending since. `next` is the next nonce of its lane in the
    /// pool.
    pub fn add(&mut self, stored: Arc<Stored<SequenceId, Address, T>>, next: u64)
        requires
            old(self).wf(),
            forall|key: TxKey<SequenceId>| #[trigger] old(self)@.txs.contains_key(key) && key != stored.key
                ==> old(self)@.txs[key].id != stored.pooled.id,
        ensures
            final(self).wf(),
            final(self)@ == old(self)@.add(*stored, next),
    {
        let ghost model = self@;
        let ghost unlocked = self.unlocked@;
        let ghost lanes = self.lanes@;
        let ghost added = self.added@;
        let ghost new = inner(stored);
        let place = place_of(&stored, self.base_fee);
        let late = match (place, self.last_tip) {
            (Some(place), Some(last)) => u64::MAX - place.0 > last,
            _ => false,
        };
        let (l, nonce) = match stored.key {
            TxKey::Lane(l, nonce) => (l, nonce),
            TxKey::Unordered(id) => {
                let place = if late { None } else { place };
                if let Some(Some(replaced)) = self.added.insert(id, place) {
                    self.unlocked.remove(&replaced);
                }
                if let Some(place) = place {
                    self.unlocked.insert(place, stored);
                }
                proof {
                    self.model@ = model.add(new, next);
                    lemma_added_unordered(model, added, self.added@, self.sorted@, unlocked, self.unlocked@, lanes, id, new, next);
                }
                return ;
            },
        };
        let mut turn = match self.lanes.remove(&l) {
            Some(turn) => turn,
            None => Turn { next: Next::Unchanged, waiting: BTreeMap::new() },
        };
        assert(turn.waiting@ =~= waiting_of(lanes, l));
        let ghost known = if model.touched.contains(l) { model } else { model.set_nonce(l, next) };
        assert(lane_agrees(model, self.sorted@, unlocked, lanes, l));
        if let Next::Unchanged = turn.next {
            turn.next = Next::At(next);
            self.unlock(&turn, next);
            proof {
                lemma_known(model, added, self.sorted@, unlocked, self.unlocked@, lanes, lanes.insert(l, turn), l, next);
            }
        }
        assert(!(next_of(lanes, l) is Unchanged) ==> lanes.insert(l, turn) =~= lanes);
        let ghost lanes = lanes.insert(l, turn);
        let ghost unlocked = self.unlocked@;
        assert(agrees(known, added, self.sorted@, unlocked, lanes));
        if let Next::At(at) = turn.next {
            if nonce == at {
                self.lock(&turn);
            }
            if place.is_some() && !(nonce == at && late) {
                turn.waiting.insert(nonce, Some(stored));
            } else {
                turn.waiting.insert(nonce, None);
            }
            if nonce == at {
                self.unlock(&turn, nonce);
            }
        }
        self.lanes.insert(l, turn);
        proof {
            self.model@ = model.add(new, next);
            assert(self.lanes@ =~= lanes.insert(l, turn));
            lemma_added(known, added, self@, self.sorted@, unlocked, self.unlocked@, lanes, self.lanes@, l, nonce, new);
        }
    }

}

/// The entry of pending, as listed.
spec fn is_copy<SequenceId, Address, T>(
    listed: Listed<SequenceId, Address, T>,
    rank: Rank,
    ranked: Ranked<SequenceId, Address, T>,
) -> bool {
    &&& rank.0 == Some(listed.tip)
    &&& listed.id == u64::MAX - rank.1
    &&& listed.stored == ranked.stored
    &&& listed.ready == ranked.ready
}

spec fn after(nonce: u64) -> Next {
    if nonce < u64::MAX { Next::At((nonce + 1) as u64) } else { Next::Never }
}

/// A transaction that can be taken now is where `next` looks for it.
proof fn lemma_located<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        model.is_ready(key),
    ensures
        is_unlocked(unlocked, key) || exists|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == key && sorted[i].pooled()
            == model.txs[key],
{
    match key {
        TxKey::Lane(l, n) => {
            assert(lane_agrees(model, sorted, unlocked, lanes, l));
            assert(model.txs.contains_key(TxKey::Lane(l, n)));
            let next = next_of(lanes, l);
            let waiting = waiting_of(lanes, l);
            if waiting.contains_key(n) {
                assert(is_waiting(model, l, next, waiting, n));
            } else {
                let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == key;
                assert(is_current(model, sorted[i], next, waiting));
            }
        },
        TxKey::Unordered(id) => {
            assert(model.txs.contains_key(TxKey::Unordered(id)));
            if added.contains_key(id) {
                assert(unlocked.contains_key(added[id]->0));
            } else {
                let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == key;
                assert(model.has(*sorted[i].stored));
            }
        },
    }
}

/// A ready transaction is the best one if everything it is compared with ranks below it.
proof fn lemma_best<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        model.is_ready(key),
        forall|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key != key ==> ranks_below(
            unlocked[place].pooled,
            model.txs[key],
            model.base_fee,
        ),
        forall|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() != key && model.has(*sorted[i].stored) ==> ranks_below(
            sorted[i].pooled(),
            model.txs[key],
            model.base_fee,
        ),
    ensures
        model.is_best(key),
{
    assert forall|other: TxKey<SequenceId>| #[trigger] model.is_ready(other) && other != key implies ranks_below(
        model.txs[other],
        model.txs[key],
        model.base_fee,
    ) by {
        lemma_located(model, added, sorted, unlocked, lanes, other);
    }
}

/// An operation on one lane, or on none, leaves the others alone.
proof fn lemma_untouched<SequenceId, Address, T>(
    before: Candidates<SequenceId, Address, T>,
    after: Candidates<SequenceId, Address, T>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    sorted_after: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    l: SequenceId,
)
    requires
        lane_agrees(before, sorted, unlocked, lanes, l),
        next_of(lanes, l) == next_of(lanes_after, l),
        waiting_of(lanes, l) == waiting_of(lanes_after, l),
        before.touched.contains(l) == after.touched.contains(l),
        before.nonces.contains_key(l) == after.nonces.contains_key(l),
        before.nonces.contains_key(l) ==> before.nonces[l] == after.nonces[l],
        forall|n: u64|
            #![trigger before.txs.contains_key(TxKey::Lane(l, n))]
            #![trigger after.txs.contains_key(TxKey::Lane(l, n))]
            (before.txs.contains_key(TxKey::Lane(l, n)) <==> after.txs.contains_key(TxKey::Lane(l, n))) && (
            before.txs.contains_key(TxKey::Lane(l, n)) ==> before.txs[TxKey::Lane(l, n)] == after.txs[TxKey::Lane(l, n)]),
        sorted_after == sorted || sorted.len() > 0 && sorted_after == sorted.drop_last() && !in_lane(
            sorted[sorted.len() - 1].key(),
            l,
        ),
        forall|place: Place|
            #![trigger unlocked.contains_key(place)]
            #![trigger unlocked_after.contains_key(place)]
            {
                &&& unlocked.contains_key(place) && in_lane(unlocked[place].key, l) ==> unlocked_after.contains_key(place)
                    && unlocked_after[place] == unlocked[place]
                &&& unlocked_after.contains_key(place) && in_lane(unlocked_after[place].key, l) ==> unlocked.contains_key(place)
                    && unlocked_after[place] == unlocked[place]
            },
    ensures
        lane_agrees(after, sorted_after, unlocked_after, lanes_after, l),
{
    let next = next_of(lanes, l);
    let waiting = waiting_of(lanes, l);
    assert forall|n: u64| #[trigger] waiting.contains_key(n) implies is_waiting(after, l, next, waiting, n) by {
        assert(is_waiting(before, l, next, waiting, n));
        assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> after.txs.contains_key(TxKey::Lane(l, n)));
    }
    assert forall|i: int| 0 <= i < sorted_after.len() && in_lane((#[trigger] sorted_after[i]).key(), l) implies is_current(
        after,
        sorted_after[i],
        next,
        waiting,
    ) by {
        assert(sorted_after[i] == sorted[i]);
        assert(is_current(before, sorted[i], next, waiting));
        let n = sorted[i].key()->Lane_1;
        assert(sorted[i].key() == TxKey::Lane(l, n));
        assert(before.txs.contains_key(TxKey::Lane(l, n)) <==> after.txs.contains_key(TxKey::Lane(l, n)));
    }
    assert forall|n: u64| #[trigger] after.txs.contains_key(TxKey::Lane(l, n)) && is_live(next, n) implies waiting.contains_key(n)
        || is_listed(sorted_after, TxKey::Lane(l, n)) by {
        assert(before.txs.contains_key(TxKey::Lane(l, n)));
        if !waiting.contains_key(n) {
            let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::Lane(l, n);
            assert(sorted_after[i] == sorted[i]);
        }
    }
    if let Next::At(n) = next {
        if waiting.contains_key(n) && waiting[n] is Some {
            let place = choose|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key == TxKey::Lane(l, n);
            assert(unlocked_after.contains_key(place));
        }
    }
}

/// The last listed transaction waits for its turn, or is dropped if it was overridden.
proof fn lemma_deferred<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    l: SequenceId,
    nonce: u64,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        sorted.len() > 0,
        sorted[sorted.len() - 1].key() == TxKey::Lane(l, nonce),
        lanes_after == lanes.insert(l, lanes_after[l]),
        lanes_after[l].next == next_of(lanes, l),
        waiting_of(lanes, l).contains_key(nonce) || match next_of(lanes, l) {
            Next::Unchanged => !sorted[sorted.len() - 1].ready,
            Next::At(at) => nonce != at,
            Next::Never => true,
        },
        lanes_after[l].waiting@ == if waiting_of(lanes, l).contains_key(nonce) {
            waiting_of(lanes, l)
        } else {
            waiting_of(lanes, l).insert(nonce, Some(sorted[sorted.len() - 1].stored))
        },
    ensures
        agrees(model, added, sorted.drop_last(), unlocked, lanes_after),
{
    let rest = sorted.drop_last();
    let last = sorted[sorted.len() - 1];
    assert forall|id: SequenceId| #[trigger] model.txs.contains_key(TxKey::Unordered(id)) && !added.contains_key(id) implies is_listed(
        rest,
        TxKey::Unordered(id),
    ) by {
        {
            let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::<SequenceId>::Unordered(id);
            assert(rest[i] == sorted[i]);
        }
    }
    assert forall|other: SequenceId| #[trigger] lane_agrees(model, rest, unlocked, lanes_after, other) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, other));
        if other != l {
            lemma_untouched(model, model, sorted, rest, unlocked, unlocked, lanes, lanes_after, other);
        } else {
            let next = next_of(lanes, l);
            let waiting = waiting_of(lanes, l);
            assert(is_current(model, last, next, waiting));
            assert forall|i: int| 0 <= i < rest.len() && in_lane((#[trigger] rest[i]).key(), l) implies is_current(
                model,
                rest[i],
                next,
                lanes_after[l].waiting@,
            ) by {
                assert(rest[i] == sorted[i]);
                assert(is_current(model, sorted[i], next, waiting));
                if next is Unchanged && rest[i].key() == last.key() {
                    assert(is_below(sorted[i], last));
                }
            }
            assert forall|n: u64| #[trigger] model.txs.contains_key(TxKey::Lane(l, n)) && is_live(next, n) implies lanes_after[l].waiting@.contains_key(
                n,
            ) || is_listed(rest, TxKey::Lane(l, n)) by {
                if !waiting.contains_key(n) && n != nonce {
                    let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::Lane(l, n);
                    assert(rest[i] == sorted[i]);
                }
            }
            assert forall|n: u64| #[trigger] lanes_after[l].waiting@.contains_key(n) implies is_waiting(
                model,
                l,
                next,
                lanes_after[l].waiting@,
                n,
            ) by {
                if waiting.contains_key(n) {
                    assert(is_waiting(model, l, next, waiting, n));
                }
            }
        }
    }
}

/// The last listed transaction was added again since, so it is dropped.
proof fn lemma_overridden<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        sorted.len() > 0,
        sorted[sorted.len() - 1].key() is Unordered,
        added.contains_key(sorted[sorted.len() - 1].key()->Unordered_0),
    ensures
        agrees(model, added, sorted.drop_last(), unlocked, lanes),
{
    let rest = sorted.drop_last();
    assert forall|id: SequenceId| #[trigger] model.txs.contains_key(TxKey::Unordered(id)) && !added.contains_key(id) implies is_listed(
        rest,
        TxKey::Unordered(id),
    ) by {
        let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::<SequenceId>::Unordered(id);
        assert(rest[i] == sorted[i]);
    }
    assert forall|l: SequenceId| #[trigger] lane_agrees(model, rest, unlocked, lanes, l) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, l));
        lemma_untouched(model, model, sorted, rest, unlocked, unlocked, lanes, lanes, l);
    }
}

/// A ready transaction is taken, from `sorted` or from `unlocked`, and its lane advanced.
#[verifier::spinoff_prover]
proof fn lemma_taken<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    added_after: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    sorted_after: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    rest: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    stored: Stored<SequenceId, Address, T>,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        model.is_ready(stored.key),
        model.has(stored),
        {
            ||| sorted_after == sorted && exists|place: Place| #[trigger] unlocked.contains_key(place) && *unlocked[place] == stored
                && rest == unlocked.remove(place)
            ||| sorted.len() > 0 && sorted_after == sorted.drop_last() && *sorted[sorted.len() - 1].stored == stored && rest
                == unlocked && match stored.key {
                TxKey::Lane(l, n) => !waiting_of(lanes, l).contains_key(n),
                TxKey::Unordered(id) => !added.contains_key(id),
            }
        },
        is_taken(added, added_after, stored.key, sorted_after == sorted),
        match stored.key {
            TxKey::Lane(l, nonce) => {
                &&& lanes_after == lanes.insert(l, lanes_after[l])
                &&& lanes_after[l].next == after(nonce)
                &&& lanes_after[l].waiting@ == waiting_of(lanes, l)
                &&& unlocked_after == if nonce < u64::MAX {
                    with_unlocked(rest, waiting_of(lanes, l), (nonce + 1) as u64, model.base_fee)
                } else {
                    rest
                }
            },
            TxKey::Unordered(_) => lanes_after == lanes && unlocked_after == rest,
        },
    ensures
        agrees(model.take(stored.key), added_after, sorted_after, unlocked_after, lanes_after),
{
    let key = stored.key;
    let taken = model.take(key);
    assert(taken.txs == model.txs.remove(key));
    assert(taken.base_fee == model.base_fee);
    assert(forall|place: Place| #[trigger] rest.contains_key(place) ==> unlocked.contains_key(place) && rest[place]
        == unlocked[place]);
    assert forall|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key != key implies rest.contains_key(
        place,
    ) by {}
    assert forall|place: Place| #[trigger] rest.contains_key(place) implies rest[place].key != key by {
        if rest[place].key == key {
            assert(model.has(*unlocked[place]));
            if let TxKey::Lane(l, n) = key {
                assert(lane_agrees(model, sorted, unlocked, lanes, l));
            }
        }
    }
    if let TxKey::Lane(l, nonce) = key {
        assert(lane_agrees(model, sorted, unlocked, lanes, l));
        let waiting = waiting_of(lanes, l);
        assert(forall|n: u64| #[trigger] waiting.contains_key(n) ==> is_waiting(model, l, next_of(lanes, l), waiting, n));
        assert forall|place: Place| #[trigger] rest.contains_key(place) implies !in_lane(rest[place].key, l) by {}
        if nonce < u64::MAX && waiting.contains_key((nonce + 1) as u64) && waiting[(nonce + 1) as u64] is Some {
            let n = (nonce + 1) as u64;
            let unlocks = waiting[n]->0;
            assert(is_waiting(model, l, next_of(lanes, l), waiting, n));
            assert(model.txs.contains_key(TxKey::Lane(l, n)));
            let place = place_in(inner(unlocks).pooled, model.base_fee)->0;
            assert(unlocked_after == rest.insert(place, unlocks));
            if rest.contains_key(place) {
                assert(model.has(*unlocked[place]));
                assert(model.txs.contains_key(unlocked[place].key));
            }
            assert(unlocked_after.contains_key(place));
        }
    }
    lemma_taken_txs(model, added, added_after, sorted, sorted_after, unlocked, rest, unlocked_after, lanes, stored);
    assert forall|other: SequenceId| #[trigger] lane_agrees(taken, sorted_after, unlocked_after, lanes_after, other) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, other));
        if !in_lane(key, other) {
            lemma_untouched(model, taken, sorted, sorted_after, unlocked, unlocked_after, lanes, lanes_after, other);
        } else {
            let nonce = key->Lane_1;
            let next = next_of(lanes, other);
            let waiting = waiting_of(lanes, other);
            assert forall|i: int| 0 <= i < sorted_after.len() && in_lane((#[trigger] sorted_after[i]).key(), other) implies is_current(
                taken,
                sorted_after[i],
                after(nonce),
                waiting,
            ) by {
                assert(sorted_after[i] == sorted[i]);
                assert(is_current(model, sorted[i], next, waiting));
            }
            assert forall|n: u64| #[trigger] taken.txs.contains_key(TxKey::Lane(other, n)) && is_live(after(nonce), n) implies waiting.contains_key(n)
                || is_listed(sorted_after, TxKey::Lane(other, n)) by {
                assert(model.txs.contains_key(TxKey::Lane(other, n)));
                if !waiting.contains_key(n) {
                    let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::Lane(other, n);
                    assert(sorted_after[i] == sorted[i]);
                }
            }
            assert forall|n: u64| #[trigger] waiting.contains_key(n) implies is_waiting(taken, other, after(nonce), waiting, n) by {
                assert(is_waiting(model, other, next, waiting, n));
            }
        }
    }
}

/// How taking the transaction changes added.
spec fn is_taken<SequenceId>(
    before: Places<SequenceId>,
    after: Places<SequenceId>,
    key: TxKey<SequenceId>,
    from_unlocked: bool,
) -> bool {
    after == match key {
        TxKey::Unordered(id) if from_unlocked => before.insert(id, None),
        _ => before,
    }
}

proof fn lemma_taken_txs<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    added_after: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    sorted_after: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    rest: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    stored: Stored<SequenceId, Address, T>,
)
    requires
        txs_agree(model, added, sorted, unlocked),
        model.has(stored),
        {
            ||| sorted_after == sorted && is_unlocked(unlocked, stored.key)
            ||| sorted.len() > 0 && sorted_after == sorted.drop_last() && *sorted[sorted.len() - 1].stored == stored && (
            stored.key matches TxKey::Unordered(id) ==> !added.contains_key(id))
        },
        is_taken(added, added_after, stored.key, sorted_after == sorted),
        forall|place: Place| #[trigger] rest.contains_key(place) ==> unlocked.contains_key(place) && rest[place]
            == unlocked[place] && rest[place].key != stored.key,
        forall|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key != stored.key ==> rest.contains_key(place),
        unlocked_after == rest || exists|place: Place, unlocks: Arc<Stored<SequenceId, Address, T>>|
            {
                &&& unlocked_after == #[trigger] rest.insert(place, unlocks)
                &&& !rest.contains_key(place)
                &&& unlocks.key is Lane
                &&& unlocks.key != stored.key
                &&& model.has(*unlocks)
                &&& place_in(unlocks.pooled, model.base_fee) == Some(place)
            },
    ensures
        txs_agree(model.take(stored.key), added_after, sorted_after, unlocked_after),
{
    let key = stored.key;
    let taken = model.take(key);
    assert(taken.txs == model.txs.remove(key));
    assert forall|id: SequenceId| #[trigger] taken.txs.contains_key(TxKey::Unordered(id)) implies if added_after.contains_key(id) {
        added_after[id] is Some
    } else {
        is_listed(sorted_after, TxKey::Unordered(id))
    } by {
        assert(model.txs.contains_key(TxKey::Unordered(id)));
        if !added.contains_key(id) {
            let i = choose|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() == TxKey::<SequenceId>::Unordered(id);
            assert(sorted_after[i] == sorted[i]);
        }
    }
    assert forall|i: int| 0 <= i < sorted_after.len() && (#[trigger] sorted_after[i]).key() is Unordered && !added_after.contains_key(
        sorted_after[i].key()->Unordered_0,
    ) implies taken.has(*sorted_after[i].stored) by {
        assert(sorted_after[i] == sorted[i]);
        assert(model.has(*sorted[i].stored));
        if sorted_after != sorted {
            assert(is_below(sorted[i], sorted[sorted.len() - 1]));
        }
    }
    assert forall|id: SequenceId| #[trigger] added_after.contains_key(id) && added_after[id] is Some implies unlocked_after.contains_key(
        added_after[id]->0,
    ) && unlocked_after[added_after[id]->0].key == TxKey::Unordered(id) by {
        let place = added[id]->0;
        assert(added.contains_key(id));
        assert(unlocked.contains_key(place));
        assert(unlocked[place].key != key) by {
            if unlocked[place].key == key && sorted_after != sorted {
                assert(!added.contains_key(id));
            }
        }
        assert(rest.contains_key(place));
        assert(unlocked_after.contains_key(place));
    }
    assert forall|place: Place| #[trigger] unlocked_after.contains_key(place) && unlocked_after[place].key is Unordered implies {
        let id = unlocked_after[place].key->Unordered_0;
        added_after.contains_key(id) && added_after[id] == Some(place)
    } by {
        assert(rest.contains_key(place));
        assert(unlocked.contains_key(place));
        assert(rest[place].key != key);
    }
}

proof fn lemma_skipped<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    l: SequenceId,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        lanes_after == lanes.insert(l, lanes_after[l]),
        lanes_after[l].next is Never,
        lanes_after[l].waiting@ == Waiting::<SequenceId, Address, T>::empty(),
        unlocked_after == without_unlocked(unlocked, waiting_of(lanes, l), next_of(lanes, l), model.base_fee),
    ensures
        agrees(model.skip(l), added, sorted, unlocked_after, lanes_after),
{
    let skipped = model.skip(l);
    lemma_locked(model, added, sorted, unlocked, unlocked_after, lanes, l);
    lemma_unordered_kept(model, skipped, added, sorted, unlocked, unlocked_after, l);
    assert forall|other: SequenceId| #[trigger] lane_agrees(skipped, sorted, unlocked_after, lanes_after, other) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, other));
        if other != l {
            lemma_untouched(model, skipped, sorted, sorted, unlocked, unlocked_after, lanes, lanes_after, other);
        }
    }
}

/// An operation on a lane leaves the unordered transactions alone.
proof fn lemma_unordered_kept<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    after: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    l: SequenceId,
)
    requires
        txs_agree(model, added, sorted, unlocked),
        forall|key: TxKey<SequenceId>|
            #![trigger model.txs.contains_key(key)]
            #![trigger after.txs.contains_key(key)]
            key is Unordered ==> model.txs.contains_key(key) == after.txs.contains_key(key) && model.txs[key] == after.txs[key],
        forall|place: Place| #[trigger] unlocked.contains_key(place) && !in_lane(unlocked[place].key, l)
            ==> unlocked_after.contains_key(place) && unlocked_after[place] == unlocked[place],
        forall|place: Place| #[trigger] unlocked_after.contains_key(place) && !in_lane(unlocked_after[place].key, l)
            ==> unlocked.contains_key(place) && unlocked_after[place] == unlocked[place],
    ensures
        forall|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() is Unordered && !added.contains_key(
            sorted[i].key()->Unordered_0,
        ) ==> after.has(*sorted[i].stored),
        forall|id: SequenceId| #[trigger] after.txs.contains_key(TxKey::Unordered(id)) ==> if added.contains_key(id) {
            added[id] is Some
        } else {
            is_listed(sorted, TxKey::Unordered(id))
        },
        forall|id: SequenceId| #[trigger] added.contains_key(id) && added[id] is Some ==> unlocked_after.contains_key(added[id]->0)
            && unlocked_after[added[id]->0].key == TxKey::Unordered(id),
        forall|place: Place| #[trigger] unlocked_after.contains_key(place) && unlocked_after[place].key is Unordered ==> {
            let id = unlocked_after[place].key->Unordered_0;
            added.contains_key(id) && added[id] == Some(place)
        },
{
    assert forall|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() is Unordered && !added.contains_key(
        sorted[i].key()->Unordered_0,
    ) implies after.has(*sorted[i].stored) by {
        assert(model.has(*sorted[i].stored));
        assert(model.txs.contains_key(sorted[i].key()));
    }
    assert forall|id: SequenceId| #[trigger] after.txs.contains_key(TxKey::Unordered(id)) implies if added.contains_key(id) {
        added[id] is Some
    } else {
        is_listed(sorted, TxKey::Unordered(id))
    } by {
        assert(model.txs.contains_key(TxKey::Unordered(id)));
    }
    assert forall|id: SequenceId| #[trigger] added.contains_key(id) && added[id] is Some implies unlocked_after.contains_key(
        added[id]->0,
    ) && unlocked_after[added[id]->0].key == TxKey::Unordered(id) by {
        assert(unlocked.contains_key(added[id]->0));
    }
}

/// Locking a lane removes its transaction from `unlocked`, and no other.
proof fn lemma_locked<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    locked: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    l: SequenceId,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        locked == without_unlocked(unlocked, waiting_of(lanes, l), next_of(lanes, l), model.base_fee),
    ensures
        forall|place: Place| #[trigger] locked.contains_key(place) ==> unlocked.contains_key(place) && locked[place]
            == unlocked[place] && !in_lane(locked[place].key, l),
        forall|place: Place| #[trigger] unlocked.contains_key(place) && !in_lane(unlocked[place].key, l)
            ==> locked.contains_key(place),
{
    assert(lane_agrees(model, sorted, unlocked, lanes, l));
    let waiting = waiting_of(lanes, l);
    if let Next::At(n) = next_of(lanes, l) {
        let key = TxKey::Lane(l, n);
        if waiting.contains_key(n) {
            assert(is_waiting(model, l, Next::At(n), waiting, n));
        }
        assert forall|place: Place| #[trigger] unlocked.contains_key(place) && in_lane(unlocked[place].key, l) implies !locked.contains_key(
            place,
        ) by {
            assert(unlocked[place].key == key);
            assert(model.has(*unlocked[place]));
        }
        if waiting.contains_key(n) && waiting[n] is Some {
            let place = place_in(inner(waiting[n]->0).pooled, model.base_fee)->0;
            if unlocked.contains_key(place) {
                assert(model.has(*unlocked[place]));
                assert(model.txs.contains_key(unlocked[place].key) && model.txs.contains_key(key));
            }
        }
    }
}

/// A lane takes the pool's nonce, which unlocks the transaction with it.
proof fn lemma_known<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    l: SequenceId,
    next: u64,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        next_of(lanes, l) is Unchanged,
        lanes_after == lanes.insert(l, lanes_after[l]),
        lanes_after[l].next == Next::At(next),
        lanes_after[l].waiting@ == waiting_of(lanes, l),
        unlocked_after == with_unlocked(unlocked, waiting_of(lanes, l), next, model.base_fee),
    ensures
        agrees(model.set_nonce(l, next), added, sorted, unlocked_after, lanes_after),
{
    let known = model.set_nonce(l, next);
    let waiting = waiting_of(lanes, l);
    assert(lane_agrees(model, sorted, unlocked, lanes, l));
    assert forall|place: Place| #[trigger] unlocked.contains_key(place) implies unlocked_after.contains_key(place)
        && unlocked_after[place] == unlocked[place] && !in_lane(unlocked[place].key, l) by {
        assert(model.has(*unlocked[place]));
        assert(model.txs.contains_key(unlocked[place].key));
        if waiting.contains_key(next) {
            assert(is_waiting(model, l, Next::Unchanged, waiting, next));
            assert(model.txs.contains_key(TxKey::Lane(l, next)));
        }
    }
    if waiting.contains_key(next) {
        assert(is_waiting(model, l, Next::Unchanged, waiting, next));
        assert(model.txs.contains_key(TxKey::Lane(l, next)));
        assert(unlocked_after.contains_key(place_in(waiting[next]->0.pooled, model.base_fee)->0));
    }
    lemma_unordered_kept(model, known, added, sorted, unlocked, unlocked_after, l);
    assert(txs_agree(known, added, sorted, unlocked_after));
    assert forall|other: SequenceId| #[trigger] lane_agrees(known, sorted, unlocked_after, lanes_after, other) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, other));
        if other != l {
            lemma_untouched(model, known, sorted, sorted, unlocked, unlocked_after, lanes, lanes_after, other);
        } else {
            assert forall|i: int| 0 <= i < sorted.len() && in_lane((#[trigger] sorted[i]).key(), l) implies is_current(
                known,
                sorted[i],
                Next::At(next),
                waiting,
            ) by {
                assert(is_current(model, sorted[i], Next::Unchanged, waiting));
            }
            assert forall|n: u64| #[trigger] waiting.contains_key(n) implies is_waiting(known, l, Next::At(next), waiting, n) by {
                assert(is_waiting(model, l, Next::Unchanged, waiting, n));
            }
        }
    }
}

/// A transaction is added to a lane whose next nonce is settled.
#[verifier::spinoff_prover]
proof fn lemma_added<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    result: Candidates<SequenceId, Address, T>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    lanes_after: Turns<SequenceId, Address, T>,
    l: SequenceId,
    nonce: u64,
    stored: Stored<SequenceId, Address, T>,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        model.touched.contains(l),
        stored.key == TxKey::Lane(l, nonce),
        forall|key: TxKey<SequenceId>| #[trigger] model.txs.contains_key(key) && key != stored.key ==> model.txs[key].id
            != stored.pooled.id,
        result == model.add(stored, 0),
        lanes_after == lanes.insert(l, lanes_after[l]),
        lanes_after[l].next == next_of(lanes, l),
        match next_of(lanes, l) {
            Next::At(at) => {
                let waiting = lanes_after[l].waiting@;
                &&& waiting == waiting_of(lanes, l).insert(nonce, waiting[nonce])
                &&& match waiting[nonce] {
                    Some(added) => *added == stored && result.txs.contains_key(stored.key),
                    None => !result.txs.contains_key(stored.key),
                }
                &&& unlocked_after == if nonce == at {
                    with_unlocked(
                        without_unlocked(unlocked, waiting_of(lanes, l), Next::At(at), model.base_fee),
                        waiting,
                        nonce,
                        model.base_fee,
                    )
                } else {
                    unlocked
                }
            },
            _ => lanes_after[l].waiting@ == waiting_of(lanes, l) && unlocked_after == unlocked,
        },
    ensures
        agrees(result, added, sorted, unlocked_after, lanes_after),
{
    let key = stored.key;
    assert(lane_agrees(model, sorted, unlocked, lanes, l));
    let next = next_of(lanes, l);
    let waiting = lanes_after[l].waiting@;
    assert(result.nonces == model.nonces && result.touched == model.touched && result.base_fee == model.base_fee);
    assert(result.txs == model.txs.insert(key, stored.pooled) || result.txs == model.txs.remove(key));
    assert(result.txs.contains_key(key) ==> tip_of(stored.pooled, model.base_fee) is Some);
    assert(forall|place: Place| #[trigger] unlocked.contains_key(place) ==> model.has(*unlocked[place]));
    if next == Next::At(nonce) {
        let locked = without_unlocked(unlocked, waiting_of(lanes, l), next, model.base_fee);
        lemma_locked(model, added, sorted, unlocked, locked, lanes, l);
        if waiting[nonce] is Some {
            let place = place_in(stored.pooled, model.base_fee)->0;
            assert(unlocked_after == locked.insert(place, waiting[nonce]->0));
            if locked.contains_key(place) {
                assert(unlocked.contains_key(place));
                assert(model.txs.contains_key(unlocked[place].key));
            }
            assert(unlocked_after.contains_key(place));
        }
    }
    assert forall|place: Place| #[trigger] unlocked.contains_key(place) && !in_lane(unlocked[place].key, l) implies unlocked_after.contains_key(
        place,
    ) && unlocked_after[place] == unlocked[place] by {}
    assert forall|place: Place| #[trigger] unlocked_after.contains_key(place) && !in_lane(unlocked_after[place].key, l) implies unlocked.contains_key(
        place,
    ) && unlocked_after[place] == unlocked[place] by {}
    assert forall|place: Place| #[trigger] unlocked_after.contains_key(place) implies result.has(*unlocked_after[place]) && place_in(
        unlocked_after[place].pooled,
        result.base_fee,
    ) == Some(place) by {
        if next != Next::At(nonce) {
            assert(unlocked.contains_key(place));
        }
    }
    lemma_unordered_kept(model, result, added, sorted, unlocked, unlocked_after, l);
    assert(txs_agree(result, added, sorted, unlocked_after));
    assert forall|other: SequenceId| #[trigger] lane_agrees(result, sorted, unlocked_after, lanes_after, other) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, other));
        if other != l {
            lemma_untouched(model, result, sorted, sorted, unlocked, unlocked_after, lanes, lanes_after, other);
        } else {
            let old_waiting = waiting_of(lanes, l);
            assert forall|i: int| 0 <= i < sorted.len() && in_lane((#[trigger] sorted[i]).key(), l) implies is_current(
                result,
                sorted[i],
                next,
                waiting,
            ) by {
                assert(is_current(model, sorted[i], next, old_waiting));
            }
            assert forall|n: u64| #[trigger] waiting.contains_key(n) implies is_waiting(result, l, next, waiting, n) by {
                if n != nonce {
                    assert(is_waiting(model, l, next, old_waiting, n));
                }
            }
            assert forall|n: u64| #[trigger] result.txs.contains_key(TxKey::Lane(l, n)) && is_live(next, n) implies waiting.contains_key(n)
                || is_listed(sorted, TxKey::Lane(l, n)) by {
                if n != nonce {
                    assert(model.txs.contains_key(TxKey::Lane(l, n)));
                }
            }
        }
    }
}

proof fn lemma_added_unordered<SequenceId, Address, T>(
    model: Candidates<SequenceId, Address, T>,
    added: Places<SequenceId>,
    added_after: Places<SequenceId>,
    sorted: Seq<Listed<SequenceId, Address, T>>,
    unlocked: Unlocked<SequenceId, Address, T>,
    unlocked_after: Unlocked<SequenceId, Address, T>,
    lanes: Turns<SequenceId, Address, T>,
    id: SequenceId,
    stored: Stored<SequenceId, Address, T>,
    next: u64,
)
    requires
        agrees(model, added, sorted, unlocked, lanes),
        stored.key == TxKey::Unordered(id),
        forall|key: TxKey<SequenceId>| #[trigger] model.txs.contains_key(key) && key != stored.key ==> model.txs[key].id
            != stored.pooled.id,
        added_after == added.insert(id, added_after[id]),
        ({
            let rest = if added.contains_key(id) && added[id] is Some { unlocked.remove(added[id]->0) } else { unlocked };
            if model.add(stored, next).txs.contains_key(stored.key) {
                let place = place_in(stored.pooled, model.base_fee)->0;
                &&& added_after[id] == Some(place)
                &&& unlocked_after == rest.insert(place, unlocked_after[place]) && *unlocked_after[place] == stored
            } else {
                added_after[id] is None && unlocked_after == rest
            }
        }),
    ensures
        agrees(model.add(stored, next), added_after, sorted, unlocked_after, lanes),
{
    let result = model.add(stored, next);
    let key = stored.key;
    let rest = if added.contains_key(id) && added[id] is Some { unlocked.remove(added[id]->0) } else { unlocked };
    assert(result.txs == model.txs.insert(key, stored.pooled) || result.txs == model.txs.remove(key));
    assert forall|place: Place| #[trigger] rest.contains_key(place) implies unlocked.contains_key(place) && rest[place] == unlocked[place]
        && rest[place].key != key && model.has(*unlocked[place]) by {
        assert(unlocked.contains_key(place));
    }
    assert forall|place: Place| #[trigger] unlocked.contains_key(place) && unlocked[place].key != key implies rest.contains_key(
        place,
    ) by {}
    assert forall|place: Place| #[trigger] rest.contains_key(place) implies unlocked_after.contains_key(place)
        && unlocked_after[place] == unlocked[place] by {
        assert(model.txs.contains_key(unlocked[place].key));
    }
    if result.txs.contains_key(key) {
        assert(unlocked_after.contains_key(place_in(stored.pooled, model.base_fee)->0));
    }
    assert forall|place: Place| #[trigger] unlocked_after.contains_key(place) implies rest.contains_key(place) || *unlocked_after[place]
        == stored && result.txs.contains_key(key) && place_in(stored.pooled, model.base_fee) == Some(place) by {}
    assert forall|other: SequenceId| #[trigger] result.txs.contains_key(TxKey::Unordered(other)) implies if added_after.contains_key(
        other,
    ) {
        added_after[other] is Some
    } else {
        is_listed(sorted, TxKey::Unordered(other))
    } by {
        if other != id {
            assert(model.txs.contains_key(TxKey::Unordered(other)));
        }
    }
    assert forall|other: SequenceId| #[trigger] added_after.contains_key(other) && added_after[other]
        is Some implies unlocked_after.contains_key(added_after[other]->0) && unlocked_after[added_after[other]->0].key
        == TxKey::Unordered(other) by {
        if other != id {
            assert(added.contains_key(other));
            assert(unlocked.contains_key(added[other]->0));
            assert(rest.contains_key(added[other]->0));
        }
    }
    assert forall|i: int| 0 <= i < sorted.len() && (#[trigger] sorted[i]).key() is Unordered && !added_after.contains_key(
        sorted[i].key()->Unordered_0,
    ) implies result.has(*sorted[i].stored) by {
        assert(model.has(*sorted[i].stored));
    }
    assert forall|l: SequenceId| #[trigger] lane_agrees(result, sorted, unlocked_after, lanes, l) by {
        assert(lane_agrees(model, sorted, unlocked, lanes, l));
        lemma_untouched(model, result, sorted, sorted, unlocked, unlocked_after, lanes, lanes, l);
    }
}

} // verus!
