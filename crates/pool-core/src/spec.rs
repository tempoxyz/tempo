//! The specification of the pool. This is the file to review: everything else in the crate is
//! implementation and proof, checked by Verus against the definitions here.
//!
//! [Pool] is the whole state: the transactions, each lane's nonce and the base fee. Whether a
//! transaction is pending, how it ranks and how full the pool is are not stored but defined from
//! that state, so they cannot disagree with it.
//!
//! Each [PoolCore](crate::PoolCore) operation is proved to do what the function of the same name
//! here says. properties.rs has what is proved about the definitions themselves.

use vstd::prelude::*;

verus! {

/// What the pool knows about a transaction.
pub struct Tx<A> {
    /// In-memory size in bytes.
    pub size: u64,
    pub max_fee: u128,
    /// u128::MAX for a transaction without a separate priority fee.
    pub max_priority_fee: u128,
    /// The accounts it counts against. An account listed twice counts once.
    pub authorities: [Option<A>; 4],
    /// It counts against the limit of oversized transactions.
    pub oversized: bool,
}

/// Where a transaction is in the pool.
#[derive(Clone, Copy, Debug)]
pub enum TxKey<L> {
    /// Executes in nonce order with the rest of its lane.
    Lane(L, u64),
    /// Executes in any order. Keyed by submission id.
    Unordered(u64),
}

pub struct SubPoolLimit {
    pub max_txs: usize,
    pub max_size: usize,
}

pub struct Limits {
    pub pending: SubPoolLimit,
    pub queued: SubPoolLimit,
    pub max_txs_per_authority: usize,
    pub max_txs_per_lane: usize,
    /// Pending and queued ones together.
    pub max_oversized: usize,
}

/// Why a transaction is turned away.
pub enum Reject<A> {
    /// Its nonce is already used on chain.
    StaleNonce,
    LaneFull,
    /// It doesn't pay enough more than the transaction it would replace.
    Underpriced,
    /// This authority of the transaction is at its limit.
    AuthorityFull(A),
    /// 2^64 transactions were submitted.
    OutOfIds,
}

pub ghost struct PooledTx<A> {
    pub tx: Tx<A>,
    /// Counts up with each submission.
    pub id: u64,
}

pub ghost struct Pool<L, A> {
    pub txs: Map<TxKey<L>, PooledTx<A>>,
    /// The next nonce to execute, for each lane that has transactions.
    pub nonces: Map<L, u64>,
    pub base_fee: u64,
    pub next_id: u64,
}

// Pending and queued

impl<L, A> Pool<L, A> {
    /// No nonce is missing between the lane's next one and this transaction.
    pub open spec fn is_pending(self, key: TxKey<L>) -> bool {
        match key {
            TxKey::Lane(lane, nonce) => forall|n: u64|
                self.nonces[lane] <= n <= nonce ==> #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)),
            TxKey::Unordered(_) => true,
        }
    }

    /// The pending transactions, or the queued ones.
    pub open spec fn subpool(self, pending: bool) -> Set<TxKey<L>> {
        self.txs.dom().filter(|key: TxKey<L>| self.is_pending(key) == pending)
    }

    pub open spec fn subpool_size(self, pending: bool) -> nat {
        sum(self.subpool(pending), |key: TxKey<L>| self.txs[key].tx.size as nat)
    }

    pub open spec fn lane(self, lane: L) -> Set<TxKey<L>> {
        self.txs.dom().filter(|key: TxKey<L>| key matches TxKey::Lane(l, _) && l == lane)
    }

    pub open spec fn named_by(self, authority: A) -> Set<TxKey<L>> {
        self.txs.dom().filter(|key: TxKey<L>| names(self.txs[key].tx, authority))
    }
}

pub open spec fn names<A>(tx: Tx<A>, authority: A) -> bool {
    tx.authorities@.contains(Some(authority))
}

// Changing the state

impl<L, A> Pool<L, A> {
    pub open spec fn empty() -> Self {
        Pool { txs: Map::empty(), nonces: Map::empty(), base_fee: 0, next_id: 0 }
    }

    /// Take out these transactions. A lane's nonce is forgotten with its last transaction.
    pub open spec fn without(self, keys: Set<TxKey<L>>) -> Self {
        let txs = self.txs.remove_keys(keys);
        Pool {
            txs,
            nonces: self.nonces.filter_keys(
                |lane: L| exists|nonce: u64| #[trigger] txs.contains_key(TxKey::Lane(lane, nonce)),
            ),
            ..self
        }
    }

    pub open spec fn with(self, key: TxKey<L>, tx: Tx<A>) -> Self {
        Pool {
            txs: self.txs.insert(key, PooledTx { tx, id: self.next_id }),
            next_id: (self.next_id + 1) as u64,
            ..self
        }
    }
}

// Adding

impl<L, A> Pool<L, A> {
    /// Adding the transaction would put one of its authorities over the limit.
    pub open spec fn is_blocked(self, tx: Tx<A>, limits: Limits) -> bool {
        exists|authority: A| self.blocks(tx, authority, limits)
    }

    pub open spec fn blocks(self, tx: Tx<A>, authority: A, limits: Limits) -> bool {
        names(tx, authority) && self.named_by(authority).len() >= limits.max_txs_per_authority
    }

    /// The lane's transactions all wait for this nonce.
    pub open spec fn fills_gap(self, lane: L, nonce: u64) -> bool {
        &&& self.nonces.contains_key(lane)
        &&& forall|n: u64| #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)) ==> n > nonce
            && !self.is_pending(TxKey::Lane(lane, n))
    }

    pub open spec fn is_lane_end(self, lane: L, nonce: u64) -> bool {
        &&& self.txs.contains_key(TxKey::Lane(lane, nonce))
        &&& forall|n: u64| #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)) ==> n <= nonce
    }

    pub open spec fn lane_end(self, lane: L) -> u64 {
        choose|nonce: u64| self.is_lane_end(lane, nonce)
    }

    /// The transaction that makes room for a new one: the one with the same nonce, or, when the
    /// lane's next nonce arrives while an authority is at its limit, the end of the waiting lane.
    pub open spec fn displaced(self, lane: L, nonce: u64, tx: Tx<A>, state_nonce: u64, limits: Limits) -> Option<u64> {
        let end = self.lane_end(lane);
        if self.txs.contains_key(TxKey::Lane(lane, nonce)) {
            Some(nonce)
        } else if nonce == state_nonce && self.fills_gap(lane, nonce) && self.is_blocked(tx, limits)
            && !self.without(set![TxKey::Lane(lane, end)]).is_blocked(tx, limits) {
            Some(end)
        } else {
            None
        }
    }

    /// The pool without the displaced transaction. The lane keeps the later of the nonce it knows
    /// and state_nonce, the one the transaction was validated against: either can be outdated.
    pub open spec fn make_room(self, lane: L, displaced: Option<u64>, state_nonce: u64) -> Self {
        let rest = match displaced {
            Some(nonce) => self.without(set![TxKey::Lane(lane, nonce)]),
            None => self,
        };
        let nonce = if self.nonces.contains_key(lane) && self.nonces[lane] > state_nonce {
            self.nonces[lane]
        } else {
            state_nonce
        };
        Pool { nonces: rest.nonces.insert(lane, nonce), ..rest }
    }

    /// underpriced is the caller's verdict on the fees, used if a transaction is replaced.
    pub open spec fn add(
        self,
        lane: L,
        nonce: u64,
        tx: Tx<A>,
        state_nonce: u64,
        underpriced: bool,
        limits: Limits,
    ) -> Result<Self, Reject<A>> {
        let key = TxKey::Lane(lane, nonce);
        let room = self.make_room(lane, self.displaced(lane, nonce, tx, state_nonce, limits), state_nonce);
        if nonce < state_nonce {
            Err(Reject::StaleNonce)
        } else if nonce > state_nonce && self.lane(lane).len() >= limits.max_txs_per_lane {
            Err(Reject::LaneFull)
        } else if self.txs.contains_key(key) && underpriced {
            Err(Reject::Underpriced)
        } else if room.is_blocked(tx, limits) {
            Err(Reject::AuthorityFull(room.first_blocking(tx, limits)))
        } else if self.next_id == u64::MAX {
            Err(Reject::OutOfIds)
        } else {
            Ok(room.with(key, tx))
        }
    }

    pub open spec fn add_unordered(self, tx: Tx<A>, limits: Limits) -> Result<Self, Reject<A>> {
        if self.is_blocked(tx, limits) {
            Err(Reject::AuthorityFull(self.first_blocking(tx, limits)))
        } else if self.next_id == u64::MAX {
            Err(Reject::OutOfIds)
        } else {
            Ok(self.with(TxKey::Unordered(self.next_id), tx))
        }
    }

    /// The first authority in the transaction's list that is at its limit.
    pub open spec fn first_blocking(self, tx: Tx<A>, limits: Limits) -> A {
        let first = choose|i: int| self.is_first_blocking(tx, i, limits);
        tx.authorities[first]->0
    }

    pub open spec fn is_first_blocking(self, tx: Tx<A>, i: int, limits: Limits) -> bool {
        &&& 0 <= i < 4 && tx.authorities[i] is Some && self.blocks(tx, tx.authorities[i]->0, limits)
        &&& forall|j: int| 0 <= j < i && #[trigger] tx.authorities[j] is Some
            ==> !self.blocks(tx, tx.authorities[j]->0, limits)
    }
}

// Lane nonce updates

impl<L, A> Pool<L, A> {
    /// The transactions of the lane below its new nonce.
    pub open spec fn mined(self, lane: L, nonce: u64) -> Set<TxKey<L>> {
        self.lane(lane).filter(|key: TxKey<L>| key->Lane_1 < nonce)
    }

    /// The lane's nonce on chain is now this one, which can be lower than before after a reorg.
    pub open spec fn set_nonce(self, lane: L, nonce: u64) -> Self {
        if self.nonces.contains_key(lane) {
            Pool { nonces: self.nonces.insert(lane, nonce), ..self }.without(self.mined(lane, nonce))
        } else {
            self
        }
    }

    pub open spec fn set_base_fee(self, base_fee: u64) -> Self {
        Pool { base_fee, ..self }
    }
}

// Eviction

/// The tip per gas a block at this base fee collects, or None if the transaction can't pay it.
pub open spec fn tip(max_fee: u128, max_priority_fee: u128, base_fee: u64) -> Option<u64> {
    let left = max_fee - base_fee;
    if left < 0 {
        None
    } else if left < max_priority_fee {
        Some(saturate(left))
    } else {
        Some(saturate(max_priority_fee as int))
    }
}

pub open spec fn saturate(fee: int) -> u64 {
    if fee > u64::MAX { u64::MAX } else { fee as u64 }
}

/// Transaction a is evicted before b: it tips less, or the same and was submitted later.
pub open spec fn ranks_below<A>(a: PooledTx<A>, b: PooledTx<A>, base_fee: u64) -> bool {
    let tip_a = tip(a.tx.max_fee, a.tx.max_priority_fee, base_fee);
    let tip_b = tip(b.tx.max_fee, b.tx.max_priority_fee, base_fee);
    if tip_a == tip_b {
        a.id > b.id
    } else {
        tip_a is None || tip_b is Some && tip_a->0 < tip_b->0
    }
}

impl<L, A> Pool<L, A> {
    pub open spec fn is_lowest(self, key: TxKey<L>, keys: Set<TxKey<L>>) -> bool {
        &&& keys.contains(key)
        &&& forall|other: TxKey<L>| #[trigger] keys.contains(other) && other != key
            ==> ranks_below(self.txs[key], self.txs[other], self.base_fee)
    }

    pub open spec fn is_last(self, lane: L, nonce: u64, keys: Set<TxKey<L>>) -> bool {
        &&& keys.contains(TxKey::Lane(lane, nonce))
        &&& forall|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) ==> n <= nonce
    }

    /// The lowest ranked of these transactions, or, if they are pending, the last one of its
    /// lane: evicting an earlier one would strand the rest.
    pub open spec fn victim(self, keys: Set<TxKey<L>>, pending: bool) -> TxKey<L> {
        match choose|key: TxKey<L>| self.is_lowest(key, keys) {
            TxKey::Lane(lane, _) if pending => TxKey::Lane(lane, choose|n: u64| self.is_last(lane, n, keys)),
            key => key,
        }
    }

    pub open spec fn is_over(self, limits: Limits, pending: bool) -> bool {
        let limit = if pending { limits.pending } else { limits.queued };
        self.subpool(pending).len() > limit.max_txs || self.subpool_size(pending) > limit.max_size
    }

    /// Evict from the subpool until it is within its limit.
    pub open spec fn trim(self, limits: Limits, pending: bool) -> Self
        decreases self.txs.len() via Self::trim_ends
    {
        let victim = self.victim(self.subpool(pending), pending);
        if self.is_over(limits, pending) && self.txs.contains_key(victim) {
            self.without(set![victim]).trim(limits, pending)
        } else {
            self
        }
    }

    #[via_fn]
    proof fn trim_ends(self, limits: Limits, pending: bool) {
        let victim = self.victim(self.subpool(pending), pending);
        assert(self.without(set![victim]).txs.dom() =~= self.txs.dom().remove(victim));
    }

    pub open spec fn oversized(self, pending: bool) -> Set<TxKey<L>> {
        self.subpool(pending).filter(|key: TxKey<L>| self.txs[key].tx.oversized)
    }

    /// Evict oversized transactions, queued ones first, until they are within their limit.
    pub open spec fn trim_oversized(self, limits: Limits) -> Self
        decreases self.txs.len() via Self::trim_oversized_ends
    {
        let pending = self.oversized(false).len() == 0;
        let victim = self.victim(self.oversized(pending), pending);
        if self.oversized(true).len() + self.oversized(false).len() > limits.max_oversized
            && self.txs.contains_key(victim) {
            self.without(set![victim]).trim_oversized(limits)
        } else {
            self
        }
    }

    #[via_fn]
    proof fn trim_oversized_ends(self, limits: Limits) {
        let pending = self.oversized(false).len() == 0;
        let victim = self.victim(self.oversized(pending), pending);
        assert(self.without(set![victim]).txs.dom() =~= self.txs.dom().remove(victim));
    }

    pub open spec fn discard(self, limits: Limits) -> Self {
        self.trim_oversized(limits).trim(limits, false).trim(limits, true)
    }
}

// What the operations report

pub struct Added {
    /// Its submission id.
    pub id: u64,
    pub pending: bool,
    /// The nonce of the transaction that was displaced, which is the new one's own nonce if it
    /// was replaced.
    pub displaced: Option<u64>,
    /// The nonces of the lane's transactions that went from queued to pending, in order.
    pub promoted: Vec<u64>,
}

pub struct NonceUpdate {
    /// The nonces of the removed transactions, in order.
    pub mined: Vec<u64>,
    /// The nonces of the lane's transactions that went from queued to pending, in order.
    pub promoted: Vec<u64>,
}

pub open spec fn is_promoted<L, A>(before: Pool<L, A>, after: Pool<L, A>, key: TxKey<L>) -> bool {
    before.subpool(false).contains(key) && after.subpool(true).contains(key)
}

/// These are the nonces of exactly the lane's transactions that satisfy the condition, in order.
pub open spec fn lists<L>(nonces: Seq<u64>, lane: L, condition: spec_fn(TxKey<L>) -> bool) -> bool {
    &&& forall|i: int, j: int| 0 <= i < j < nonces.len() ==> nonces[i] < nonces[j]
    &&& forall|n: u64| #[trigger] nonces.contains(n) <==> condition(TxKey::Lane(lane, n))
}

pub open spec fn sum<K>(keys: Set<K>, value: spec_fn(K) -> nat) -> nat
    decreases keys.len(),
{
    if keys.len() == 0 {
        0
    } else {
        let key = keys.choose();
        value(key) + sum(keys.remove(key), value)
    }
}

} // verus!
