//! The specification of the pool. This is the file to review: everything else in the crate is
//! implementation and proof, checked by Verus against the definitions here.
//!
//! [Pool] is the whole state: the transactions, each lane's nonce, the base fee and the limits.
//! Whether a transaction is pending, how it ranks and how full the pool is are not stored but
//! defined from that state, so they cannot disagree with it.
//!
//! Each [PoolCore](crate::PoolCore) operation is proved to do what the function of the same name
//! here says. properties.rs has what is proved about the definitions themselves.
//!
//! `SequenceId` and `Address` are type parameters: the rules only compare them. `T` is the
//! transaction itself, which the rules never look at.

use std::sync::Arc;
use vstd::prelude::*;

verus! {

/// What the pool is set up with. It never changes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub pending: SubPoolLimit,
    pub queued: SubPoolLimit,
    pub max_txs_per_authority: usize,
    pub max_txs_per_lane: usize,
    /// Pending and queued ones together.
    pub max_oversized: usize,
    /// How many percent more than the transaction it replaces a transaction has to pay.
    pub price_bump: u128,
}

#[derive(Clone, Copy, Debug)]
pub struct SubPoolLimit {
    pub max_txs: usize,
    pub max_size: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct TxHash(pub [u8; 32]);

/// What the pool knows about a transaction.
#[derive(Debug)]
pub struct Tx<Address, T> {
    pub hash: TxHash,
    /// In-memory size in bytes.
    pub size: u64,
    pub max_fee: u128,
    /// u128::MAX for a transaction without a separate priority fee.
    pub max_priority_fee: u128,
    /// The accounts it counts against. An account listed twice counts once.
    pub authorities: [Option<Address>; 4],
    /// It counts against the limit of oversized transactions.
    pub oversized: bool,
    pub payload: T,
}

/// Where a transaction is in the pool.
#[derive(Clone, Copy, Debug)]
pub enum TxKey<SequenceId> {
    /// Executes in nonce order with the rest of its lane.
    Lane(SequenceId, u64),
    /// Executes in any order, as the only transaction of its sequence.
    Unordered(SequenceId),
}

/// Why a transaction is turned away.
pub enum Reject<Address> {
    /// The pool has a transaction with its hash, or an unordered one of its sequence.
    AlreadyImported,
    /// Its nonce is already used on chain.
    StaleNonce,
    LaneFull,
    /// It doesn't pay enough more than the transaction it would replace.
    Underpriced,
    /// This authority of the transaction is at its limit.
    AuthorityFull(Address),
    /// 2^64 transactions were submitted.
    OutOfIds,
}

#[derive(Debug)]
pub struct PooledTx<Address, T> {
    pub tx: Tx<Address, T>,
    /// Counts up with each submission.
    pub id: u64,
}

/// A transaction as the operations return it, with its place in the pool.
#[derive(Debug)]
pub struct Stored<SequenceId, Address, T> {
    pub key: TxKey<SequenceId>,
    pub pooled: PooledTx<Address, T>,
}

pub ghost struct Pool<SequenceId, Address, T> {
    pub txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    /// The next nonce to execute, for each lane that has transactions.
    pub nonces: Map<SequenceId, u64>,
    pub base_fee: u64,
    pub next_id: u64,
    pub limits: Limits,
}

// Pending and queued

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    /// No nonce is missing between the lane's next one and this transaction.
    pub open spec fn is_pending(self, key: TxKey<SequenceId>) -> bool {
        match key {
            TxKey::Lane(lane, nonce) => forall|n: u64|
                self.nonces[lane] <= n <= nonce ==> #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)),
            TxKey::Unordered(_) => true,
        }
    }

    /// The pending transactions, or the queued ones.
    pub open spec fn subpool(self, pending: bool) -> Set<TxKey<SequenceId>> {
        self.txs.dom().filter(|key: TxKey<SequenceId>| self.is_pending(key) == pending)
    }

    pub open spec fn subpool_size(self, pending: bool) -> nat {
        sum(self.subpool(pending), |key: TxKey<SequenceId>| self.txs[key].tx.size as nat)
    }

    pub open spec fn lane(self, lane: SequenceId) -> Set<TxKey<SequenceId>> {
        self.txs.dom().filter(|key: TxKey<SequenceId>| key matches TxKey::Lane(l, _) && l == lane)
    }

    pub open spec fn has_hash(self, hash: TxHash) -> bool {
        exists|key: TxKey<SequenceId>| #[trigger] self.txs.contains_key(key) && self.txs[key].tx.hash == hash
    }

    pub open spec fn named_by(self, authority: Address) -> Set<TxKey<SequenceId>> {
        self.txs.dom().filter(|key: TxKey<SequenceId>| names(self.txs[key].tx, authority))
    }
}

/// A transaction without a separate priority fee offers the whole fee.
pub open spec fn priority_fee<Address, T>(tx: Tx<Address, T>) -> u128 {
    if tx.max_fee < tx.max_priority_fee { tx.max_fee } else { tx.max_priority_fee }
}

pub open spec fn names<Address, T>(tx: Tx<Address, T>, authority: Address) -> bool {
    tx.authorities@.contains(Some(authority))
}

// Changing the state

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    pub open spec fn empty(limits: Limits) -> Self {
        Pool { txs: Map::empty(), nonces: Map::empty(), base_fee: 0, next_id: 0, limits }
    }

    /// Take out these transactions. A lane's nonce is forgotten with its last transaction.
    pub open spec fn without(self, keys: Set<TxKey<SequenceId>>) -> Self {
        let txs = self.txs.remove_keys(keys);
        Pool {
            txs,
            nonces: self.nonces.filter_keys(
                |lane: SequenceId| exists|nonce: u64| #[trigger] txs.contains_key(TxKey::Lane(lane, nonce)),
            ),
            ..self
        }
    }

    pub open spec fn with(self, key: TxKey<SequenceId>, tx: Tx<Address, T>) -> Self {
        Pool {
            txs: self.txs.insert(key, PooledTx { tx, id: self.next_id }),
            next_id: (self.next_id + 1) as u64,
            ..self
        }
    }
}

// Adding

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    /// Adding the transaction would put one of its authorities over the limit.
    pub open spec fn is_blocked(self, tx: Tx<Address, T>) -> bool {
        exists|authority: Address| self.blocks(tx, authority)
    }

    pub open spec fn blocks(self, tx: Tx<Address, T>, authority: Address) -> bool {
        names(tx, authority) && self.named_by(authority).len() >= self.limits.max_txs_per_authority
    }

    /// The lane's transactions all wait for this nonce.
    pub open spec fn fills_gap(self, lane: SequenceId, nonce: u64) -> bool {
        &&& self.nonces.contains_key(lane)
        &&& forall|n: u64| #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)) ==> n > nonce
            && !self.is_pending(TxKey::Lane(lane, n))
    }

    pub open spec fn is_lane_end(self, lane: SequenceId, nonce: u64) -> bool {
        &&& self.txs.contains_key(TxKey::Lane(lane, nonce))
        &&& forall|n: u64| #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)) ==> n <= nonce
    }

    pub open spec fn lane_end(self, lane: SequenceId) -> u64 {
        choose|nonce: u64| self.is_lane_end(lane, nonce)
    }

    /// The transaction that makes room for a new one: the one with the same nonce, or, when the
    /// lane's next nonce arrives while an authority is at its limit, the end of the waiting lane.
    pub open spec fn displaced(
        self,
        lane: SequenceId,
        nonce: u64,
        tx: Tx<Address, T>,
        state_nonce: u64,
    ) -> Option<u64> {
        let end = self.lane_end(lane);
        if self.txs.contains_key(TxKey::Lane(lane, nonce)) {
            Some(nonce)
        } else if nonce == state_nonce && self.fills_gap(lane, nonce) && self.is_blocked(tx)
            && !self.without(set![TxKey::Lane(lane, end)]).is_blocked(tx) {
            Some(end)
        } else {
            None
        }
    }

    /// The lane's next nonce once this transaction is added: the later of the one it knows and
    /// state_nonce, the one the transaction was validated against, as either can be outdated. But
    /// a transaction below the known nonce only makes sense if a reorg set the lane back. If that
    /// is wrong and state_nonce is just outdated, the lane has too low a nonce until the next
    /// update of it. The caller avoids that by validating again after a block.
    pub open spec fn next_nonce(self, lane: SequenceId, nonce: u64, state_nonce: u64) -> u64 {
        if self.nonces.contains_key(lane) && state_nonce < self.nonces[lane] <= nonce {
            self.nonces[lane]
        } else {
            state_nonce
        }
    }

    /// The pool without the displaced transaction, and with the lane's new next nonce.
    pub open spec fn make_room(self, lane: SequenceId, displaced: Option<u64>, next: u64) -> Self {
        let rest = match displaced {
            Some(nonce) => self.without(set![TxKey::Lane(lane, nonce)]),
            None => self,
        };
        Pool { nonces: rest.nonces.insert(lane, next), ..rest }
    }

    /// It doesn't raise both fees enough to replace the other transaction.
    pub open spec fn is_underpriced(self, tx: Tx<Address, T>, replaced: Tx<Address, T>) -> bool {
        ||| tx.max_fee < self.bumped(replaced.max_fee)
        ||| priority_fee(tx) < self.bumped(priority_fee(replaced))
    }

    /// The fee with the price bump, rounded up. It stops growing at u128::MAX / 100.
    pub open spec fn bumped(self, fee: u128) -> int {
        let raised = fee * (100 + self.limits.price_bump);
        ((if raised > u128::MAX { u128::MAX as int } else { raised }) + 99) / 100
    }

    /// The pool with the transaction in its lane, before any is evicted for the space it takes. A
    /// full lane accepts only state_nonce, and that includes replacements.
    pub open spec fn accept(self, lane: SequenceId, nonce: u64, tx: Tx<Address, T>, state_nonce: u64) -> Result<
        Self,
        Reject<Address>,
    > {
        let key = TxKey::Lane(lane, nonce);
        let room = self.make_room(
            lane,
            self.displaced(lane, nonce, tx, state_nonce),
            self.next_nonce(lane, nonce, state_nonce),
        );
        if self.has_hash(tx.hash) {
            Err(Reject::AlreadyImported)
        } else if nonce < state_nonce {
            Err(Reject::StaleNonce)
        } else if nonce > state_nonce && self.lane(lane).len() >= self.limits.max_txs_per_lane {
            Err(Reject::LaneFull)
        } else if self.txs.contains_key(key) && self.is_underpriced(tx, self.txs[key].tx) {
            Err(Reject::Underpriced)
        } else if room.is_blocked(tx) {
            Err(Reject::AuthorityFull(room.first_blocking(tx)))
        } else if self.next_id == u64::MAX {
            Err(Reject::OutOfIds)
        } else {
            Ok(room.with(key, tx))
        }
    }

    pub open spec fn accept_unordered(self, id: SequenceId, tx: Tx<Address, T>) -> Result<Self, Reject<Address>> {
        if self.txs.contains_key(TxKey::Unordered(id)) || self.has_hash(tx.hash) {
            Err(Reject::AlreadyImported)
        } else if self.is_blocked(tx) {
            Err(Reject::AuthorityFull(self.first_blocking(tx)))
        } else if self.next_id == u64::MAX {
            Err(Reject::OutOfIds)
        } else {
            Ok(self.with(TxKey::Unordered(id), tx))
        }
    }

    /// Accept the transaction, then evict until the oversized transactions and the subpools are
    /// within their limits, which can evict the transaction itself.
    pub open spec fn add(self, lane: SequenceId, nonce: u64, tx: Tx<Address, T>, state_nonce: u64) -> Result<
        Self,
        Reject<Address>,
    > {
        match self.accept(lane, nonce, tx, state_nonce) {
            Ok(accepted) => Ok(accepted.discard()),
            Err(reject) => Err(reject),
        }
    }

    pub open spec fn add_unordered(self, id: SequenceId, tx: Tx<Address, T>) -> Result<Self, Reject<Address>> {
        match self.accept_unordered(id, tx) {
            Ok(accepted) => Ok(accepted.discard()),
            Err(reject) => Err(reject),
        }
    }

    /// The first authority in the transaction's list that is at its limit.
    pub open spec fn first_blocking(self, tx: Tx<Address, T>) -> Address {
        let first = choose|i: int| self.is_first_blocking(tx, i);
        tx.authorities[first]->0
    }

    pub open spec fn is_first_blocking(self, tx: Tx<Address, T>, i: int) -> bool {
        &&& 0 <= i < 4 && tx.authorities[i] is Some && self.blocks(tx, tx.authorities[i]->0)
        &&& forall|j: int| 0 <= j < i && #[trigger] tx.authorities[j] is Some
            ==> !self.blocks(tx, tx.authorities[j]->0)
    }
}

// New blocks

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    /// What is executed or outdated now that this is the sequence's next nonce on chain. An
    /// unordered transaction uses nonce 0 of its sequence.
    pub open spec fn mined(self, id: SequenceId, nonce: u64) -> Set<TxKey<SequenceId>> {
        self.txs.dom().filter(
            |key: TxKey<SequenceId>|
                match key {
                    TxKey::Lane(lane, n) => lane == id && n < nonce,
                    TxKey::Unordered(other) => other == id && 0 < nonce,
                },
        )
    }

    /// The nonce can be lower than before after a reorg.
    pub open spec fn set_nonce(self, id: SequenceId, nonce: u64) -> Self {
        let nonces = if self.nonces.contains_key(id) { self.nonces.insert(id, nonce) } else { self.nonces };
        Pool { nonces, ..self }.without(self.mined(id, nonce))
    }

    pub open spec fn set_nonces(self, nonces: Seq<(SequenceId, u64)>) -> Self
        decreases nonces.len(),
    {
        if nonces.len() == 0 {
            self
        } else {
            let (id, nonce) = nonces.last();
            self.set_nonces(nonces.drop_last()).set_nonce(id, nonce)
        }
    }

    /// Set all nonces that changed on chain, then evict what no longer fits: removing what was
    /// mined can queue or promote others.
    pub open spec fn update(self, nonces: Seq<(SequenceId, u64)>) -> Self {
        self.set_nonces(nonces).discard()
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

pub open spec fn tip_of<Address, T>(tx: PooledTx<Address, T>, base_fee: u64) -> Option<u64> {
    tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee)
}

/// Transaction a is evicted before b: it tips less, or the same and was submitted later.
pub open spec fn ranks_below<Address, T>(a: PooledTx<Address, T>, b: PooledTx<Address, T>, base_fee: u64) -> bool {
    let tip_a = tip_of(a, base_fee);
    let tip_b = tip_of(b, base_fee);
    if tip_a == tip_b {
        a.id > b.id
    } else {
        tip_a is None || tip_b is Some && tip_a->0 < tip_b->0
    }
}

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    pub open spec fn is_lowest(self, key: TxKey<SequenceId>, keys: Set<TxKey<SequenceId>>) -> bool {
        &&& keys.contains(key)
        &&& forall|other: TxKey<SequenceId>| #[trigger] keys.contains(other) && other != key
            ==> ranks_below(self.txs[key], self.txs[other], self.base_fee)
    }

    pub open spec fn is_last(self, lane: SequenceId, nonce: u64, keys: Set<TxKey<SequenceId>>) -> bool {
        &&& keys.contains(TxKey::Lane(lane, nonce))
        &&& forall|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) ==> n <= nonce
    }

    /// The lowest ranked of these transactions, or, if they are pending, the last one of its
    /// lane: evicting an earlier one would strand the rest.
    pub open spec fn victim(self, keys: Set<TxKey<SequenceId>>, pending: bool) -> TxKey<SequenceId> {
        match choose|key: TxKey<SequenceId>| self.is_lowest(key, keys) {
            TxKey::Lane(lane, _) if pending => TxKey::Lane(lane, choose|n: u64| self.is_last(lane, n, keys)),
            key => key,
        }
    }

    pub open spec fn is_over(self, pending: bool) -> bool {
        let limit = if pending { self.limits.pending } else { self.limits.queued };
        self.subpool(pending).len() > limit.max_txs || self.subpool_size(pending) > limit.max_size
    }

    /// Evict from the subpool until it is within its limit.
    pub open spec fn trim(self, pending: bool) -> Self
        decreases self.txs.len() via Self::trim_ends
    {
        let victim = self.victim(self.subpool(pending), pending);
        if self.is_over(pending) && self.txs.contains_key(victim) {
            self.without(set![victim]).trim(pending)
        } else {
            self
        }
    }

    #[via_fn]
    proof fn trim_ends(self, pending: bool) {
        let victim = self.victim(self.subpool(pending), pending);
        assert(self.without(set![victim]).txs.dom() =~= self.txs.dom().remove(victim));
    }

    pub open spec fn oversized(self, pending: bool) -> Set<TxKey<SequenceId>> {
        self.subpool(pending).filter(|key: TxKey<SequenceId>| self.txs[key].tx.oversized)
    }

    /// Evict oversized transactions, queued ones first, until they are within their limit.
    pub open spec fn trim_oversized(self) -> Self
        decreases self.txs.len() via Self::trim_oversized_ends
    {
        let pending = self.oversized(false).len() == 0;
        let victim = self.victim(self.oversized(pending), pending);
        if self.oversized(true).len() + self.oversized(false).len() > self.limits.max_oversized
            && self.txs.contains_key(victim) {
            self.without(set![victim]).trim_oversized()
        } else {
            self
        }
    }

    #[via_fn]
    proof fn trim_oversized_ends(self) {
        let pending = self.oversized(false).len() == 0;
        let victim = self.victim(self.oversized(pending), pending);
        assert(self.without(set![victim]).txs.dom() =~= self.txs.dom().remove(victim));
    }

    pub open spec fn discard(self) -> Self {
        self.trim_oversized().trim(false).trim(true)
    }
}

// Building a block

/// What a block builder can still take. It starts as the pool's pending transactions, and what
/// becomes pending later can be added.
pub ghost struct Candidates<SequenceId, Address, T> {
    pub txs: Map<TxKey<SequenceId>, PooledTx<Address, T>>,
    /// The next nonce to take, for each lane that isn't skipped.
    pub nonces: Map<SequenceId, u64>,
    /// The lanes that were taken from, skipped or added to. The pool no longer changes their nonce.
    pub touched: Set<SequenceId>,
    pub base_fee: u64,
    /// The tip of the transaction taken last.
    pub last_tip: Option<u64>,
}

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    /// The pending transactions that pay this base fee.
    pub open spec fn candidates(self, base_fee: u64) -> Candidates<SequenceId, Address, T> {
        Candidates {
            txs: self.txs.filter_keys(
                |key: TxKey<SequenceId>| self.is_pending(key) && tip_of(self.txs[key], base_fee) is Some,
            ),
            nonces: self.nonces,
            touched: Set::empty(),
            base_fee,
            last_tip: None,
        }
    }
}

impl<SequenceId, Address, T> Candidates<SequenceId, Address, T> {
    pub open spec fn has(self, stored: Stored<SequenceId, Address, T>) -> bool {
        self.txs.contains_key(stored.key) && self.txs[stored.key] == stored.pooled
    }

    /// It can be taken now: its lane has no earlier transaction left to take, or it has no lane.
    pub open spec fn is_ready(self, key: TxKey<SequenceId>) -> bool {
        self.txs.contains_key(key) && match key {
            TxKey::Lane(lane, nonce) => self.nonces.contains_key(lane) && self.nonces[lane] == nonce,
            TxKey::Unordered(_) => true,
        }
    }

    /// The one to take next: the ready transaction that every other one ranks below.
    pub open spec fn is_best(self, key: TxKey<SequenceId>) -> bool {
        &&& self.is_ready(key)
        &&& forall|other: TxKey<SequenceId>| #[trigger] self.is_ready(other) && other != key
            ==> ranks_below(self.txs[other], self.txs[key], self.base_fee)
    }

    pub open spec fn take(self, key: TxKey<SequenceId>) -> Self {
        let taken = Candidates {
            txs: self.txs.remove(key),
            last_tip: tip_of(self.txs[key], self.base_fee),
            ..self
        };
        match key {
            TxKey::Lane(lane, u64::MAX) => taken.skip(lane),
            TxKey::Lane(lane, nonce) => taken.set_nonce(lane, (nonce + 1) as u64),
            TxKey::Unordered(_) => taken,
        }
    }

    pub open spec fn set_nonce(self, lane: SequenceId, nonce: u64) -> Self {
        Candidates { nonces: self.nonces.insert(lane, nonce), touched: self.touched.insert(lane), ..self }
    }

    /// Take nothing more from the lane.
    pub open spec fn skip(self, lane: SequenceId) -> Self {
        Candidates { nonces: self.nonces.remove(lane), touched: self.touched.insert(lane), ..self }
    }

    /// Add a transaction that became pending, in place of the one it replaced. pool_nonce is its
    /// lane's next nonce in the pool. One that could be taken now but tips more than the last one
    /// taken came too late: the block stays in order without it.
    pub open spec fn add(self, stored: Stored<SequenceId, Address, T>, pool_nonce: u64) -> Self {
        let known = match stored.key {
            TxKey::Lane(lane, _) if !self.touched.contains(lane) => self.set_nonce(lane, pool_nonce),
            _ => self,
        };
        let added = Candidates { txs: self.txs.insert(stored.key, stored.pooled), ..known };
        let tip = tip_of(stored.pooled, self.base_fee);
        let is_late = added.is_ready(stored.key) && self.last_tip is Some && tip->0 > self.last_tip->0;
        if tip is None || is_late {
            Candidates { txs: self.txs.remove(stored.key), ..known }
        } else {
            added
        }
    }
}

// What the operations report

pub struct Added<SequenceId, Address, T> {
    pub stored: Arc<Stored<SequenceId, Address, T>>,
    /// Like displaced and promoted, this is from before the eviction.
    pub pending: bool,
    /// The transaction that was displaced, which has the new one's nonce if it was replaced.
    pub displaced: Option<Arc<Stored<SequenceId, Address, T>>>,
    /// The lane's transactions that went from queued to pending, in nonce order.
    pub promoted: Vec<Arc<Stored<SequenceId, Address, T>>>,
    pub evicted: Vec<Arc<Stored<SequenceId, Address, T>>>,
}

pub struct Updated<SequenceId, Address, T> {
    pub mined: Vec<Arc<Stored<SequenceId, Address, T>>>,
    /// The transactions that went from queued to pending, before the eviction. Those of a lane
    /// are in nonce order.
    pub promoted: Vec<Arc<Stored<SequenceId, Address, T>>>,
    pub evicted: Vec<Arc<Stored<SequenceId, Address, T>>>,
}

impl<SequenceId, Address, T> Pool<SequenceId, Address, T> {
    /// The pool has this transaction under its key.
    pub open spec fn has(self, stored: Stored<SequenceId, Address, T>) -> bool {
        self.txs.contains_key(stored.key) && self.txs[stored.key] == stored.pooled
    }
}

pub open spec fn is_promoted<SequenceId, Address, T>(
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
    key: TxKey<SequenceId>,
) -> bool {
    before.subpool(false).contains(key) && after.subpool(true).contains(key)
}

/// These are exactly the transactions that are gone.
pub open spec fn lists_removed<SequenceId, Address, T>(
    removed: Seq<Arc<Stored<SequenceId, Address, T>>>,
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
) -> bool {
    &&& keys_of(removed).no_duplicates()
    &&& forall|i: int| 0 <= i < removed.len() ==> before.has(*#[trigger] removed[i])
    &&& forall|key: TxKey<SequenceId>| #[trigger]
        keys_of(removed).contains(key) <==> before.txs.contains_key(key) && !after.txs.contains_key(key)
}

/// These are exactly the transactions that went from queued to pending, those of a lane in nonce
/// order.
pub open spec fn lists_promoted<SequenceId, Address, T>(
    promoted: Seq<Arc<Stored<SequenceId, Address, T>>>,
    before: Pool<SequenceId, Address, T>,
    after: Pool<SequenceId, Address, T>,
) -> bool {
    &&& forall|i: int| 0 <= i < promoted.len() ==> after.has(*#[trigger] promoted[i])
    &&& forall|i: int, j: int| 0 <= i < j < promoted.len() ==> is_later(#[trigger] keys_of(promoted)[i], #[trigger] keys_of(promoted)[j])
    &&& forall|key: TxKey<SequenceId>| #[trigger] keys_of(promoted).contains(key) <==> is_promoted(before, after, key)
}

/// If both are of one lane, the second has the higher nonce.
pub open spec fn is_later<SequenceId>(first: TxKey<SequenceId>, second: TxKey<SequenceId>) -> bool {
    first matches TxKey::Lane(a, m) ==> second matches TxKey::Lane(b, n) ==> a == b ==> m < n
}

/// These are exactly the lane's transactions that satisfy the condition, in nonce order.
pub open spec fn lists<SequenceId, Address, T>(
    listed: Seq<Arc<Stored<SequenceId, Address, T>>>,
    pool: Pool<SequenceId, Address, T>,
    lane: SequenceId,
    condition: spec_fn(TxKey<SequenceId>) -> bool,
) -> bool {
    let nonces = nonces_of(listed);
    &&& forall|i: int| 0 <= i < listed.len() ==> pool.has(*#[trigger] listed[i]) && listed[i].key == TxKey::Lane(
        lane,
        nonces[i],
    )
    &&& forall|i: int, j: int| 0 <= i < j < nonces.len() ==> nonces[i] < nonces[j]
    &&& forall|n: u64| #[trigger] nonces.contains(n) <==> condition(TxKey::Lane(lane, n))
}

pub open spec fn nonces_of<SequenceId, Address, T>(listed: Seq<Arc<Stored<SequenceId, Address, T>>>) -> Seq<u64> {
    listed.map_values(|stored: Arc<Stored<SequenceId, Address, T>>| stored.key->Lane_1)
}

pub open spec fn keys_of<SequenceId, Address, T>(listed: Seq<Arc<Stored<SequenceId, Address, T>>>) -> Seq<
    TxKey<SequenceId>,
> {
    listed.map_values(|stored: Arc<Stored<SequenceId, Address, T>>| stored.key)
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

impl PartialEq for TxHash {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for TxHash {}

// Written at once, as hashers for keys of a fixed size need it.
impl std::hash::Hash for TxHash {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
