//! What the pool is and what each operation does to it.
//!
//! [Pool] is the whole state: the transactions, each lane's nonce, the base fee and the limits.
//! Whether a transaction is pending, how it ranks and how full the pool is are not stored but
//! defined from that state, so they cannot disagree with it.
//!
//! An operation gives the pool after it and what it returns. One that only reads gives just the
//! latter, one that returns nothing just the pool.
//!
//! `T` is the transaction itself, which the rules never look at.

#[cfg(verus_keep_ghost)]
use crate::spec::results::*;
use alloy_primitives::{Address, B256};
use vstd::prelude::*;

/// A lane: where the state has the nonce that its transactions use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u64)]
#[cfg_attr(verus_keep_ghost, verus::trusted)]
pub enum NonceId {
    /// The account's protocol nonce.
    Account(Address),
    /// A 2D nonce: the slot of `nonces[account][nonce_key]` in the NonceManager precompile.
    Slot(B256),
}

verus! {

/// What the pool is set up with. It never changes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub pending: SubPoolLimit,
    pub queued: SubPoolLimit,
    /// This bounds lanes too, as each transaction of a lane names the lane's account.
    pub max_txs_per_authority: usize,
    /// How many percent more than the transaction it replaces a transaction has to pay.
    pub price_bump: u128,
}

#[derive(Clone, Copy, Debug)]
pub struct SubPoolLimit {
    pub max_txs: usize,
    pub max_size: usize,
}

/// What the pool knows about a transaction.
#[derive(Debug)]
pub struct Tx<T> {
    pub key: TxKey,
    pub hash: B256,
    /// In-memory size in bytes.
    pub size: u64,
    /// The most it pays per gas, with the base fee.
    pub max_fee: u128,
    /// The most of that which goes to the block builder. For a transaction that only sets a gas
    /// price, it is that price, like max_fee.
    pub max_priority_fee: u128,
    /// The accounts that the transaction counts against. One listed twice counts once.
    pub authorities: [Option<Address>; 4],
    pub payload: T,
}

/// Where a transaction is in the pool.
#[derive(Clone, Copy, Debug)]
pub enum TxKey {
    /// A protocol or 2D nonce transaction: the lane of all that use the same nonce, and its own
    /// nonce. A lane executes in nonce order.
    Lane(NonceId, u64),
    /// An expiring nonce transaction: the storage slot of its expiring nonce hash in
    /// expiring_nonce_seen, as a block's state changes show the slot and not the hash. It waits for
    /// no other transaction.
    Expiring(B256),
}

/// Why a transaction is turned away.
pub enum Reject {
    /// The pool has a transaction with its hash, or an expiring nonce one with its slot.
    AlreadyImported,
    /// Its nonce is already used on chain.
    StaleNonce,
    /// It doesn't pay enough more than the transaction it would replace.
    Underpriced,
    /// usize::MAX transactions were submitted, more than which can't be counted.
    OutOfIds,
    /// This limit is reached, and it is the one that would have to go.
    Full(Limit),
}

/// What there can only be so many of.
#[derive(Clone, Copy, Debug)]
pub enum Limit {
    /// The transactions that count against this account.
    Authority(Address),
    Queued,
    Pending,
}

#[derive(Debug)]
pub struct PooledTx<T> {
    pub tx: Tx<T>,
    /// Counts up with each submission.
    pub id: u64,
}

pub ghost struct Pool<T> {
    pub txs: Map<TxKey, PooledTx<T>>,
    /// The next nonce to execute, for each lane that has transactions.
    pub nonces: Map<NonceId, u64>,
    pub base_fee: u64,
    pub next_id: u64,
    pub limits: Limits,
}

/// This holds after every operation: every limit does, and the maps fit together.
pub open spec fn is_valid<T>(pool: Pool<T>) -> bool {
    is_consistent(pool) && is_within_limits(pool)
}

pub open spec fn is_within_limits<T>(pool: Pool<T>) -> bool {
    forall|limit: Limit| !#[trigger] pool.is_over(limit)
}

/// Each transaction is under its own key, no two have the same id or hash, exactly the lanes with
/// transactions have a nonce, and none has a transaction below it.
pub open spec fn is_consistent<T>(pool: Pool<T>) -> bool {
    &&& forall|key: TxKey| #[trigger] pool.txs.contains_key(key) ==> pool.txs[key].tx.key == key && pool.txs[key].id
        < pool.next_id
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].id == pool.txs[b].id ==> a == b
    &&& forall|lane: NonceId, nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce))
        ==> pool.nonces.contains_key(lane) && pool.nonces[lane] <= nonce
    &&& forall|lane: NonceId| #[trigger] pool.nonces.contains_key(lane) ==> exists|nonce: u64| #[trigger]
        pool.txs.contains_key(TxKey::Lane(lane, nonce))
    &&& forall|a: TxKey, b: TxKey| #[trigger] pool.txs.contains_key(a) && #[trigger] pool.txs.contains_key(b)
        && pool.txs[a].tx.hash == pool.txs[b].tx.hash ==> a == b
}

// Pending and queued

impl<T> Pool<T> {
    /// The pool has it, and no nonce is missing between the lane's next one and this transaction.
    pub open spec fn is_pending(self, key: TxKey) -> bool {
        self.txs.contains_key(key) && match key {
            TxKey::Lane(lane, nonce) => forall|n: u64|
                self.nonces[lane] <= n <= nonce ==> #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)),
            TxKey::Expiring(_) => true,
        }
    }

    /// The pending transactions, or the queued ones.
    pub open spec fn subpool(self, pending: bool) -> Set<TxKey> {
        self.txs.dom().filter(|key: TxKey| self.is_pending(key) == pending)
    }

    pub open spec fn len(self, pending: bool) -> nat {
        self.subpool(pending).len()
    }

    pub open spec fn size(self, pending: bool) -> nat {
        sum(self.subpool(pending), |key: TxKey| self.txs[key].tx.size as nat)
    }

    /// The pool has this transaction under its key.
    pub open spec fn has(self, stored: PooledTx<T>) -> bool {
        self.txs.contains_key(stored.tx.key) && self.txs[stored.tx.key] == stored
    }

    pub open spec fn has_hash(self, hash: B256) -> bool {
        exists|key: TxKey| #[trigger] self.txs.contains_key(key) && self.txs[key].tx.hash == hash
    }

    pub open spec fn named_by(self, authority: Address) -> Set<TxKey> {
        self.txs.dom().filter(|key: TxKey| names(self.txs[key].tx, authority))
    }

    pub open spec fn authority_len(self, authority: Address) -> nat {
        self.named_by(authority).len()
    }
}

pub open spec fn names<T>(tx: Tx<T>, authority: Address) -> bool {
    tx.authorities@.contains(Some(authority))
}

// Looking up

impl<T> Pool<T> {
    pub open spec fn get(self, lane: NonceId, nonce: u64) -> Option<PooledTx<T>> {
        self.txs.get(TxKey::Lane(lane, nonce))
    }

    pub open spec fn get_expiring(self, slot: B256) -> Option<PooledTx<T>> {
        self.txs.get(TxKey::Expiring(slot))
    }

    /// No two transactions have the same hash, see is_consistent.
    pub open spec fn get_by_hash(self, hash: B256) -> Option<PooledTx<T>> {
        if self.has_hash(hash) {
            Some(self.txs[choose|key: TxKey| #[trigger] self.txs.contains_key(key) && self.txs[key].tx.hash == hash])
        } else {
            None
        }
    }

    pub open spec fn next_nonce(self, lane: NonceId) -> Option<u64> {
        self.nonces.get(lane)
    }

    /// The lane's transactions from this nonce on.
    pub open spec fn lane_from(self, lane: NonceId, nonce: u64) -> Seq<PooledTx<T>> {
        self.lane_txs(lane, |n: u64| n >= nonce)
    }

    /// The lane's transactions whose nonce satisfies the condition, in nonce order.
    pub open spec fn lane_txs(self, lane: NonceId, condition: spec_fn(u64) -> bool) -> Seq<PooledTx<T>> {
        let nonces = Seq::new(u64::MAX as nat + 1, |n: int| n as u64);
        nonces.filter(|n: u64| self.txs.contains_key(TxKey::Lane(lane, n)) && condition(n)).map_values(
            |n: u64| self.txs[TxKey::Lane(lane, n)],
        )
    }

    /// The pending transactions, or the queued ones, lowest ranked first.
    pub open spec fn list(self, pending: bool) -> Seq<PooledTx<T>> {
        self.ranked(self.subpool(pending))
    }

    pub open spec fn ranked(self, keys: Set<TxKey>) -> Seq<PooledTx<T>>
        decreases keys.len(),
    {
        let lowest = self.lowest(keys);
        if keys.contains(lowest) {
            seq![self.txs[lowest]] + self.ranked(keys.remove(lowest))
        } else {
            seq![]
        }
    }
}

// Changing the state

impl<T> Pool<T> {
    pub open spec fn new(limits: Limits) -> Self {
        Pool { txs: Map::empty(), nonces: Map::empty(), base_fee: 0, next_id: 0, limits }
    }

    /// Take out these transactions. A lane's nonce is forgotten with its last transaction.
    pub open spec fn without(self, keys: Set<TxKey>) -> Self {
        let txs = self.txs.remove_keys(keys);
        Pool {
            txs,
            nonces: self.nonces.filter_keys(
                |lane: NonceId| exists|nonce: u64| #[trigger] txs.contains_key(TxKey::Lane(lane, nonce)),
            ),
            ..self
        }
    }

    pub open spec fn with(self, tx: Tx<T>) -> Self {
        Pool {
            txs: self.txs.insert(tx.key, PooledTx { tx, id: self.next_id }),
            next_id: (self.next_id + 1) as u64,
            ..self
        }
    }

    /// The lane continues at this nonce. Its transactions below it are outdated and leave.
    pub open spec fn with_nonce(self, lane: NonceId, next: u64) -> Self {
        let outdated = self.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(l, nonce) && l == lane && nonce < next);
        Pool { nonces: self.nonces.insert(lane, next), ..self }.without(outdated)
    }
}

// Adding

impl<T> Pool<T> {
    /// It doesn't raise both fees enough to replace the other transaction.
    pub open spec fn is_underpriced(self, tx: Tx<T>, replaced: Tx<T>) -> bool {
        ||| tx.max_fee < self.bumped(replaced.max_fee)
        ||| tx.max_priority_fee < self.bumped(replaced.max_priority_fee)
    }

    /// The fee with the price bump, rounded up. It stops growing at u128::MAX / 100.
    pub open spec fn bumped(self, fee: u128) -> int {
        let raised = fee * (100 + self.limits.price_bump);
        ((if raised > u128::MAX { u128::MAX as int } else { raised }) + 99) / 100
    }

    /// The pool with the transaction, in place of the one with its lane and nonce, whatever the
    /// limits are. state_nonce is the lane's next nonce in the state the transaction was validated
    /// against, and means nothing for an expiring nonce. That state can't be older than what the
    /// pool was last updated to, so the lane continues from it, as in an update.
    pub open spec fn admit(self, tx: Tx<T>, state_nonce: u64) -> Result<Self, Reject> {
        if self.has_hash(tx.hash) || tx.key is Expiring && self.txs.contains_key(tx.key) {
            Err(Reject::AlreadyImported)
        } else if tx.key matches TxKey::Lane(_, nonce) && nonce < state_nonce {
            Err(Reject::StaleNonce)
        } else if self.txs.contains_key(tx.key) && self.is_underpriced(tx, self.txs[tx.key].tx) {
            Err(Reject::Underpriced)
        } else if self.next_id >= usize::MAX {
            Err(Reject::OutOfIds)
        } else {
            Ok(match tx.key {
                TxKey::Lane(lane, _) => self.with(tx).with_nonce(lane, state_nonce),
                TxKey::Expiring(_) => self.with(tx),
            })
        }
    }

    /// Admit the transaction, then enforce every limit it can break. If that would evict the
    /// transaction itself, it is rejected and the pool stays as it was.
    pub open spec fn add(self, tx: Tx<T>, state_nonce: u64) -> (Self, Result<AddedView<T>, Reject>) {
        match self.admit(tx, state_nonce) {
            Ok(admitted) => match admitted.enforce_all(limits_of(tx), tx.key) {
                Ok((after, evicted)) => {
                    let added = AddedView {
                        stored: admitted.txs[tx.key],
                        pending: admitted.is_pending(tx.key),
                        replaced: self.txs.get(tx.key),
                        mined: match tx.key {
                            TxKey::Lane(lane, _) => self.lane_txs(lane, |n: u64| n < state_nonce),
                            TxKey::Expiring(_) => seq![],
                        },
                        promoted: match tx.key {
                            TxKey::Lane(lane, nonce) => admitted.lane_txs(
                                lane,
                                |n: u64| n != nonce && self.is_promoted(TxKey::Lane(lane, n), admitted),
                            ),
                            TxKey::Expiring(_) => seq![],
                        },
                        evicted: admitted.txs_of(evicted),
                    };
                    (after, Ok(added))
                },
                Err(reject) => (self, Err(reject)),
            },
            Err(reject) => (self, Err(reject)),
        }
    }

    /// It is queued here, and pending in the pool after.
    pub open spec fn is_promoted(self, key: TxKey, after: Self) -> bool {
        self.txs.contains_key(key) && !self.is_pending(key) && after.is_pending(key)
    }

    pub open spec fn txs_of(self, keys: Seq<TxKey>) -> Seq<PooledTx<T>> {
        keys.map_values(|key: TxKey| self.txs[key])
    }
}

// New blocks

/// What a block changed.
#[derive(Clone, Copy, Debug)]
pub enum Change {
    /// The lane's next nonce, which can be lower than before after a reorg.
    Nonce(NonceId, u64),
    /// The expiring nonce transaction with this slot was executed.
    Executed(B256),
}

impl<T> Pool<T> {
    /// Take out what is executed or outdated now, which can queue or promote others.
    pub open spec fn apply(self, change: Change) -> (Self, UpdatedView<T>) {
        match change {
            Change::Nonce(lane, next) => {
                let after = self.with_nonce(lane, next);
                let updated = UpdatedView {
                    mined: self.lane_txs(lane, |n: u64| n < next),
                    promoted: after.lane_txs(lane, |n: u64| self.is_promoted(TxKey::Lane(lane, n), after)),
                    evicted: seq![],
                };
                (after, updated)
            },
            Change::Executed(slot) => {
                let mined = match self.get_expiring(slot) {
                    Some(stored) => seq![stored],
                    None => seq![],
                };
                (self.without(set![TxKey::Expiring(slot)]), UpdatedView { mined, promoted: seq![], evicted: seq![] })
            },
        }
    }

    /// Apply the changes in this order.
    pub open spec fn apply_all(self, changes: Seq<Change>) -> (Self, UpdatedView<T>) {
        changes.fold_left(
            (self, UpdatedView { mined: seq![], promoted: seq![], evicted: seq![] }),
            |acc: (Self, UpdatedView<T>), change: Change|
                {
                    let (pool, so_far) = acc;
                    let (after, more) = pool.apply(change);
                    let updated = UpdatedView {
                        mined: so_far.mined + more.mined,
                        promoted: so_far.promoted + more.promoted,
                        evicted: seq![],
                    };
                    (after, updated)
                },
        )
    }

    /// Apply what changed on chain, then enforce the limits again.
    pub open spec fn update(self, changes: Seq<Change>) -> (Self, UpdatedView<T>) {
        let (applied, updated) = self.apply_all(changes);
        let (after, evicted) = applied.enforce_subpools();
        (after, UpdatedView { evicted, ..updated })
    }

    /// Take out the transactions with these hashes, in this order. A hash the pool doesn't have
    /// changes nothing.
    pub open spec fn remove_all(self, hashes: Seq<B256>) -> (Self, Seq<PooledTx<T>>) {
        hashes.fold_left(
            (self, seq![]),
            |acc: (Self, Seq<PooledTx<T>>), hash: B256|
                {
                    let (pool, removed) = acc;
                    match pool.get_by_hash(hash) {
                        Some(stored) => (pool.without(set![stored.tx.key]), removed.push(stored)),
                        None => (pool, removed),
                    }
                },
        )
    }

    /// Remove the transactions with these hashes, which queues the ones after them in their lanes,
    /// then enforce the limits again.
    pub open spec fn remove(self, hashes: Seq<B256>) -> (Self, RemovedView<T>) {
        let (kept, removed) = self.remove_all(hashes);
        let (after, evicted) = kept.enforce_subpools();
        (after, RemovedView { removed, evicted })
    }

    pub open spec fn set_base_fee(self, base_fee: u64) -> Self {
        Pool { base_fee, ..self }
    }
}

// Limits. All are enforced the same way: evict the lowest ranked one until the limit holds.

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

pub open spec fn tip_of<T>(tx: PooledTx<T>, base_fee: u64) -> Option<u64> {
    tip(tx.tx.max_fee, tx.tx.max_priority_fee, base_fee)
}

/// Transaction a is evicted before b: it tips less, or the same and was submitted later.
pub open spec fn ranks_below<T>(a: PooledTx<T>, b: PooledTx<T>, base_fee: u64) -> bool {
    let tip_a = tip_of(a, base_fee);
    let tip_b = tip_of(b, base_fee);
    if tip_a == tip_b {
        a.id > b.id
    } else {
        tip_a is None || tip_b is Some && tip_a->0 < tip_b->0
    }
}

/// Of these transactions, this is the lane's last one.
pub open spec fn is_last(lane: NonceId, nonce: u64, keys: Set<TxKey>) -> bool {
    &&& keys.contains(TxKey::Lane(lane, nonce))
    &&& forall|n: u64| #[trigger] keys.contains(TxKey::Lane(lane, n)) ==> n <= nonce
}

/// The limits that adding the transaction can break.
pub open spec fn limits_of<T>(tx: Tx<T>) -> Seq<Limit> {
    let authorities = tx.authorities@.filter_map(|slot: Option<Address>| slot);
    authorities.map_values(|authority: Address| Limit::Authority(authority)).push(Limit::Queued).push(Limit::Pending)
}

impl<T> Pool<T> {
    /// The transactions that count towards the limit.
    pub open spec fn counted(self, limit: Limit) -> Set<TxKey> {
        match limit {
            Limit::Authority(authority) => self.named_by(authority),
            Limit::Queued => self.subpool(false),
            Limit::Pending => self.subpool(true),
        }
    }

    pub open spec fn is_over(self, limit: Limit) -> bool {
        match limit {
            Limit::Authority(_) => self.counted(limit).len() > self.limits.max_txs_per_authority,
            Limit::Queued => self.exceeds(false, self.limits.queued),
            Limit::Pending => self.exceeds(true, self.limits.pending),
        }
    }

    pub open spec fn exceeds(self, pending: bool, limit: SubPoolLimit) -> bool {
        self.len(pending) > limit.max_txs || self.size(pending) > limit.max_size
    }

    /// Queued transactions go first. Only if none counts towards the limit, pending ones do.
    pub open spec fn evictable(self, limit: Limit) -> Set<TxKey> {
        let queued = self.counted(limit).intersect(self.subpool(false));
        if queued.len() > 0 { queued } else { self.counted(limit) }
    }

    pub open spec fn is_lowest(self, key: TxKey, keys: Set<TxKey>) -> bool {
        &&& keys.contains(key)
        &&& forall|other: TxKey| #[trigger] keys.contains(other) && other != key
            ==> ranks_below(self.txs[key], self.txs[other], self.base_fee)
    }

    /// The lowest ranked of these transactions. Ranks are never equal, see has_one_lowest.
    pub open spec fn lowest(self, keys: Set<TxKey>) -> TxKey {
        choose|key: TxKey| self.is_lowest(key, keys)
    }

    /// The transaction to evict next if the limit is exceeded: the lowest ranked one. If that is
    /// pending it would strand later ones of its lane, so the last pending one of the lane goes
    /// instead. There is always exactly one of each, see has_one_lowest and has_one_last_pending.
    pub open spec fn victim(self, limit: Limit) -> TxKey {
        let lowest = self.lowest(self.evictable(limit));
        if self.is_pending(lowest) { self.last_pending(lowest) } else { lowest }
    }

    /// The last pending transaction of this pending one's lane. An expiring nonce one is alone.
    pub open spec fn last_pending(self, key: TxKey) -> TxKey {
        match key {
            TxKey::Lane(lane, _) => {
                let last = choose|last: u64| is_last(lane, last, self.subpool(true));
                TxKey::Lane(lane, last)
            },
            TxKey::Expiring(_) => key,
        }
    }

    /// Evict until the limit holds, and give what was evicted, in this order.
    pub open spec fn enforce(self, limit: Limit) -> (Self, Seq<TxKey>)
        decreases self.txs.len() via Self::enforce_ends
    {
        let victim = self.victim(limit);
        if self.is_over(limit) && self.txs.contains_key(victim) {
            let (after, evicted) = self.without(set![victim]).enforce(limit);
            (after, seq![victim] + evicted)
        } else {
            (self, seq![])
        }
    }

    #[via_fn]
    proof fn enforce_ends(self, limit: Limit) {
        let victim = self.victim(limit);
        assert(self.without(set![victim]).txs.dom() =~= self.txs.dom().remove(victim));
    }

    /// Enforce the limits in this order, but fail at the first that would evict the new transaction.
    pub open spec fn enforce_all(self, limits: Seq<Limit>, new: TxKey) -> Result<(Self, Seq<TxKey>), Reject> {
        limits.fold_left(
            Ok((self, seq![])),
            |acc: Result<(Self, Seq<TxKey>), Reject>, limit: Limit|
                match acc {
                    Ok((pool, evicted)) => {
                        let (after, more) = pool.enforce(limit);
                        if after.txs.contains_key(new) { Ok((after, evicted + more)) } else { Err(Reject::Full(limit)) }
                    },
                    Err(reject) => Err(reject),
                },
        )
    }

    /// Enforce the limits that taking transactions out or a new nonce can break.
    pub open spec fn enforce_subpools(self) -> (Self, Seq<PooledTx<T>>) {
        let (within, queued) = self.enforce(Limit::Queued);
        let (after, pending) = within.enforce(Limit::Pending);
        (after, self.txs_of(queued + pending))
    }
}

// Building a block

/// What a block builder can still take. It starts as the pool's pending transactions, and what
/// becomes pending later can be added.
pub ghost struct Candidates<T> {
    pub txs: Map<TxKey, PooledTx<T>>,
    /// The next nonce to take, for each lane that isn't skipped.
    pub nonces: Map<NonceId, u64>,
    /// The lanes that were taken from, skipped or added to. They keep their nonce here, whatever
    /// it is in the pool by then: what is added later can't make the builder repeat or skip one.
    pub touched: Set<NonceId>,
    pub base_fee: u64,
    /// The tip of the transaction taken last.
    pub last_tip: Option<u64>,
}

impl<T> Pool<T> {
    /// The pending transactions that pay this base fee.
    pub open spec fn best(self, base_fee: u64) -> Candidates<T> {
        Candidates {
            txs: self.txs.filter_keys(
                |key: TxKey| self.is_pending(key) && tip_of(self.txs[key], base_fee) is Some,
            ),
            nonces: self.nonces,
            touched: Set::empty(),
            base_fee,
            last_tip: None,
        }
    }
}

impl<T> Candidates<T> {
    pub open spec fn has(self, stored: PooledTx<T>) -> bool {
        self.txs.contains_key(stored.tx.key) && self.txs[stored.tx.key] == stored
    }

    /// It can be taken now: its lane has no earlier transaction left to take, or it has no lane.
    pub open spec fn is_ready(self, key: TxKey) -> bool {
        self.txs.contains_key(key) && match key {
            TxKey::Lane(lane, nonce) => self.nonces.contains_key(lane) && self.nonces[lane] == nonce,
            TxKey::Expiring(_) => true,
        }
    }

    /// The one to take next: the ready transaction that every other one ranks below.
    pub open spec fn is_best(self, key: TxKey) -> bool {
        &&& self.is_ready(key)
        &&& forall|other: TxKey| #[trigger] self.is_ready(other) && other != key
            ==> ranks_below(self.txs[other], self.txs[key], self.base_fee)
    }

    /// Take the best one, if any is ready. There is only one best, see has_one_best.
    pub open spec fn next(self) -> (Self, Option<PooledTx<T>>) {
        if exists|key: TxKey| self.is_ready(key) {
            let best = choose|key: TxKey| self.is_best(key);
            (self.take(best), Some(self.txs[best]))
        } else {
            (self, None)
        }
    }

    pub open spec fn take(self, key: TxKey) -> Self {
        let taken = Candidates {
            txs: self.txs.remove(key),
            last_tip: tip_of(self.txs[key], self.base_fee),
            ..self
        };
        match key {
            TxKey::Lane(lane, u64::MAX) => taken.skip(lane),
            TxKey::Lane(lane, nonce) => taken.set_nonce(lane, (nonce + 1) as u64),
            TxKey::Expiring(_) => taken,
        }
    }

    pub open spec fn set_nonce(self, lane: NonceId, nonce: u64) -> Self {
        Candidates { nonces: self.nonces.insert(lane, nonce), touched: self.touched.insert(lane), ..self }
    }

    /// Take nothing more from the lane.
    pub open spec fn skip(self, lane: NonceId) -> Self {
        Candidates { nonces: self.nonces.remove(lane), touched: self.touched.insert(lane), ..self }
    }

    /// Add a transaction that became pending, in place of the one it replaced. pool_nonce is its
    /// lane's next nonce in the pool. One that could be taken now but tips more than the last one
    /// taken came too late: the block stays in order without it.
    pub open spec fn add(self, stored: PooledTx<T>, pool_nonce: u64) -> Self {
        let known = match stored.tx.key {
            TxKey::Lane(lane, _) if !self.touched.contains(lane) => self.set_nonce(lane, pool_nonce),
            _ => self,
        };
        let added = Candidates { txs: self.txs.insert(stored.tx.key, stored), ..known };
        let tip = tip_of(stored, self.base_fee);
        let is_late = added.is_ready(stored.tx.key) && self.last_tip is Some && tip->0 > self.last_tip->0;
        if tip is None || is_late {
            Candidates { txs: self.txs.remove(stored.tx.key), ..known }
        } else {
            added
        }
    }
}

/// The values of these keys added up.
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
