//! What the pool is and what each operation does to it.
//!
//! [Pool] is the whole state: the transactions, each lane's nonce, the base fee and the limits.
//! Whether a transaction is pending, how it ranks and how full the pool is are not stored but
//! defined from that state, so they cannot disagree with it.
//!
//! Each section only uses what is above it: the state, which transactions are pending, how they rank,
//! lookups, the limits, then the operations and what a block builder gets.
//!
//! An operation gives the pool after it and what it returns. One that only reads gives just the
//! latter, one that returns nothing just the pool.
//!
//! Of a transaction, the rules only see what a [Tx] has. The real one implements [PoolTx].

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

/// What the pool sees of a transaction.
pub ghost struct Tx {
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
}

/// A transaction that the pool can hold. It has to give the same each time, for as long as the pool
/// has it.
pub trait PoolTx: Sized {
    /// What the rules see of it, written tx@.
    spec fn view(&self) -> Tx;

    fn key(&self) -> (key: TxKey)
        ensures
            key == self@.key,
    ;

    fn hash(&self) -> (hash: B256)
        ensures
            hash == self@.hash,
    ;

    fn size(&self) -> (size: u64)
        ensures
            size == self@.size,
    ;

    fn max_fee(&self) -> (max_fee: u128)
        ensures
            max_fee == self@.max_fee,
    ;

    fn max_priority_fee(&self) -> (max_priority_fee: u128)
        ensures
            max_priority_fee == self@.max_priority_fee,
    ;

    fn authorities(&self) -> (authorities: &[Option<Address>; 4])
        ensures
            *authorities == self@.authorities,
    ;

    /// Another handle to the same transaction.
    fn share(&self) -> (shared: Self)
        ensures
            shared == *self,
    ;

    /// Starts loading it into the CPU cache, for when it is read soon. Changes nothing else.
    fn prefetch(&self);
}

/// A transaction in the pool.
pub ghost struct PooledTx {
    pub tx: Tx,
    /// Counts up with each submission.
    pub id: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct SubPoolLimit {
    pub max_txs: usize,
    pub max_size: usize,
}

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

pub ghost struct Pool {
    pub txs: Map<TxKey, PooledTx>,
    /// The next nonce to execute, for each lane that has transactions.
    pub nonces: Map<NonceId, u64>,
    pub base_fee: u64,
    pub next_id: u64,
    pub limits: Limits,
}

// Pending and queued

impl Pool {
    /// The pool has it, and no nonce is missing between the lane's next one and this transaction.
    pub open spec fn is_pending(self, key: TxKey) -> bool {
        self.txs.contains_key(key) && match key {
            TxKey::Lane(lane, nonce) => forall|n: u64|
                self.nonces[lane] <= n <= nonce ==> #[trigger] self.txs.contains_key(TxKey::Lane(lane, n)),
            TxKey::Expiring(_) => true,
        }
    }

    /// It is queued here, and pending in the pool after.
    pub open spec fn is_promoted(self, key: TxKey, after: Self) -> bool {
        self.txs.contains_key(key) && !self.is_pending(key) && after.is_pending(key)
    }

    /// The pending transactions, or the queued ones.
    pub open spec fn subpool(self, pending: bool) -> Set<TxKey> {
        self.txs.dom().filter(|key: TxKey| self.is_pending(key) == pending)
    }
}

// Ranking

impl Tx {
    /// The tip per gas a block at this base fee collects, or None if the transaction can't pay it.
    /// More than u64::MAX counts as that.
    pub open spec fn tip(self, base_fee: u64) -> Option<u64> {
        if self.max_fee < base_fee {
            None
        } else {
            let left = self.max_fee - base_fee;
            let tip = if left < self.max_priority_fee { left } else { self.max_priority_fee as int };
            Some(if tip > u64::MAX { u64::MAX } else { tip as u64 })
        }
    }
}

impl PooledTx {
    /// It is evicted before the other one: it tips less, or the same and was submitted later.
    pub open spec fn ranks_below(self, other: PooledTx, base_fee: u64) -> bool {
        let tip = self.tx.tip(base_fee);
        let other_tip = other.tx.tip(base_fee);
        if tip == other_tip {
            self.id > other.id
        } else {
            tip is None || other_tip is Some && tip->0 < other_tip->0
        }
    }
}

impl Pool {
    pub open spec fn is_lowest(self, key: TxKey, keys: Set<TxKey>) -> bool {
        &&& keys.contains(key)
        &&& forall|other: TxKey| #[trigger] keys.contains(other) && other != key
            ==> self.txs[key].ranks_below(self.txs[other], self.base_fee)
    }

    /// The lowest ranked of these transactions. Ranks are never equal, see has_one_lowest.
    pub open spec fn lowest(self, keys: Set<TxKey>) -> TxKey {
        choose|key: TxKey| self.is_lowest(key, keys)
    }
}

// Putting in and taking out

impl Pool {
    pub open spec fn with(self, tx: Tx) -> Self {
        Pool {
            txs: self.txs.insert(tx.key, PooledTx { tx, id: self.next_id }),
            next_id: (self.next_id + 1) as u64,
            ..self
        }
    }

    /// Forget the nonces of lanes that have no transactions left.
    pub open spec fn forget_empty_lanes(self) -> Self {
        Pool {
            nonces: self.nonces.filter_keys(
                |lane: NonceId| exists|nonce: u64| #[trigger] self.txs.contains_key(TxKey::Lane(lane, nonce)),
            ),
            ..self
        }
    }

    /// Take out this transaction.
    pub open spec fn without(self, key: TxKey) -> Self {
        Pool { txs: self.txs.remove(key), ..self }.forget_empty_lanes()
    }

    /// The lane continues at this nonce. Its transactions below it are outdated and leave.
    pub open spec fn with_nonce(self, lane: NonceId, next: u64) -> Self {
        Pool {
            txs: self.txs.filter_keys(|key: TxKey| !(key matches TxKey::Lane(l, nonce) && l == lane && nonce < next)),
            nonces: self.nonces.insert(lane, next),
            ..self
        }.forget_empty_lanes()
    }

    pub open spec fn txs_of(self, keys: Seq<TxKey>) -> Seq<PooledTx> {
        keys.map_values(|key: TxKey| self.txs[key])
    }

    /// The lane's transactions whose nonce satisfies the condition, in nonce order.
    pub open spec fn lane_txs(self, lane: NonceId, condition: spec_fn(u64) -> bool) -> Seq<PooledTx> {
        let nonces = self.txs.dom().filter_map(
            |key: TxKey|
                match key {
                    TxKey::Lane(l, nonce) if l == lane && condition(nonce) => Some(nonce),
                    _ => None,
                },
        );
        nonces.to_sorted_seq(|a: u64, b: u64| a <= b).map_values(|nonce: u64| self.txs[TxKey::Lane(lane, nonce)])
    }
}

// Looking up

impl Pool {
    pub open spec fn get(self, lane: NonceId, nonce: u64) -> Option<PooledTx> {
        self.txs.get(TxKey::Lane(lane, nonce))
    }

    pub open spec fn has_hash(self, hash: B256) -> bool {
        exists|key: TxKey| #[trigger] self.txs.contains_key(key) && self.txs[key].tx.hash == hash
    }

    /// No two transactions have the same hash, see is_consistent.
    pub open spec fn get_by_hash(self, hash: B256) -> Option<PooledTx> {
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
    pub open spec fn lane_from(self, lane: NonceId, nonce: u64) -> Seq<PooledTx> {
        self.lane_txs(lane, |n: u64| n >= nonce)
    }

    /// These transactions, lowest ranked first.
    pub open spec fn sorted_by_rank(self, keys: Set<TxKey>) -> Seq<PooledTx>
        decreases keys.len(),
    {
        let lowest = self.lowest(keys);
        if keys.contains(lowest) {
            seq![self.txs[lowest]] + self.sorted_by_rank(keys.remove(lowest))
        } else {
            seq![]
        }
    }

    /// The pending transactions, or the queued ones, lowest ranked first.
    pub open spec fn list(self, pending: bool) -> Seq<PooledTx> {
        self.sorted_by_rank(self.subpool(pending))
    }
}

// Limits. All are enforced the same way: evict the lowest ranked one until the limit holds.

/// What there can only be so many of.
#[derive(Clone, Copy, Debug)]
pub enum Limit {
    /// The transactions that count against this account.
    Authority(Address),
    Queued,
    Pending,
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

impl Tx {
    /// It counts against this account.
    pub open spec fn names(self, authority: Address) -> bool {
        self.authorities@.contains(Some(authority))
    }
}

/// The limits that adding the transaction can break.
pub open spec fn limits_of(tx: Tx) -> Seq<Limit> {
    let authorities = tx.authorities@.filter_map(|slot: Option<Address>| slot);
    authorities.map_values(|authority: Address| Limit::Authority(authority)).push(Limit::Queued).push(Limit::Pending)
}

impl Pool {
    pub open spec fn named_by(self, authority: Address) -> Set<TxKey> {
        self.txs.dom().filter(|key: TxKey| self.txs[key].tx.names(authority))
    }

    pub open spec fn subpool_len(self, pending: bool) -> nat {
        self.subpool(pending).len()
    }

    /// The in-memory size of its transactions in bytes.
    pub open spec fn subpool_size(self, pending: bool) -> nat {
        self.subpool(pending).fold(0, |total: nat, key: TxKey| total + self.txs[key].tx.size as nat)
    }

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
            Limit::Queued => {
                ||| self.subpool_len(false) > self.limits.queued.max_txs
                ||| self.subpool_size(false) > self.limits.queued.max_size
            },
            Limit::Pending => {
                ||| self.subpool_len(true) > self.limits.pending.max_txs
                ||| self.subpool_size(true) > self.limits.pending.max_size
            },
        }
    }

    /// Queued transactions go first. Only if none counts towards the limit, pending ones do.
    pub open spec fn evictable(self, limit: Limit) -> Set<TxKey> {
        let queued = self.counted(limit).intersect(self.subpool(false));
        if queued.len() > 0 { queued } else { self.counted(limit) }
    }

    /// It is pending, and no later one of the lane is.
    pub open spec fn is_last_pending(self, lane: NonceId, nonce: u64) -> bool {
        &&& self.subpool(true).contains(TxKey::Lane(lane, nonce))
        &&& forall|n: u64| #[trigger] self.subpool(true).contains(TxKey::Lane(lane, n)) ==> n <= nonce
    }

    /// The transaction to evict next if the limit is exceeded: the lowest ranked one. If that is
    /// pending it would strand later ones of its lane, so the last pending one of the lane goes
    /// instead, also if that doesn't count towards the limit. There is always exactly one of each,
    /// see has_one_lowest and has_one_last_pending.
    pub open spec fn victim(self, limit: Limit) -> TxKey {
        let lowest = self.lowest(self.evictable(limit));
        match lowest {
            TxKey::Lane(lane, _) if self.is_pending(lowest) => {
                let last = choose|last: u64| self.is_last_pending(lane, last);
                TxKey::Lane(lane, last)
            },
            _ => lowest,
        }
    }

    /// Evict until the limit holds, and give what was evicted, in this order.
    pub open spec fn enforce(self, limit: Limit) -> (Self, Seq<TxKey>)
        decreases self.txs.len(),
    {
        let victim = self.victim(limit);
        if self.is_over(limit) && self.txs.contains_key(victim) {
            let (after, evicted) = self.without(victim).enforce(limit);
            (after, seq![victim] + evicted)
        } else {
            (self, seq![])
        }
    }

    /// Enforce the limits that adding this transaction can break: those of its accounts, then the
    /// queued and the pending one. Fail at the first that would evict the transaction itself.
    pub open spec fn enforce_for(self, new: Tx) -> Result<(Self, Seq<TxKey>), Reject> {
        limits_of(new).fold_left(
            Ok((self, seq![])),
            |acc: Result<(Self, Seq<TxKey>), Reject>, limit: Limit|
                match acc {
                    Ok((pool, evicted)) => {
                        let (after, more) = pool.enforce(limit);
                        if after.txs.contains_key(new.key) { Ok((after, evicted + more)) } else { Err(Reject::Full(limit)) }
                    },
                    Err(reject) => Err(reject),
                },
        )
    }

    /// Enforce the limits that taking transactions out or a new nonce can break. No account gets more
    /// transactions from that, so every other limit still holds.
    pub open spec fn enforce_subpools(self) -> (Self, Seq<PooledTx>) {
        let (within, queued) = self.enforce(Limit::Queued);
        let (after, pending) = within.enforce(Limit::Pending);
        (after, self.txs_of(queued + pending))
    }
}

// What holds after every operation

pub open spec fn is_within_limits(pool: Pool) -> bool {
    forall|limit: Limit| !#[trigger] pool.is_over(limit)
}

/// Each transaction is under its own key, no two have the same id or hash, exactly the lanes with
/// transactions have a nonce, and none has a transaction below it.
pub open spec fn is_consistent(pool: Pool) -> bool {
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

/// This holds after every operation: every limit does, and the maps fit together.
pub open spec fn is_valid(pool: Pool) -> bool {
    is_consistent(pool) && is_within_limits(pool)
}

// Adding

impl Pool {
    pub open spec fn new(limits: Limits) -> Self {
        Pool { txs: Map::empty(), nonces: Map::empty(), base_fee: 0, next_id: 0, limits }
    }

    /// The fee with the price bump, rounded up. It stops growing at u128::MAX / 100.
    pub open spec fn bumped(self, fee: u128) -> int {
        let raised = fee * (100 + self.limits.price_bump);
        ((if raised > u128::MAX { u128::MAX as int } else { raised }) + 99) / 100
    }

    /// It doesn't raise both fees enough to replace the other transaction.
    pub open spec fn is_underpriced(self, tx: Tx, replaced: Tx) -> bool {
        ||| tx.max_fee < self.bumped(replaced.max_fee)
        ||| tx.max_priority_fee < self.bumped(replaced.max_priority_fee)
    }

    /// The pool with the transaction, in place of the one with its lane and nonce, whatever the
    /// limits are. state_nonce is the lane's next nonce in the state the transaction was validated
    /// against, and means nothing for an expiring nonce. That state can't be older than what the
    /// pool was last updated to, so the lane continues from it, as in an update.
    pub open spec fn admit(self, tx: Tx, state_nonce: u64) -> Result<Self, Reject> {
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
    pub open spec fn add(self, tx: Tx, state_nonce: u64) -> (Self, Result<AddedView, Reject>) {
        match self.admit(tx, state_nonce) {
            Err(reject) => (self, Err(reject)),
            Ok(admitted) => match admitted.enforce_for(tx) {
                Err(reject) => (self, Err(reject)),
                Ok((after, evicted)) => {
                    let (mined, promoted) = match tx.key {
                        TxKey::Lane(lane, nonce) => (
                            self.lane_txs(lane, |n: u64| n < state_nonce),
                            admitted.lane_txs(
                                lane,
                                |n: u64| n != nonce && self.is_promoted(TxKey::Lane(lane, n), admitted),
                            ),
                        ),
                        TxKey::Expiring(_) => (seq![], seq![]),
                    };
                    let added = AddedView {
                        stored: admitted.txs[tx.key],
                        pending: admitted.is_pending(tx.key),
                        replaced: self.txs.get(tx.key),
                        mined,
                        promoted,
                        evicted: admitted.txs_of(evicted),
                    };
                    (after, Ok(added))
                },
            },
        }
    }
}

// New blocks

/// A nonce that a block changed: that of an account or a storage slot. After a reorg it can be lower
/// than before.
#[derive(Clone, Copy, Debug)]
pub struct Change {
    pub id: NonceId,
    pub nonce: u64,
}

impl Pool {
    /// Take out what a block executed or outdated, change by change, which can queue or promote others.
    /// Then enforce the limits again.
    pub open spec fn update(self, changes: Seq<Change>) -> (Self, UpdatedView) {
        let (applied, updated) = changes.fold_left(
            (self, UpdatedView { mined: seq![], promoted: seq![], evicted: seq![] }),
            |acc: (Self, UpdatedView), change: Change|
                {
                    let (pool, updated) = acc;
                    let (after, more) = pool.apply(change);
                    let mined = updated.mined + more.mined;
                    let promoted = updated.promoted + more.promoted;
                    (after, UpdatedView { mined, promoted, ..updated })
                },
        );
        let (after, evicted) = applied.enforce_subpools();
        (after, UpdatedView { evicted, ..updated })
    }

    /// One change: the expiring nonce transaction with this slot was executed if the slot isn't zero
    /// now, and the lane has another next nonce.
    pub open spec fn apply(self, change: Change) -> (Self, UpdatedView) {
        let (rest, executed) = self.without_executed(change);
        let after = rest.with_nonce(change.id, change.nonce);
        let outdated = rest.lane_txs(change.id, |n: u64| n < change.nonce);
        let promoted = after.lane_txs(change.id, |n: u64| rest.is_promoted(TxKey::Lane(change.id, n), after));
        (after, UpdatedView { mined: executed + outdated, promoted, evicted: seq![] })
    }

    /// Take out the expiring nonce transaction that this change executed, if there is one.
    pub open spec fn without_executed(self, change: Change) -> (Self, Seq<PooledTx>) {
        match change.id {
            NonceId::Slot(slot) => {
                let key = TxKey::Expiring(slot);
                if change.nonce != 0 && self.txs.contains_key(key) {
                    (self.without(key), seq![self.txs[key]])
                } else {
                    (self, seq![])
                }
            },
            NonceId::Account(_) => (self, seq![]),
        }
    }
}

// Other changes

impl Pool {
    /// Take out the transactions with these hashes, in this order, which queues the ones after them
    /// in their lanes. A hash the pool doesn't have changes nothing. Then enforce the limits again,
    /// only now, so that nothing makes room for a transaction that is about to leave too.
    pub open spec fn remove(self, hashes: Seq<B256>) -> (Self, RemovedView) {
        let (kept, removed) = hashes.fold_left(
            (self, seq![]),
            |acc: (Self, Seq<PooledTx>), hash: B256|
                {
                    let (pool, removed) = acc;
                    match pool.get_by_hash(hash) {
                        Some(stored) => (pool.without(stored.tx.key), removed.push(stored)),
                        None => (pool, removed),
                    }
                },
        );
        let (after, evicted) = kept.enforce_subpools();
        (after, RemovedView { removed, evicted })
    }

    pub open spec fn set_base_fee(self, base_fee: u64) -> Self {
        Pool { base_fee, ..self }
    }
}

// Building a block

/// What a block builder can still take. It starts as the pool's pending transactions, and what
/// becomes pending later can be added.
pub ghost struct Candidates {
    pub txs: Map<TxKey, PooledTx>,
    /// The next nonce to take, for each lane that isn't skipped.
    pub nonces: Map<NonceId, u64>,
    /// The lanes that were taken from, skipped or added to. They keep their nonce here, whatever
    /// it is in the pool by then: what is added later can't make the builder repeat or skip one.
    pub touched: Set<NonceId>,
    pub base_fee: u64,
    /// The tip of the transaction taken last.
    pub last_tip: Option<u64>,
}

impl Pool {
    /// The pending transactions that pay this base fee.
    pub open spec fn best(self, base_fee: u64) -> Candidates {
        Candidates {
            txs: self.txs.filter_keys(
                |key: TxKey| self.is_pending(key) && self.txs[key].tx.tip(base_fee) is Some,
            ),
            nonces: self.nonces,
            touched: Set::empty(),
            base_fee,
            last_tip: None,
        }
    }
}

impl Candidates {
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
            ==> self.txs[other].ranks_below(self.txs[key], self.base_fee)
    }

    pub open spec fn set_nonce(self, lane: NonceId, nonce: u64) -> Self {
        Candidates { nonces: self.nonces.insert(lane, nonce), touched: self.touched.insert(lane), ..self }
    }

    /// Take nothing more from the lane.
    pub open spec fn skip(self, lane: NonceId) -> Self {
        Candidates { nonces: self.nonces.remove(lane), touched: self.touched.insert(lane), ..self }
    }

    pub open spec fn take(self, key: TxKey) -> Self {
        let taken = Candidates {
            txs: self.txs.remove(key),
            last_tip: self.txs[key].tx.tip(self.base_fee),
            ..self
        };
        match key {
            TxKey::Lane(lane, u64::MAX) => taken.skip(lane),
            TxKey::Lane(lane, nonce) => taken.set_nonce(lane, (nonce + 1) as u64),
            TxKey::Expiring(_) => taken,
        }
    }

    /// Take the best one, if any is ready. There is only one best, see has_one_best.
    pub open spec fn next(self) -> (Self, Option<PooledTx>) {
        if exists|key: TxKey| self.is_ready(key) {
            let best = choose|key: TxKey| self.is_best(key);
            (self.take(best), Some(self.txs[best]))
        } else {
            (self, None)
        }
    }

    /// Add a transaction that became pending, in place of the one it replaced. pool_nonce is its
    /// lane's next nonce in the pool. One that could be taken now but tips more than the last one
    /// taken came too late: the block stays in order without it.
    pub open spec fn add(self, stored: PooledTx, pool_nonce: u64) -> Self {
        let known = match stored.tx.key {
            TxKey::Lane(lane, _) if !self.touched.contains(lane) => self.set_nonce(lane, pool_nonce),
            _ => self,
        };
        let added = Candidates { txs: self.txs.insert(stored.tx.key, stored), ..known };
        let tip = stored.tx.tip(self.base_fee);
        let is_late = added.is_ready(stored.tx.key) && self.last_tip is Some && tip->0 > self.last_tip->0;
        if tip is None || is_late {
            Candidates { txs: self.txs.remove(stored.tx.key), ..known }
        } else {
            added
        }
    }
}

} // verus!
