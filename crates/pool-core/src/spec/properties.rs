//! What follows from the specification. Only the statements matter for a review, not the proofs.

use crate::{lemmas::*, spec::*};
use alloy_primitives::{Address, B256};
use vstd::prelude::*;

verus! {

// Limits

/// Enforcing a limit makes it hold, and breaks no other.
pub proof fn enforce_works<T>(pool: Pool<T>, limit: Limit)
    requires
        is_consistent(pool),
    ensures
        is_consistent(pool.enforce(limit).0),
        !pool.enforce(limit).0.is_over(limit),
        forall|other: Limit| !pool.is_over(other) ==> !#[trigger] pool.enforce(limit).0.is_over(other),
    decreases pool.txs.len(),
{
    if pool.is_over(limit) {
        has_victim(pool, limit);
        let victim = pool.victim(limit);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_without_consistent(pool, set![victim]);
        enforce_works(after, limit);
        assert forall|other: Limit| !pool.is_over(other) implies !#[trigger] pool.enforce(limit).0.is_over(other) by {
            lemma_evicted(pool, limit, other);
        }
    }
}

// Every operation keeps the pool valid

pub proof fn new_is_valid<T>(limits: Limits)
    ensures
        is_valid(Pool::<T>::new(limits)),
{
    let pool = Pool::<T>::new(limits);
    assert(pool.subpool(true) =~= Set::empty());
    assert(pool.subpool(false) =~= Set::empty());
    assert forall|limit: Limit| !#[trigger] pool.is_over(limit) by {
        assert(pool.counted(limit) =~= Set::empty());
    }
}

pub proof fn add_keeps_valid<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.add(tx, state_nonce).0),
{
    if pool.add(tx, state_nonce).1 is Ok {
        let admitted = pool.admit(tx, state_nonce)->Ok_0;
        let limits = limits_of(tx);
        lemma_admitted(pool, tx, state_nonce);
        assert(limits.take(limits.len() as int) =~= limits);
        lemma_enforce_all(admitted, limits, tx.key, limits.len() as int);
    }
}

pub proof fn update_keeps_valid<T>(pool: Pool<T>, changes: Seq<Change>)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.update(changes).0),
{
    lemma_all_applied(pool, changes);
    let after = with_changes(pool, changes).0;
    lemma_enforce_both(pool, after);
}

pub proof fn remove_keeps_valid<T>(pool: Pool<T>, hashes: Seq<B256>)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.remove(hashes).0),
{
    lemma_all_removed(pool, hashes);
    let after = without_hashes(pool, hashes).0;
    lemma_enforce_both(pool, after);
}

pub proof fn set_base_fee_keeps_valid<T>(pool: Pool<T>, base_fee: u64)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.set_base_fee(base_fee)),
{
    let after = pool.set_base_fee(base_fee);
    assert(after.subpool(true) =~= pool.subpool(true));
    assert(after.subpool(false) =~= pool.subpool(false));
    assert forall|limit: Limit| !#[trigger] after.is_over(limit) by {
        assert(!pool.is_over(limit));
        assert(after.counted(limit) =~= pool.counted(limit));
    }
}

/// A lane can't outgrow the limit of its account, which all its transactions name.
pub proof fn lanes_are_limited<T>(pool: Pool<T>, lane: NonceId, account: Address)
    requires
        is_valid(pool),
        forall|nonce: u64| #[trigger] pool.txs.contains_key(TxKey::Lane(lane, nonce)) ==> names(
            pool.txs[TxKey::Lane(lane, nonce)].tx,
            account,
        ),
    ensures
        pool.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(l, _) && l == lane).len()
            <= pool.limits.max_txs_per_authority,
{
    let txs = pool.txs.dom().filter(|key: TxKey| key matches TxKey::Lane(l, _) && l == lane);
    assert forall|key: TxKey| #[trigger] txs.contains(key) implies pool.named_by(account).contains(key) by {
        assert(pool.txs.contains_key(TxKey::Lane(lane, key->Lane_1)));
    }
    vstd::set_lib::lemma_len_subset(txs, pool.named_by(account));
    assert(!pool.is_over(Limit::Authority(account)));
}

// What gets in

/// A replacement that raises both fees enough, isn't larger and counts against no other account is
/// accepted, however full the pool is, and evicts nothing.
pub proof fn replacement_is_accepted<T>(pool: Pool<T>, tx: Tx<T>, lane: NonceId, nonce: u64)
    requires
        is_valid(pool),
        tx.key == TxKey::Lane(lane, nonce),
        pool.txs.contains_key(tx.key),
        pool.next_id < usize::MAX,
        !pool.has_hash(tx.hash),
        ({
            let replaced = pool.txs[tx.key].tx;
            &&& !pool.is_underpriced(tx, replaced)
            &&& tx.size <= replaced.size
            &&& forall|account: Address| #[trigger] names(tx, account) ==> names(replaced, account)
        }),
    ensures
        ({
            let (after, result) = pool.add(tx, pool.nonces[lane]);
            &&& after == pool.with(tx)
            &&& result matches Ok(added) && added.evicted.len() == 0
        }),
{
    let after = pool.with(tx);
    let admitted = pool.admit(tx, pool.nonces[lane])->Ok_0;
    lemma_none_outdated(pool, after, lane, pool.nonces[lane]);
    assert(after.nonces.insert(lane, pool.nonces[lane]) =~= after.nonces);
    assert(admitted == after);
    lemma_smaller(pool, after, tx.key);
    let limits = limits_of(tx);
    lemma_none_over(after, limits, tx.key);
}

/// A transaction is only rejected for a limit if, at some point of the eviction, it is the one to
/// evict for that limit.
pub proof fn full_means_victim<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64, limit: Limit)
    requires
        is_valid(pool),
        pool.add(tx, state_nonce).1 == Err::<AddedView<T>, _>(Reject::Full(limit)),
    ensures
        exists|during: Pool<T>| during.txs.submap_of(pool.admit(tx, state_nonce)->Ok_0.txs) && during.is_over(limit)
            && #[trigger] during.victim(limit) == tx.key,
{
    let admitted = pool.admit(tx, state_nonce)->Ok_0;
    let limits = limits_of(tx);
    assert(limits.take(limits.len() as int) =~= limits);
    lemma_rejected(admitted, limits, tx.key, limits.len() as int, limit);
}

// Eviction

/// Of any transactions of the pool, exactly one is the lowest ranked, so lowest is no choice.
pub proof fn has_one_lowest<T>(pool: Pool<T>, keys: Set<TxKey>)
    requires
        is_consistent(pool),
        keys.subset_of(pool.txs.dom()),
        keys.len() > 0,
    ensures
        exists|key: TxKey| pool.is_lowest(key, keys),
        forall|a: TxKey, b: TxKey| #[trigger] pool.is_lowest(a, keys) && #[trigger] pool.is_lowest(b, keys) ==> a == b,
{
    let lowest = lemma_lowest(pool, keys);
    assert(pool.is_lowest(lowest, keys));
}

/// There is always one to evict for a limit that the pool is over.
pub proof fn something_is_evictable<T>(pool: Pool<T>, limit: Limit)
    requires
        is_consistent(pool),
        pool.is_over(limit),
    ensures
        pool.evictable(limit).len() > 0,
        pool.evictable(limit).subset_of(pool.txs.dom()),
{
    has_victim(pool, limit);
}

/// A lane with pending transactions has exactly one last one.
pub proof fn has_one_last_pending<T>(pool: Pool<T>, lane: NonceId, nonce: u64)
    requires
        pool.subpool(true).contains(TxKey::Lane(lane, nonce)),
    ensures
        exists|last: u64| is_last(lane, last, pool.subpool(true)),
        forall|a: u64, b: u64| #[trigger] is_last(lane, a, pool.subpool(true)) && #[trigger] is_last(lane, b, pool.subpool(true))
            ==> a == b,
{
    let last = lemma_last(pool.subpool(true), lane, nonce);
}

/// Evicting a pending transaction never leaves another one queued, or the other way around.
pub proof fn eviction_strands_nothing<T>(pool: Pool<T>, limit: Limit, key: TxKey)
    requires
        is_consistent(pool),
        pool.is_over(limit),
        pool.txs.contains_key(key),
        key != pool.victim(limit),
    ensures
        pool.without(set![pool.victim(limit)]).is_pending(key) == pool.is_pending(key),
{
    has_victim(pool, limit);
    lemma_strands_nothing(pool, pool.victim(limit), key);
}

// Building a block

/// If any transaction is ready, exactly one is the best, so next's choice is no choice.
pub proof fn has_one_best<T>(candidates: Candidates<T>, ready: TxKey)
    requires
        candidates.is_ready(ready),
        forall|a: TxKey, b: TxKey| #[trigger] candidates.txs.contains_key(a) && #[trigger] candidates.txs.contains_key(b) && a != b
            ==> candidates.txs[a].id != candidates.txs[b].id,
    ensures
        exists|key: TxKey| candidates.is_best(key),
        forall|a: TxKey, b: TxKey| #[trigger] candidates.is_best(a) && #[trigger] candidates.is_best(b) ==> a == b,
{
    let keys = candidates.txs.dom().filter(|key: TxKey| candidates.is_ready(key));
    assert(keys.contains(ready));
    let best = lemma_highest(candidates, keys);
    assert(candidates.is_best(best)) by {
        assert forall|other: TxKey| #[trigger] candidates.is_ready(other) && other != best implies ranks_below(
            candidates.txs[other],
            candidates.txs[best],
            candidates.base_fee,
        ) by {
            assert(keys.contains(other));
        }
    }
}

/// After a transaction of a lane, only the one with the next nonce can be taken from it.
pub proof fn take_follows_nonces<T>(
    candidates: Candidates<T>,
    lane: NonceId,
    nonce: u64,
    next: u64,
)
    requires
        candidates.is_ready(TxKey::Lane(lane, nonce)),
        candidates.take(TxKey::Lane(lane, nonce)).is_ready(TxKey::Lane(lane, next)),
    ensures
        next == nonce + 1,
{
}

/// Adding a transaction never changes the next nonce of a lane that was taken from or skipped.
pub proof fn add_keeps_nonces<T>(
    candidates: Candidates<T>,
    stored: PooledTx<T>,
    pool_nonce: u64,
    lane: NonceId,
)
    requires
        candidates.touched.contains(lane),
    ensures
        candidates.add(stored, pool_nonce).touched.contains(lane),
        candidates.add(stored, pool_nonce).nonces.contains_key(lane) == candidates.nonces.contains_key(lane),
        candidates.add(stored, pool_nonce).nonces[lane] == candidates.nonces[lane],
{
}

} // verus!
