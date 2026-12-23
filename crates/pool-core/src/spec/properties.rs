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
        is_consistent(pool.enforce(limit)),
        !pool.enforce(limit).is_over(limit),
        forall|other: Limit| !pool.is_over(other) ==> !#[trigger] pool.enforce(limit).is_over(other),
    decreases pool.txs.len(),
{
    if pool.is_over(limit) {
        has_victim(pool, limit);
        let victim = pool.victim(limit);
        let after = pool.without(set![victim]);
        assert(after.txs =~= pool.txs.remove(victim));
        lemma_without_consistent(pool, set![victim]);
        enforce_works(after, limit);
        assert forall|other: Limit| !pool.is_over(other) implies !#[trigger] pool.enforce(limit).is_over(other) by {
            lemma_evicted(pool, limit, other);
        }
    }
}

// Every operation keeps the pool valid

pub proof fn empty_is_valid<T>(limits: Limits)
    ensures
        is_valid(Pool::<T>::empty(limits)),
{
    let pool = Pool::<T>::empty(limits);
    assert(pool.subpool(true) =~= Set::empty());
    assert(pool.subpool(false) =~= Set::empty());
    assert forall|limit: Limit| !#[trigger] pool.is_over(limit) by {
        assert(pool.counted(limit) =~= Set::empty());
    }
}

/// A rejected transaction leaves the pool as it was.
pub proof fn add_keeps_valid<T>(pool: Pool<T>, tx: Tx<T>, state_nonce: u64)
    requires
        is_valid(pool),
    ensures
        pool.add(tx, state_nonce) matches Ok(after) ==> is_valid(after),
{
    if pool.add(tx, state_nonce) is Ok {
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
        is_valid(pool.update(changes)),
{
    lemma_all_applied(pool, changes);
    let after = pool.apply_all(changes);
    lemma_enforce_both(pool, after);
}

pub proof fn remove_keeps_valid<T>(pool: Pool<T>, hashes: Set<B256>)
    requires
        is_valid(pool),
    ensures
        is_valid(pool.remove(hashes)),
{
    let keys = pool.keys_of_hashes(hashes);
    lemma_without_consistent(pool, keys);
    let after = pool.without(keys);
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
        pool.nonces[lane] <= nonce,
        pool.next_id < usize::MAX,
        !pool.has_hash(tx.hash),
        ({
            let replaced = pool.txs[tx.key].tx;
            &&& !pool.is_underpriced(tx, replaced)
            &&& tx.size <= replaced.size
            &&& forall|account: Address| #[trigger] names(tx, account) ==> names(replaced, account)
        }),
    ensures
        pool.add(tx, pool.nonces[lane]) == Ok::<_, Reject>(pool.with(tx)),
{
    let after = pool.with(tx);
    let admitted = pool.admit(tx, pool.nonces[lane])->Ok_0;
    assert(admitted.nonces =~= pool.nonces) by {
        assert(pool.nonces.contains_key(lane));
    }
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
        pool.add(tx, state_nonce) == Err::<Pool<T>, _>(Reject::Full(limit)),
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

/// There is exactly one lowest ranked transaction to evict, so victim's choice is no choice.
pub proof fn has_one_lowest<T>(pool: Pool<T>, limit: Limit)
    requires
        is_consistent(pool),
        pool.is_over(limit),
    ensures
        exists|key: TxKey| pool.is_lowest(key, pool.evictable(limit)),
        forall|a: TxKey, b: TxKey| #[trigger] pool.is_lowest(a, pool.evictable(limit)) && #[trigger] pool.is_lowest(
            b,
            pool.evictable(limit),
        ) ==> a == b,
{
    has_victim(pool, limit);
    let from = pool.evictable(limit);
    let lowest = lemma_lowest(pool, from);
    assert(pool.is_lowest(lowest, from));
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
