//! The rules applied to small pools. Verus checks the results. The proofs only help it along.

use crate::spec::*;
use alloy_primitives::{Address, B256};
use vstd::prelude::*;

verus! {

/// A pool at base fee 10 with these transactions of a lane, whose next nonce is 5.
spec fn lane_pool(lane: NonceId, txs: Map<TxKey, PooledTx<()>>, limits: Limits) -> Pool<()> {
    Pool { txs, nonces: map![lane => 5u64], base_fee: 10, next_id: 100, limits }
}

/// Pays up to max_fee per gas, and max_priority_fee of that to the block builder.
spec fn stored(key: TxKey, id: u64, max_fee: u128, max_priority_fee: u128) -> PooledTx<()> {
    PooledTx {
        tx: Tx { key, hash: arbitrary(), size: 1, max_fee, max_priority_fee, authorities: [None, None, None, None], payload: () },
        id,
    }
}

/// With nonces 5 and 7, only 5 is pending. Adding 6 makes 7 pending too.
proof fn gaps(lane: NonceId, limits: Limits, five: PooledTx<()>, six: Tx<()>, seven: PooledTx<()>)
    requires
        six.key == TxKey::Lane(lane, 6),
    ensures
        ({
            let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 7) => seven], limits);
            &&& pool.is_pending(TxKey::Lane(lane, 5))
            &&& !pool.is_pending(TxKey::Lane(lane, 7))
            &&& pool.with(six).is_pending(TxKey::Lane(lane, 7))
        }),
{
    let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 7) => seven], limits);
    assert(!pool.txs.contains_key(TxKey::Lane(lane, 6)));
}

/// When nonce 5 executes, 6 stays pending. When a reorg brings 5 back as the next nonce, 6 is queued.
proof fn blocks_and_reorgs(lane: NonceId, limits: Limits, five: PooledTx<()>, six: PooledTx<()>)
    ensures
        ({
            let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 6) => six], limits);
            let executed = pool.apply(Change::Nonce(lane, 6)).0;
            let reverted = executed.apply(Change::Nonce(lane, 5)).0;
            &&& executed.txs.dom() == set![TxKey::Lane(lane, 6)]
            &&& executed.is_pending(TxKey::Lane(lane, 6))
            &&& reverted.txs.dom() == set![TxKey::Lane(lane, 6)]
            &&& !reverted.is_pending(TxKey::Lane(lane, 6))
        }),
{
    let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 6) => six], limits);
    let executed = pool.apply(Change::Nonce(lane, 6)).0;
    let reverted = executed.apply(Change::Nonce(lane, 5)).0;
    assert(executed.txs.dom() =~= set![TxKey::Lane(lane, 6)]);
    assert(executed.txs.contains_key(TxKey::Lane(lane, 6)));
    assert(executed.nonces.contains_key(lane));
    assert(reverted.txs.dom() =~= set![TxKey::Lane(lane, 6)]);
    assert(reverted.txs.contains_key(TxKey::Lane(lane, 6)));
    assert(!reverted.txs.contains_key(TxKey::Lane(lane, 5)));
}

/// Nonce 6 waits for 5. Once a block has executed both, 7 can arrive before the pool is updated for
/// that block. It brings the lane's new nonce, so 6 leaves as it would in the update.
proof fn ahead_of_the_update(lane: NonceId, limits: Limits, six: PooledTx<()>, seven: Tx<()>)
    requires
        seven.key == TxKey::Lane(lane, 7),
        seven.hash != six.tx.hash,
    ensures
        ({
            let pool = lane_pool(lane, map![TxKey::Lane(lane, 6) => six], limits);
            let admitted = pool.admit(seven, 7)->Ok_0;
            &&& pool.admit(seven, 7) is Ok
            &&& admitted.txs.dom() == set![TxKey::Lane(lane, 7)]
            &&& admitted.is_pending(TxKey::Lane(lane, 7))
        }),
{
    let pool = lane_pool(lane, map![TxKey::Lane(lane, 6) => six], limits);
    let admitted = pool.admit(seven, 7)->Ok_0;
    assert(!pool.has_hash(seven.hash));
    assert(admitted.txs.dom() =~= set![TxKey::Lane(lane, 7)]);
    assert(admitted.txs.contains_key(TxKey::Lane(lane, 7)));
    assert(admitted.nonces.contains_key(lane));
}

/// At base fee 10, what counts is the tip that is left, then who came first.
proof fn ranking(a: TxKey, b: TxKey)
    ensures
        stored(a, 0, 30, 5).tx.tip(10) == Some(5u64),
        stored(a, 0, 12, 5).tx.tip(10) == Some(2u64),
        stored(a, 0, 9, 5).tx.tip(10) == None::<u64>,
        // a higher tip wins, whatever the maximum fee is
        stored(a, 0, 100, 4).ranks_below(stored(b, 1, 20, 5), 10),
        // of the same tip, the later one is evicted first
        stored(a, 1, 100, 5).ranks_below(stored(b, 0, 20, 5), 10),
        // one that can't pay the base fee ranks below one that tips nothing
        stored(a, 0, 9, 9).ranks_below(stored(b, 1, 10, 0), 10),
{
}

/// If nonce 5 has the lowest tip, 6 is evicted: without 5 it couldn't execute.
proof fn eviction_from_the_end(lane: NonceId, limits: Limits)
    requires
        limits.pending.max_txs == 1,
    ensures
        ({
            let five = stored(TxKey::Lane(lane, 5), 0, 100, 1);
            let six = stored(TxKey::Lane(lane, 6), 1, 100, 50);
            let pool = lane_pool(lane, map![five.tx.key => five, six.tx.key => six], limits);
            pool.is_over(Limit::Pending) && pool.victim(Limit::Pending) == six.tx.key
        }),
{
    let five = stored(TxKey::Lane(lane, 5), 0, 100, 1);
    let six = stored(TxKey::Lane(lane, 6), 1, 100, 50);
    let pool = lane_pool(lane, map![five.tx.key => five, six.tx.key => six], limits);
    let both = set![five.tx.key, six.tx.key];
    assert(pool.subpool(true) =~= both);
    assert(pool.subpool(false) =~= Set::empty());
    assert(both.len() == 2);
    assert(pool.counted(Limit::Pending).intersect(pool.subpool(false)) =~= Set::empty());
    assert(pool.evictable(Limit::Pending) == both);
    assert(five.ranks_below(six, 10));
    assert(!six.ranks_below(five, 10));
    let lowest = choose|key: TxKey| pool.is_lowest(key, both);
    assert(pool.is_lowest(five.tx.key, both));
    assert(both.contains(lowest) && both.contains(six.tx.key) && both.contains(five.tx.key));
    assert(lowest == five.tx.key);
    let last = choose|last: u64| pool.is_last_pending(lane, last);
    assert(pool.is_last_pending(lane, 6));
    assert(both.contains(TxKey::Lane(lane, last)));
    assert(both.contains(TxKey::Lane(lane, 6)));
    assert(last == 6);
}

/// Over an account's limit, a queued transaction goes before a pending one that tips less.
proof fn queued_first(lane: NonceId, limits: Limits, account: Address, five: PooledTx<()>, seven: PooledTx<()>)
    requires
        limits.max_txs_per_authority == 1,
        five.tx.names(account),
        seven.tx.names(account),
        five.ranks_below(seven, 10),
    ensures
        ({
            let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 7) => seven], limits);
            let limit = Limit::Authority(account);
            pool.is_over(limit) && pool.victim(limit) == TxKey::Lane(lane, 7)
        }),
{
    let pool = lane_pool(lane, map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 7) => seven], limits);
    let limit = Limit::Authority(account);
    gaps(lane, limits, five, Tx { key: TxKey::Lane(lane, 6), ..five.tx }, seven);
    let both = set![TxKey::Lane(lane, 5), TxKey::Lane(lane, 7)];
    assert(pool.named_by(account) =~= both);
    assert(both.len() == 2);
    let queued = set![TxKey::Lane(lane, 7)];
    assert(pool.counted(limit).intersect(pool.subpool(false)) =~= queued);
    assert(queued.len() == 1);
    assert(pool.is_lowest(TxKey::Lane(lane, 7), queued));
    let lowest = choose|key: TxKey| pool.is_lowest(key, queued);
    assert(queued.contains(lowest));
}

/// The builder can take 6 once it took 5, but not after it skipped the lane.
proof fn building(lane: NonceId, five: PooledTx<()>, six: PooledTx<()>)
    ensures
        ({
            let start = Candidates {
                txs: map![TxKey::Lane(lane, 5) => five, TxKey::Lane(lane, 6) => six],
                nonces: map![lane => 5u64],
                touched: Set::empty(),
                base_fee: 10,
                last_tip: None,
            };
            &&& start.is_ready(TxKey::Lane(lane, 5)) && !start.is_ready(TxKey::Lane(lane, 6))
            &&& start.take(TxKey::Lane(lane, 5)).is_ready(TxKey::Lane(lane, 6))
            &&& !start.skip(lane).is_ready(TxKey::Lane(lane, 5))
        }),
{
}

} // verus!
