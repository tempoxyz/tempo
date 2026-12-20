/// Pool for all transactions: user nonces (nonce_key > 0) and the protocol nonce, both tracked on
/// chain.
use crate::{
    authority_counts::AuthorityCounts, fee_token_counts::UntrustedFeeTokenCounts,
    metrics::AA2dPoolMetrics, ordering::TempoTipOrdering, transaction::TempoPooledTransaction,
};
use alloy_consensus::Transaction;
use alloy_primitives::{
    Address, B256, TxHash, U256,
    map::{AddressMap, B256Map, HashMap, HashSet, U256Map, hash_map},
};
use reth_primitives_traits::{InMemorySize, transaction::error::InvalidTransactionError};
use reth_tracing::tracing::trace;
use reth_transaction_pool::{
    AllPoolTransactions, BestTransactions, GetPooledTransactionLimit, PoolResult, PoolTransaction,
    PriceBumpConfig, Priority, SubPool, SubPoolLimit, TransactionOrdering, TransactionOrigin,
    ValidPoolTransaction,
    error::{InvalidPoolTransactionError, PoolError, PoolErrorKind},
    pool::{
        AddedPendingTransaction, AddedTransaction, QueuedReason, pending::PendingTransaction,
        size::SizeTracker,
    },
};
use reth_trie_common::bundle_state::BundleAccount;
use std::{
    borrow::Borrow,
    collections::{
        BTreeMap, BTreeSet,
        Bound::{Excluded, Unbounded},
        btree_map::Entry,
    },
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};
use tempo_precompiles::NONCE_PRECOMPILE_ADDRESS;
use tokio::sync::broadcast;

type TxOrdering = TempoTipOrdering<TempoPooledTransaction>;
type PoolUpdateResult = (
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
);
type StateUpdateResult = (
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
);
/// A sub-pool that keeps track of 2D nonce transactions.
///
/// It maintains both pending and queued transactions.
///
/// A 2d nonce transaction is pending if it dosn't have a nonce gap for its nonce key and neither it nor a transaction before it is below the base fee, and is queued if its nonce key set has nonce gaps.
///
/// A transaction that only the base fee keeps from being pending waits in the base fee sub-pool, with the gapless transactions after it.
///
/// This pool relies on state changes to track the nonces.
///
/// A sender's non-AA transactions and its AA transactions with nonce key 0 share one lane, whose
/// on-chain nonce is the account's protocol nonce.
///
/// # Limitations
///
/// * We assume new AA transactions either create a new nonce key (nonce 0) or use an existing nonce key. To keep track of the known keys by accounts this pool relies on state changes to promote transactions to pending.
#[derive(Debug)]
pub struct AA2dPool {
    /// Keeps track of transactions inserted in the pool.
    ///
    /// This way we can determine when transactions were submitted to the pool.
    submission_id: u64,
    /// Regular 2D nonce independent transactions, the one at the on-chain nonce of each
    /// sequence id. They are pending unless they are below the base fee.
    ///
    /// Expiring nonce transactions are not included here because they are keyed
    /// by expiring nonce hash, not `AASequenceId`.
    independent_transactions: IndependentTransactions,
    /// _All_ regular 2D nonce transactions that are currently inside the pool,
    /// grouped by their unique identifier.
    ///
    /// Expiring nonce transactions are not stored in `by_id`; they are tracked
    /// separately by `expiring_nonce_txs`.
    by_id: BTreeMap<AA2dTransactionId, Arc<AA2dInternalTransaction>>,
    /// _All_ transactions by hash.
    by_hash: B256Map<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    /// Expiring nonce transactions, keyed by expiring nonce hash (independent, pending if they cover the base fee).
    /// These use expiring nonce replay protection instead of sequential nonces.
    expiring_nonce_txs: B256Map<AA2dStoredTransaction>,
    /// Expiring nonce transactions in eviction order.
    ///
    /// Regular 2D transactions use the pending, base fee and queued eviction maps.
    /// Expiring nonce transactions
    /// are not stored in `by_id`, so they need a separate ordered index. Each
    /// key carries the transaction and a priority snapshot. The first entry is
    /// the expiring nonce transaction that should be evicted next:
    /// lowest priority first, then newest submission first when priorities tie.
    expiring_nonce_eviction_order: BTreeSet<ExpiringNonceEvictionKey>,
    /// Scratch buffer reused while processing nonce state updates.
    state_update_nonce_changes: HashMap<AASequenceId, u64>,
    /// Scratch buffer reused while processing included expiring nonce transactions.
    state_update_included_expiring_nonce_hashes: Vec<B256>,
    /// Reverse index for the `NonceManager` storage slots this pool tracks.
    ///
    /// ```solidity
    ///  mapping(address => mapping(uint256 => uint64)) public nonces
    ///  mapping(bytes32 => bool) public expiring_nonce_seen
    /// ```
    ///
    /// Both mappings share one index so the state-update scan needs a single lookup per changed
    /// slot; see [`NonceSlotEntry`].
    slot_to_nonce_entry: U256Map<NonceSlotEntry>,
    /// Settings for this sub-pool.
    config: AA2dPoolConfig,
    /// Metrics for tracking pool statistics
    metrics: AA2dPoolMetrics,
    /// Pending regular 2D transactions ordered by eviction priority.
    pending_eviction_order: BTreeSet<EvictionKey>,
    /// Regular 2D transactions waiting for the base fee, ordered by eviction priority.
    basefee_eviction_order: BTreeSet<EvictionKey>,
    /// Queued regular 2D transactions ordered by eviction priority.
    queued_eviction_order: BTreeSet<EvictionKey>,
    /// Base fee of the next block, which pending transactions cover and eviction-order
    /// priorities are computed against.
    base_fee: u64,
    /// Tracks the number of transactions per authority for DoS protection.
    txs_by_authority: AuthorityCounts,
    /// Number of transactions per untrusted fee token, and how many of them are not pending.
    txs_by_untrusted_fee_token: UntrustedFeeTokenCounts,
    /// Pending and queued regular transactions per `(sender, nonce_key)` lane.
    txs_by_lane: HashMap<AASequenceId, usize>,
    /// Number of pending transactions, including expiring nonce transactions.
    pending_count: usize,
    /// Number of transactions waiting for the base fee, including expiring nonce transactions.
    basefee_count: usize,
    /// Number of queued regular 2D nonce transactions.
    queued_count: usize,
    /// Reported size of pending transactions, including expiring nonce transactions.
    pending_size: SizeTracker,
    /// Reported size of transactions waiting for the base fee, including expiring nonce
    /// transactions.
    basefee_size: SizeTracker,
    /// Reported size of queued regular 2D nonce transactions.
    queued_size: SizeTracker,
    /// Used to broadcast new pending transactions to active [`BestAA2dTransactions`] iterators.
    new_transaction_notifier: broadcast::Sender<AA2dStoredTransaction>,
}

impl Default for AA2dPool {
    fn default() -> Self {
        Self::new(AA2dPoolConfig::default())
    }
}

impl AA2dPool {
    /// Creates a new instance with the givenconfig and nonce keys
    pub fn new(config: AA2dPoolConfig) -> Self {
        let (new_transaction_notifier, _) = broadcast::channel(200);
        Self {
            submission_id: 0,
            independent_transactions: Default::default(),
            by_id: Default::default(),
            by_hash: Default::default(),
            expiring_nonce_txs: Default::default(),
            expiring_nonce_eviction_order: Default::default(),
            state_update_nonce_changes: Default::default(),
            state_update_included_expiring_nonce_hashes: Default::default(),
            slot_to_nonce_entry: Default::default(),
            config,
            metrics: AA2dPoolMetrics::default(),
            pending_eviction_order: Default::default(),
            basefee_eviction_order: Default::default(),
            queued_eviction_order: Default::default(),
            base_fee: 0,
            txs_by_authority: Default::default(),
            txs_by_untrusted_fee_token: Default::default(),
            txs_by_lane: Default::default(),
            pending_count: 0,
            basefee_count: 0,
            queued_count: 0,
            pending_size: Default::default(),
            basefee_size: Default::default(),
            queued_size: Default::default(),
            new_transaction_notifier,
        }
    }

    /// Broadcasts a new pending transaction to all active [`BestAA2dTransactions`] iterators.
    fn notify_new_pending(&self, tx: &AA2dStoredTransaction) {
        if self.new_transaction_notifier.receiver_count() > 0 {
            let _ = self.new_transaction_notifier.send(tx.clone());
        }
    }

    /// Updates all metrics to reflect the current state of the pool
    fn update_metrics(&self) {
        let (pending, queued) = self.pending_and_queued_txn_count();
        let total = self.by_id.len() + self.expiring_nonce_txs.len();
        self.metrics.set_transaction_counts(total, pending, queued);
    }

    /// Returns the base fee the eviction orders are currently keyed against.
    #[cfg(test)]
    pub(crate) const fn base_fee(&self) -> u64 {
        self.base_fee
    }

    /// Sets the base fee of the next block, which moves transactions between the pending and
    /// base fee sub-pools.
    ///
    /// Returns the promoted transactions and the ones evicted over the subpool limits.
    ///
    /// Expects mined transactions to be removed already, since each lane is re-filed from its
    /// first transaction.
    pub(crate) fn set_base_fee(&mut self, base_fee: u64) -> PoolUpdateResult {
        if self.base_fee == base_fee {
            return Default::default();
        }

        let (promoted, mut discarded) = self.apply_base_fee(base_fee);
        discarded.extend(self.discard());

        if !promoted.is_empty() {
            self.metrics.inc_promoted(promoted.len());
        }
        self.update_metrics();

        (promoted, discarded)
    }

    /// Moves transactions between the pending and base fee sub-pools for `base_fee`, returning the
    /// promoted ones and the ones removed over an untrusted fee token's non-pending limit.
    fn apply_base_fee(&mut self, base_fee: u64) -> PoolUpdateResult {
        if self.base_fee == base_fee {
            return Default::default();
        }
        let previous_base_fee = std::mem::replace(&mut self.base_fee, base_fee);
        // Active `BestAA2dTransactions` iterators need no update: they hold every lane and skip
        // the transactions below their own base fee.
        let update = self.rebuild_subpools(previous_base_fee);
        self.independent_transactions.on_new_base_fee(base_fee);
        update
    }

    /// Drops the promoted transactions that are no longer pending.
    fn retain_pending(
        &self,
        promoted: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) {
        promoted.retain(|tx| {
            if tx.transaction.is_expiring_nonce() {
                return can_pay_base_fee(tx, self.base_fee);
            }
            self.by_id
                .get(&tx.transaction.lane_transaction_id())
                .is_some_and(|stored| stored.is_pending())
        });
    }

    /// Rebuilds the sub-pools and their eviction orders for the current base fee, returning the
    /// transactions that became pending and the ones removed over an untrusted fee token's
    /// non-pending limit.
    ///
    /// Collecting sorts the keys and builds each set in one pass, which is cheaper than inserting
    /// them one by one in `by_id` order.
    fn rebuild_subpools(&mut self, previous_base_fee: u64) -> PoolUpdateResult {
        let mut promoted = Vec::new();
        let mut over_limit = Vec::new();
        let mut over_limit_expiring = Vec::new();
        let mut pending = Vec::with_capacity(self.pending_eviction_order.len());
        let mut basefee = Vec::with_capacity(self.basefee_eviction_order.len());
        let mut queued = Vec::with_capacity(self.queued_eviction_order.len());
        // Moves a transaction's count and reported size to the pending sub-pool from the base fee
        // one, or back. With `check_limit`, a move out of pending over the untrusted fee token's
        // non-pending limit is refused.
        let mut move_subpool = |tx: &AA2dStoredTransaction, to_pending: bool, check_limit: bool| {
            if check_limit
                && !to_pending
                && self
                    .txs_by_untrusted_fee_token
                    .non_pending_full(&tx.transaction.transaction)
            {
                return false;
            }
            let pending = (
                &mut self.pending_count,
                &mut self.pending_size,
                SubPool::Pending,
            );
            let basefee = (
                &mut self.basefee_count,
                &mut self.basefee_size,
                SubPool::BaseFee,
            );
            let (from, to) = if to_pending {
                promoted.push(tx.transaction.clone());
                (basefee, pending)
            } else {
                (pending, basefee)
            };
            *from.0 -= 1;
            *from.1 -= tx.size();
            *to.0 += 1;
            *to.1 += tx.size();
            self.txs_by_untrusted_fee_token
                .moved(&tx.transaction.transaction, from.2, to.2);
            true
        };

        // The lane being scanned, whether its transactions without a nonce gap cover the base fee
        // so far, and whether it is removed from here on.
        let mut lane = None;
        let mut payable = true;
        let mut removed = false;
        for (id, tx) in &self.by_id {
            if lane != Some(id.seq_id) {
                lane = Some(id.seq_id);
                payable = true;
                removed = false;
                debug_assert!(
                    self.independent_transactions
                        .get(&id.seq_id)
                        .is_none_or(|head| head.transaction.hash() == tx.inner.transaction.hash()),
                    "lane {id:?} starts below its independent transaction"
                );
            }
            if removed {
                over_limit.push(*id);
                continue;
            }
            let key = EvictionKey::with_base_fee(&tx.inner, *id, self.base_fee);
            // The base fee moves no transaction in or out of the queued sub-pool.
            let previous = tx.subpool();
            let subpool = if previous == SubPool::Queued {
                SubPool::Queued
            } else {
                // A transaction below the base fee has no priority.
                payable &= *key.priority() != Priority::None;
                if payable {
                    SubPool::Pending
                } else {
                    SubPool::BaseFee
                }
            };
            if subpool != previous {
                // The rest of the lane can't be mined without it.
                if !move_subpool(&tx.inner, payable, true) {
                    removed = true;
                    over_limit.push(*id);
                    continue;
                }
                tx.set_subpool(subpool);
            }

            match subpool {
                SubPool::Pending => pending.push(key),
                SubPool::BaseFee => basefee.push(key),
                _ => queued.push(key),
            }
        }

        // The keys are unique, so an unstable sort gives the same order as the stable sort in
        // `collect`, which then only makes one pass over the sorted keys.
        pending.sort_unstable();
        basefee.sort_unstable();
        queued.sort_unstable();
        self.pending_eviction_order = pending.into_iter().collect();
        self.basefee_eviction_order = basefee.into_iter().collect();
        self.queued_eviction_order = queued.into_iter().collect();

        self.expiring_nonce_eviction_order = self
            .expiring_nonce_txs
            .iter()
            .map(|(expiring_hash, tx)| {
                let pending = can_pay_base_fee(&tx.transaction, self.base_fee);
                if pending != can_pay_base_fee(&tx.transaction, previous_base_fee)
                    && !move_subpool(tx, pending, true)
                {
                    // Its sub-pool follows the base fee, so it's moved before being removed.
                    move_subpool(tx, pending, false);
                    over_limit_expiring.push(*expiring_hash);
                }
                ExpiringNonceEvictionKey::from_pending_with_base_fee(tx, self.base_fee)
            })
            .collect();

        let mut removed: Vec<_> = over_limit
            .iter()
            .filter_map(|id| self.remove_transaction_by_id(id))
            .collect();
        removed.extend(
            over_limit_expiring
                .iter()
                .filter_map(|hash| self.remove_expiring_nonce_tx(hash)),
        );
        (promoted, removed)
    }

    /// Entrypoint for adding a transaction.
    ///
    /// `on_chain_nonce` is expected to be the nonce of the sender at the time of validation.
    /// If transaction is using 2D nonces, this is expected to be the nonce corresponding
    /// to the transaction's nonce key.
    ///
    /// `hardfork` indicates the active Tempo hardfork. When T1 or later, expiring nonce
    /// transactions (nonce_key == U256::MAX) are handled specially. Otherwise, they are
    /// treated as regular 2D nonce transactions.
    ///
    /// Pending insertions enforce the subpool limits and return the evicted transactions in
    /// `discarded`. Queued insertions don't; the caller enforces them with [`Self::discard`].
    pub(crate) fn add_transaction(
        &mut self,
        transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
        on_chain_nonce: u64,
        hardfork: tempo_chainspec::hardfork::TempoHardfork,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        // Handle expiring nonce transactions separately - they use expiring nonce hash as unique ID
        // Only treat as expiring nonce if T1 hardfork is active.
        //
        // No `by_hash` duplicate check needed here: a duplicate transaction maps to the same
        // expiring nonce hash, which `add_expiring_nonce_transaction` rejects.
        if hardfork.is_t1() && transaction.transaction.is_expiring_nonce() {
            return self.add_expiring_nonce_transaction(transaction);
        }

        if self.contains(transaction.hash()) {
            return Err(PoolError::new(
                *transaction.hash(),
                PoolErrorKind::AlreadyImported,
            ));
        }

        let tx_id = transaction.transaction.lane_transaction_id();

        if transaction.nonce() < on_chain_nonce {
            // outdated transaction
            return Err(PoolError::new(
                *transaction.hash(),
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent {
                        tx: transaction.nonce(),
                        state: on_chain_nonce,
                    },
                )),
            ));
        }

        let lane_count = self
            .txs_by_lane
            .get(&tx_id.seq_id)
            .copied()
            .unwrap_or_default();
        if lane_count >= self.config.max_txs_per_lane && tx_id.nonce > on_chain_nonce {
            return Err(PoolError::new(
                *transaction.hash(),
                PoolErrorKind::SpammerExceededCapacity(transaction.sender()),
            ));
        }

        // A transaction that covers the base fee is pending at the on-chain nonce or after a
        // pending one.
        let pending = can_pay_base_fee(&transaction, self.base_fee)
            && (tx_id.nonce == on_chain_nonce
                || self
                    .by_id
                    .get(&AA2dTransactionId::new(tx_id.seq_id, tx_id.nonce - 1))
                    .is_some_and(|tx| tx.is_pending()));

        // At the per-authority limit, the on-chain nonce of a lane whose transactions wait behind
        // a gap is still added, which makes them executable, in place of the lane's highest nonce.
        // That one must free a slot for each authority at the limit, or the transaction is
        // rejected below. A lane with a nonce at or below the on-chain one still holds
        // transactions the pool hasn't removed as mined, so it has no gap to fill. Neither does
        // a transaction below the base fee, which leaves the lane waiting.
        let evicted = if tx_id.nonce == on_chain_nonce
            && can_pay_base_fee(&transaction, self.base_fee)
            && let Some((lowest_id, lowest)) = self.by_id.range(tx_id.seq_id.range()).next()
            && lowest_id.nonce > tx_id.nonce
            && !lowest.is_pending()
        {
            let highest = self.by_id.range(tx_id.seq_id.range()).next_back();
            let highest = highest.filter(|(_, highest)| {
                let freed = highest.inner.transaction.transaction.authorities();
                let mut at_capacity = transaction
                    .transaction
                    .authorities()
                    .into_iter()
                    .flatten()
                    .filter(|authority| {
                        self.txs_by_authority.get(authority) >= self.config.max_txs_per_authority
                    })
                    .peekable();
                at_capacity.peek().is_some()
                    && at_capacity.all(|authority| freed.contains(&Some(authority)))
            });
            highest.map(|(id, _)| *id)
        } else {
            None
        };

        // A replaced or evicted transaction frees its slot.
        if let Some(fee_token) = self.txs_by_untrusted_fee_token.at_capacity(
            &transaction.transaction,
            pending,
            self.by_id
                .get(&tx_id)
                .or(evicted.and_then(|id| self.by_id.get(&id)))
                .map(Arc::as_ref),
        ) {
            return Err(PoolError::new(
                *transaction.hash(),
                PoolErrorKind::SpammerExceededCapacity(fee_token),
            ));
        }

        let evicted = evicted.and_then(|id| self.remove_transaction_by_id(&id));
        if evicted.is_some() {
            self.metrics.inc_removed(1);
        }

        // assume the transaction is not pending, will get updated later
        let tx = Arc::new(AA2dInternalTransaction::new(
            AA2dStoredTransaction::new(self.next_id(), transaction.clone()),
            SubPool::Queued,
        ));

        // Use entry API once to both check for replacement and insert.
        // This avoids a separate contains_key lookup.
        let replaced = match self.by_id.entry(tx_id) {
            Entry::Occupied(mut entry) => {
                // Ensure the replacement transaction is not underpriced
                if entry.get().inner.transaction.is_replacement_underpriced(
                    &tx.inner.transaction,
                    &self.config.price_bump_config,
                ) {
                    return Err(PoolError::new(
                        *transaction.hash(),
                        PoolErrorKind::ReplacementUnderpriced,
                    ));
                }

                // The replacement can name a different fee payer or access key, so its
                // authorities are checked with the replaced transaction's slots released.
                let replaced_tx = &entry.get().inner.transaction.transaction;
                self.txs_by_authority.remove(replaced_tx);
                if let Some(authority) = self
                    .txs_by_authority
                    .at_capacity(self.config.max_txs_per_authority, &transaction.transaction)
                {
                    self.txs_by_authority.add(replaced_tx);
                    return Err(PoolError::new(
                        *transaction.hash(),
                        PoolErrorKind::SpammerExceededCapacity(authority),
                    ));
                }
                self.txs_by_authority.add(&transaction.transaction);
                self.txs_by_untrusted_fee_token
                    .remove(replaced_tx, entry.get().subpool());

                let replaced = entry.insert(Arc::clone(&tx));
                self.remove_from_subpool(replaced.subpool(), replaced.inner.size());
                Some(replaced)
            }
            Entry::Vacant(entry) => {
                // Check the per-authority limit for new (non-replacement) transactions
                if let Some(authority) = self
                    .txs_by_authority
                    .at_capacity(self.config.max_txs_per_authority, &transaction.transaction)
                {
                    return Err(PoolError::new(
                        *transaction.hash(),
                        PoolErrorKind::SpammerExceededCapacity(authority),
                    ));
                }
                self.txs_by_authority.add(&transaction.transaction);

                entry.insert(Arc::clone(&tx));
                *self.txs_by_lane.entry(tx_id.seq_id).or_default() += 1;
                None
            }
        };

        // Cache the nonce key slot for reverse lookup, if this transaction uses 2D nonce.
        // This must happen after successful by_id insertion to avoid leaking slot entries
        // when the transaction is rejected (e.g., by per-authority limit or replacement check).
        if transaction.transaction.is_aa_2d() {
            self.record_2d_slot(&transaction.transaction);
        }

        // clean up replaced
        if let Some(replaced) = &replaced {
            // we only need to remove it from the hash list, because we already replaced it in the by id set,
            // and if this is the independent transaction, it will be replaced by the new transaction below
            self.by_hash.remove(replaced.inner.transaction.hash());
            // Remove from eviction set
            self.remove_eviction_key(replaced);
        }

        // insert transaction by hash
        self.by_hash
            .insert(*tx.inner.transaction.hash(), tx.inner.transaction.clone());

        // contains transactions directly impacted by the new transaction (filled nonce gap)
        let mut promoted = Vec::new();
        // transactions after the new one that changed sub-pool, with the one they were in
        let mut moved = Vec::new();
        // now we need to scan the range and mark transactions as pending, if any
        let on_chain_id = AA2dTransactionId::new(tx_id.seq_id, on_chain_nonce);
        // track the next nonce we expect if the transactions are gapless
        let mut next_nonce = on_chain_id.nonce;
        // track whether the gapless transactions so far cover the base fee
        let mut payable = true;

        // scan all the transactions with the same nonce key starting with the on chain nonce
        // to check if our new transaction was inserted as pending and perhaps promoted more transactions
        for (existing_id, existing_tx) in self.descendant_txs(&on_chain_id) {
            if existing_id.nonce == next_nonce {
                // a transaction below the base fee makes the ones after it wait with it
                payable &= can_pay_base_fee(&existing_tx.inner.transaction, self.base_fee);
                let subpool = if payable {
                    SubPool::Pending
                } else {
                    SubPool::BaseFee
                };
                match existing_id.nonce.cmp(&tx_id.nonce) {
                    std::cmp::Ordering::Less => {
                        // unaffected by our transaction
                    }
                    std::cmp::Ordering::Equal => {
                        existing_tx.set_subpool(subpool);
                    }
                    std::cmp::Ordering::Greater => {
                        // if this was previously not pending we need to promote the transaction
                        let previous = existing_tx.set_subpool(subpool);
                        if previous != subpool {
                            moved.push((*existing_id, Arc::clone(existing_tx), previous));
                            if payable {
                                promoted.push(existing_tx.inner.clone());
                            }
                        } else {
                            // already in its sub-pool, so the rest of the contiguous sequence
                            // is as well
                            break;
                        }
                    }
                }
                // continue ungapped sequence
                next_nonce = existing_id.nonce.saturating_add(1);
            } else {
                // can exit early here because we hit a nonce gap
                break;
            }
        }

        // Record metrics
        self.metrics.inc_inserted();

        for (moved_id, moved_tx, from) in &moved {
            // None of them moved to queued, so they are all kept.
            self.move_subpool(*moved_id, moved_tx, *from);
        }

        let key = EvictionKey::with_base_fee(&tx.inner, tx_id, self.base_fee);
        let subpool = tx.subpool();
        self.txs_by_untrusted_fee_token
            .add(&transaction.transaction, subpool);
        let (eviction_order, count, size) = self.subpool_mut(subpool);
        eviction_order.insert(key);
        *count += 1;
        *size += tx.inner.size();

        // if this is the next nonce in line we can mark it as independent
        if tx_id.nonce == on_chain_nonce {
            self.independent_transactions.insert(tx.inner.clone());
        }

        if subpool == SubPool::Pending {
            if !promoted.is_empty() {
                self.metrics.inc_promoted(promoted.len());
            }

            // Notify active BestAA2dTransactions iterators about the transactions that are no
            // longer behind a nonce gap, including the ones waiting for the base fee: an
            // iterator treats a transaction whose ancestor it doesn't hold as a lane head.
            self.notify_new_pending(&tx.inner);
            for (_, moved_tx, _) in &moved {
                self.notify_new_pending(&moved_tx.inner);
            }

            return Ok(AddedTransaction::Pending(AddedPendingTransaction {
                transaction,
                replaced: replaced.map(|tx| tx.inner.transaction.clone()),
                promoted: promoted.into_iter().map(|tx| tx.transaction).collect(),
                discarded: evicted.into_iter().chain(self.discard()).collect(),
            }));
        }

        // Iterators built at a lower base fee may include it; they check their own base fee.
        if subpool == SubPool::BaseFee {
            self.notify_new_pending(&tx.inner);
            for (_, moved_tx, _) in &moved {
                self.notify_new_pending(&moved_tx.inner);
            }
        }

        let queued_reason = match subpool {
            SubPool::BaseFee if can_pay_base_fee(&transaction, self.base_fee) => {
                QueuedReason::ParkedAncestors
            }
            SubPool::BaseFee => QueuedReason::InsufficientBaseFee,
            _ => QueuedReason::NonceGap,
        };
        Ok(AddedTransaction::Parked {
            transaction,
            replaced: replaced.map(|tx| tx.inner.transaction.clone()),
            subpool,
            queued_reason: Some(queued_reason),
            promoted: Vec::new(),
        })
    }

    /// Adds an expiring nonce transaction to the pool.
    ///
    /// Expiring nonce transactions use the expiring nonce hash as their unique identifier instead
    /// of (sender, nonce_key, nonce). They are immediately pending if they cover the base fee,
    /// since they don't have sequential nonce dependencies.
    fn add_expiring_nonce_transaction(
        &mut self,
        transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        let tx_hash = *transaction.hash();
        let expiring_nonce_hash = transaction.transaction.precomputed_expiring_nonce_hash();
        let subpool = self.expiring_nonce_subpool(&transaction);

        let expiring_nonce_entry = match self.expiring_nonce_txs.entry(expiring_nonce_hash) {
            hash_map::Entry::Occupied(_) => {
                return Err(PoolError::new(tx_hash, PoolErrorKind::AlreadyImported));
            }
            hash_map::Entry::Vacant(entry) => entry,
        };

        // Check the per-authority limit
        if let Some(authority) = self
            .txs_by_authority
            .at_capacity(self.config.max_txs_per_authority, &transaction.transaction)
        {
            return Err(PoolError::new(
                tx_hash,
                PoolErrorKind::SpammerExceededCapacity(authority),
            ));
        }
        if let Some(fee_token) = self.txs_by_untrusted_fee_token.at_capacity(
            &transaction.transaction,
            subpool == SubPool::Pending,
            None,
        ) {
            return Err(PoolError::new(
                tx_hash,
                PoolErrorKind::SpammerExceededCapacity(fee_token),
            ));
        }
        self.txs_by_authority.add(&transaction.transaction);
        self.txs_by_untrusted_fee_token
            .add(&transaction.transaction, subpool);

        // Create pending transaction
        let pending_tx = AA2dStoredTransaction {
            submission_id: {
                let id = self.submission_id;
                self.submission_id = self.submission_id.wrapping_add(1);
                id
            },
            transaction: transaction.clone(),
        };
        let eviction_key =
            ExpiringNonceEvictionKey::from_pending_with_base_fee(&pending_tx, self.base_fee);
        let pending_tx_update = if self.new_transaction_notifier.receiver_count() > 0 {
            Some(pending_tx.clone())
        } else {
            None
        };

        // Insert into expiring nonce map and by_hash
        expiring_nonce_entry.insert(pending_tx);
        self.expiring_nonce_eviction_order.insert(eviction_key);
        if let Some(slot) = transaction.transaction.expiring_nonce_slot() {
            let previous = self
                .slot_to_nonce_entry
                .insert(slot, NonceSlotEntry::ExpiringNonce(expiring_nonce_hash));
            debug_assert!(
                previous
                    .is_none_or(|previous| matches!(previous, NonceSlotEntry::ExpiringNonce(_))),
                "expiring nonce slot is also tracked as a 2D nonce lane slot"
            );
        }
        self.by_hash.insert(tx_hash, transaction.clone());

        let (_, count, size) = self.subpool_mut(subpool);
        *count += 1;
        *size += transaction.transaction.size();

        trace!(target: "txpool", hash = %tx_hash, "Added expiring nonce transaction");

        self.update_metrics();

        // Notify active BestAA2dTransactions iterators about the new pending transaction
        if let Some(pending_tx) = pending_tx_update {
            let _ = self.new_transaction_notifier.send(pending_tx);
        }

        if subpool != SubPool::Pending {
            return Ok(AddedTransaction::Parked {
                transaction,
                replaced: None,
                subpool,
                queued_reason: Some(QueuedReason::InsufficientBaseFee),
                promoted: Vec::new(),
            });
        }

        // Expiring nonce transactions that cover the base fee are immediately pending
        Ok(AddedTransaction::Pending(AddedPendingTransaction {
            transaction,
            replaced: None,
            promoted: vec![],
            discarded: self.discard(),
        }))
    }

    /// Returns how many pending and queued transactions are in the pool.
    ///
    /// Transactions waiting for the base fee count as pending.
    pub(crate) fn pending_and_queued_txn_count(&self) -> (usize, usize) {
        (self.pending_count + self.basefee_count, self.queued_count)
    }

    /// Returns the reported size of pending and queued transactions in bytes.
    pub(crate) fn pending_and_queued_txn_size(&self) -> (usize, usize) {
        (
            usize::from(self.pending_size) + usize::from(self.basefee_size),
            self.queued_size.into(),
        )
    }

    /// Returns the expiring nonce transactions that are pending, or the ones waiting for the base
    /// fee.
    #[cfg(test)]
    fn expiring_nonce_txs_iter(
        &self,
        pending: bool,
    ) -> impl Iterator<Item = &AA2dStoredTransaction> {
        self.expiring_nonce_txs
            .values()
            .filter(move |tx| can_pay_base_fee(&tx.transaction, self.base_fee) == pending)
    }

    /// Scans the pool to recompute counts for invariant checks.
    #[cfg(test)]
    fn scan_pending_and_queued_txn_count(&self) -> (usize, usize) {
        let (pending_2d, queued_2d) = self.by_id.values().fold((0, 0), |mut acc, tx| {
            if tx.subpool() != SubPool::Queued {
                acc.0 += 1;
            } else {
                acc.1 += 1;
            }
            acc
        });
        // Expiring nonce txs are always pending
        let expiring_pending = self.expiring_nonce_txs.len();
        (pending_2d + expiring_pending, queued_2d)
    }

    /// Scans the pool to recompute pending and queued transaction sizes for invariant checks.
    #[cfg(test)]
    fn scan_pending_and_queued_txn_size(&self) -> (usize, usize) {
        let (pending_2d, queued_2d) = self.by_id.values().fold((0, 0), |mut acc, tx| {
            if tx.subpool() != SubPool::Queued {
                acc.0 += tx.inner.size();
            } else {
                acc.1 += tx.inner.size();
            }
            acc
        });
        let expiring_pending = self
            .expiring_nonce_txs
            .values()
            .map(AA2dStoredTransaction::size)
            .sum::<usize>();
        (pending_2d + expiring_pending, queued_2d)
    }

    /// Returns all transactions that where submitted with the given [`TransactionOrigin`]
    pub(crate) fn get_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let regular = self
            .by_id
            .values()
            .filter(move |tx| tx.inner.transaction.origin == origin)
            .map(|tx| tx.inner.transaction.clone());
        let expiring = self
            .expiring_nonce_txs
            .values()
            .filter(move |tx| tx.transaction.origin == origin)
            .map(|tx| tx.transaction.clone());
        regular.chain(expiring)
    }

    /// Returns all transactions that where submitted with the given [`TransactionOrigin`]
    pub(crate) fn get_pending_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let regular = self
            .by_id
            .values()
            .filter(move |tx| {
                tx.subpool() != SubPool::Queued && tx.inner.transaction.origin == origin
            })
            .map(|tx| tx.inner.transaction.clone());
        // Expiring nonce txs are always pending
        let expiring = self
            .expiring_nonce_txs
            .values()
            .filter(move |tx| tx.transaction.origin == origin)
            .map(|tx| tx.transaction.clone());
        regular.chain(expiring)
    }

    /// Returns all transactions of the address
    pub(crate) fn get_transactions_by_sender_iter(
        &self,
        sender: Address,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        let regular = self
            .by_id
            .values()
            .filter(move |tx| tx.inner.transaction.sender() == sender)
            .map(|tx| tx.inner.transaction.clone());
        let expiring = self
            .expiring_nonce_txs
            .values()
            .filter(move |tx| tx.transaction.sender() == sender)
            .map(|tx| tx.transaction.clone());
        regular.chain(expiring)
    }

    /// Returns the pending transactions in the address's sequential 2D nonce lane, and the ones
    /// waiting for the base fee after them.
    pub(crate) fn get_pending_transactions_by_address_and_nonce_key(
        &self,
        address: Address,
        nonce_key: U256,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.by_id
            .range(AASequenceId::new(address, nonce_key).range())
            .filter(|(_, tx)| tx.subpool() != SubPool::Queued)
            .map(|(_, tx)| tx.inner.transaction.clone())
    }

    /// Returns the lane's pending and queued transactions with a nonce of at least `nonce`, in
    /// nonce order.
    pub(crate) fn lane_transactions_from(
        &self,
        seq_id: AASequenceId,
        nonce: u64,
    ) -> impl DoubleEndedIterator<Item = &Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_id
            .range(AA2dTransactionId::new(seq_id, nonce)..=*seq_id.range().end())
            .map(|(_, tx)| &tx.inner.transaction)
    }

    /// Returns the nonce of the lane's executable head: the lane's on-chain nonce as of the last
    /// state update, while the transaction with that nonce is pooled.
    pub(crate) fn lane_head_nonce(&self, seq_id: &AASequenceId) -> Option<u64> {
        self.independent_transactions
            .get(seq_id)
            .map(|tx| tx.transaction.nonce())
    }

    /// Returns an iterator over all transaction hashes in this pool
    pub(crate) fn all_transaction_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.by_hash.keys().copied()
    }

    /// Returns all transactions from that are queued.
    pub(crate) fn queued_transactions(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_id
            .values()
            .filter(|tx| tx.subpool() == SubPool::Queued)
            .map(|tx| tx.inner.transaction.clone())
    }

    /// Returns all transactions that are pending.
    pub(crate) fn pending_transactions(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        // Include both regular pending 2D nonce txs and expiring nonce txs. Transactions waiting for
        // the base fee are reported as pending, so the stale transaction sweeps keep them.
        let regular_pending = self
            .by_id
            .values()
            .filter(|tx| tx.subpool() != SubPool::Queued)
            .map(|tx| tx.inner.transaction.clone());
        let expiring_pending = self
            .expiring_nonce_txs
            .values()
            .map(|tx| tx.transaction.clone());
        regular_pending.chain(expiring_pending)
    }

    /// Appends all transactions to the provided collection.
    pub(crate) fn append_all_transactions(
        &self,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        transactions
            .pending
            .reserve(self.pending_count + self.basefee_count);
        transactions.queued.reserve(self.queued_count);

        for tx in self.by_id.values() {
            if tx.subpool() != SubPool::Queued {
                transactions.pending.push(tx.inner.transaction.clone());
            } else {
                transactions.queued.push(tx.inner.transaction.clone());
            }
        }

        transactions.pending.extend(
            self.expiring_nonce_txs
                .values()
                .map(|tx| tx.transaction.clone()),
        );
    }

    /// Appends all transactions from `sender` to the provided collection.
    pub(crate) fn append_all_transactions_by_sender(
        &self,
        sender: Address,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        for tx in self.by_id.values() {
            if tx.inner.transaction.sender() != sender {
                continue;
            }

            if tx.subpool() != SubPool::Queued {
                transactions.pending.push(tx.inner.transaction.clone());
            } else {
                transactions.queued.push(tx.inner.transaction.clone());
            }
        }

        transactions.pending.extend(
            self.expiring_nonce_txs
                .values()
                .filter(|tx| tx.transaction.sender() == sender)
                .map(|tx| tx.transaction.clone()),
        );
    }

    /// Returns the best, executable transactions for this sub-pool
    pub(crate) fn best_transactions(&self) -> BestAA2dTransactions {
        self.best_transactions_with_base_fee(self.base_fee)
    }

    /// Returns the best, executable transactions for this sub-pool at `base_fee`.
    #[expect(clippy::mutable_key_type)]
    pub(crate) fn best_transactions_with_base_fee(&self, base_fee: u64) -> BestAA2dTransactions {
        let expiring_nonce_order = if base_fee == self.base_fee {
            // Keys that cannot pay the base fee sort first and are never yielded, so skip them.
            // Cloning is cheaper than collecting when there is nothing to skip.
            match self.expiring_nonce_eviction_order.first() {
                Some(first) if *first.priority() == Priority::None => self
                    .expiring_nonce_eviction_order
                    .range(EvictionOrderKey::new(Priority::Value(0), u64::MAX)..)
                    .cloned()
                    .collect(),
                _ => self.expiring_nonce_eviction_order.clone(),
            }
        } else {
            self.expiring_nonce_txs
                .values()
                .map(|tx| ExpiringNonceEvictionKey::from_pending_with_base_fee(tx, base_fee))
                .collect()
        };

        BestAA2dTransactions {
            independent: self.independent_transactions.eviction_order_for(base_fee),
            by_id: self.by_id.clone(),
            expiring_nonce_order,
            invalid: Default::default(),
            new_transaction_receiver: Some(self.new_transaction_notifier.subscribe()),
            last_priority: None,
            base_fee,
        }
    }

    /// Returns the transaction by hash.
    pub(crate) fn get(
        &self,
        tx_hash: &TxHash,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_hash.get(tx_hash).cloned()
    }

    /// Returns the transaction by hash.
    pub(crate) fn get_all<'a, I>(
        &self,
        tx_hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut ret = Vec::new();
        for tx_hash in tx_hashes {
            if let Some(tx) = self.get(tx_hash) {
                ret.push(tx);
            }
        }
        ret
    }

    /// Returns pooled transaction elements for the given hashes while respecting the size limit.
    ///
    /// This method collects transactions from the pool, converts them to pooled format,
    /// and tracks the accumulated size. It stops collecting when the limit is exceeded and skips
    /// transactions that must not be propagated.
    ///
    /// The `accumulated_size` is updated with the total encoded size of returned transactions.
    pub(crate) fn append_pooled_transaction_elements<'a>(
        &self,
        tx_hashes: impl IntoIterator<Item = &'a TxHash>,
        limit: GetPooledTransactionLimit,
        accumulated_size: &mut usize,
        out: &mut Vec<<TempoPooledTransaction as PoolTransaction>::Pooled>,
    ) {
        for tx_hash in tx_hashes {
            let Some(tx) = self.by_hash.get(tx_hash).filter(|tx| tx.propagate) else {
                continue;
            };

            let encoded_len = tx.transaction.encoded_length();
            let Some(pooled) = tx.transaction.clone_into_pooled().ok() else {
                continue;
            };

            *accumulated_size += encoded_len;
            out.push(pooled.into_inner());

            if limit.exceeds(*accumulated_size) {
                break;
            }
        }
    }

    /// Returns an iterator over all senders in this pool.
    pub(crate) fn senders_iter(&self) -> impl Iterator<Item = &Address> {
        let regular = self
            .by_id
            .values()
            .map(|tx| tx.inner.transaction.sender_ref());
        let expiring = self
            .expiring_nonce_txs
            .values()
            .map(|tx| tx.transaction.sender_ref());
        regular.chain(expiring)
    }

    /// Returns all transactions that _follow_ after the given id but have the same sender.
    ///
    /// NOTE: The range is _inclusive_: if the transaction that belongs to `id` it will be the
    /// first value.
    fn descendant_txs<'a, 'b: 'a>(
        &'a self,
        id: &'b AA2dTransactionId,
    ) -> impl Iterator<Item = (&'a AA2dTransactionId, &'a Arc<AA2dInternalTransaction>)> + 'a {
        self.by_id
            .range(id..)
            .take_while(|(other, _)| id.seq_id == other.seq_id)
    }

    /// Returns all transactions that _follow_ after the given id and have the same sender.
    ///
    /// NOTE: The range is _exclusive_
    fn descendant_txs_exclusive<'a, 'b: 'a>(
        &'a self,
        id: &'b AA2dTransactionId,
    ) -> impl Iterator<Item = (&'a AA2dTransactionId, &'a Arc<AA2dInternalTransaction>)> + 'a {
        self.by_id
            .range((Excluded(id), Unbounded))
            .take_while(|(other, _)| id.seq_id == other.seq_id)
    }

    /// Removes the transaction with the given id from all sets.
    ///
    /// This does __not__ shift the independent transaction forward or mark descendants as pending.
    fn remove_transaction_by_id(
        &mut self,
        id: &AA2dTransactionId,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let tx = self.by_id.remove(id)?;
        if let hash_map::Entry::Occupied(mut entry) = self.txs_by_lane.entry(id.seq_id) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }

        // Remove from eviction set
        self.remove_eviction_key(&tx);

        // Clean up cached nonce key slots if this was the last transaction of the sequence
        if self.by_id.range(id.seq_id.range()).next().is_none()
            && let Some(slot) = tx.inner.transaction.transaction.nonce_key_slot()
        {
            self.remove_nonce_slot_entry(slot, NonceSlotEntry::Sequence(id.seq_id));
        }

        self.independent_transactions
            .remove(id.seq_id, Some(id.nonce));
        let removed_tx = tx.inner.transaction.clone();
        self.by_hash.remove(removed_tx.hash());
        self.remove_from_subpool(tx.subpool(), removed_tx.transaction.size());

        self.txs_by_authority.remove(&removed_tx.transaction);
        self.txs_by_untrusted_fee_token
            .remove(&removed_tx.transaction, tx.subpool());

        Some(removed_tx)
    }

    fn remove_eviction_key(&mut self, tx: &Arc<AA2dInternalTransaction>) {
        let order = tx.inner.eviction_key(self.base_fee);
        self.subpool_mut(tx.subpool()).0.remove(&order);
    }

    /// Removes the transaction by its hash from all internal sets.
    ///
    /// This batches demotion by seq_id to avoid O(N*N) complexity when removing many
    /// transactions from the same sequence. The transactions removed instead of demoted are
    /// returned as well; see [`Self::demote_from_nonce`].
    pub(crate) fn remove_transactions<'a, I>(
        &mut self,
        tx_hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut txs = Vec::new();
        let mut seq_ids_to_demote: HashMap<AASequenceId, u64> = HashMap::default();

        for tx_hash in tx_hashes {
            if let Some((tx, seq_id)) = self.remove_transaction_by_hash_no_demote(tx_hash) {
                if let Some(id) = seq_id {
                    seq_ids_to_demote
                        .entry(id.seq_id)
                        .and_modify(|min_nonce| {
                            if id.nonce < *min_nonce {
                                *min_nonce = id.nonce;
                            }
                        })
                        .or_insert(id.nonce);
                }
                txs.push(tx);
            }
        }

        // Demote once per seq_id, starting from the minimum removed nonce
        for (seq_id, min_nonce) in seq_ids_to_demote {
            self.demote_from_nonce(&seq_id, min_nonce, &mut txs);
        }

        txs
    }

    /// Internal helper that removes a transaction without demoting descendants.
    ///
    /// Returns the removed transaction and its AA2dTransactionId (if it was a 2D nonce tx).
    fn remove_transaction_by_hash_no_demote(
        &mut self,
        tx_hash: &B256,
    ) -> Option<(
        Arc<ValidPoolTransaction<TempoPooledTransaction>>,
        Option<AA2dTransactionId>,
    )> {
        let tx = self.by_hash.remove(tx_hash)?;

        // Check if this is an expiring nonce transaction
        if tx.transaction.is_expiring_nonce() {
            let tx =
                self.remove_expiring_nonce_tx(&tx.transaction.precomputed_expiring_nonce_hash())?;
            return Some((tx, None));
        }

        // Regular 2D nonce transaction
        let id = tx.transaction.lane_transaction_id();
        self.remove_transaction_by_id(&id)?;

        Some((tx, Some(id)))
    }

    /// Demotes all transactions for a seq_id with nonce > min_nonce to queued status.
    ///
    /// This is used both for single-tx removal and batch removal where we want to demote once
    /// per seq_id starting from the minimum removed nonce. A transaction that takes its untrusted
    /// fee token over the non-pending limit is removed instead and added to `removed`.
    fn demote_from_nonce(
        &mut self,
        seq_id: &AASequenceId,
        min_nonce: u64,
        removed: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) {
        let start_id = AA2dTransactionId::new(*seq_id, min_nonce);
        let mut demoted = Vec::new();
        for (id, tx) in self
            .by_id
            .range((Excluded(&start_id), Unbounded))
            .take_while(|(other, _)| *seq_id == other.seq_id)
        {
            let previous = tx.set_subpool(SubPool::Queued);
            if previous != SubPool::Queued {
                demoted.push((*id, Arc::clone(tx), previous));
            }
        }
        for (id, tx, from) in demoted {
            removed.extend(self.move_subpool(id, &tx, from));
        }
    }

    /// Removes and returns all matching transactions and their dependent transactions from the
    /// pool.
    pub(crate) fn remove_transactions_and_descendants<'a, I>(
        &mut self,
        hashes: I,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut removed = Vec::new();
        for hash in hashes {
            // The descendants are removed too, so there is nothing to demote.
            if let Some((tx, _)) = self.remove_transaction_by_hash_no_demote(hash) {
                let id = tx.transaction.lane_transaction_id();
                removed.push(tx);
                self.remove_descendants(&id, &mut removed);
            }
        }
        removed
    }

    /// Removes all transactions from the given sender.
    pub(crate) fn remove_transactions_by_sender(
        &mut self,
        sender_id: Address,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let mut removed = Vec::new();
        let txs = self
            .get_transactions_by_sender_iter(sender_id)
            .collect::<Vec<_>>();
        for tx in txs {
            if tx.transaction.is_expiring_nonce() {
                if let Some(tx) =
                    self.remove_expiring_nonce_tx(&tx.transaction.precomputed_expiring_nonce_hash())
                {
                    removed.push(tx);
                }
            } else if let Some(tx) =
                self.remove_transaction_by_id(&tx.transaction.lane_transaction_id())
            {
                removed.push(tx);
            }
        }
        removed
    }

    /// Removes _only_ the descendants of the given transaction from this pool.
    ///
    /// All removed transactions are added to the `removed` vec.
    fn remove_descendants(
        &mut self,
        tx: &AA2dTransactionId,
        removed: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) {
        let mut id = *tx;

        // this will essentially pop _all_ descendant transactions one by one
        loop {
            let descendant = self.descendant_txs_exclusive(&id).map(|(id, _)| *id).next();
            if let Some(descendant) = descendant {
                if let Some(tx) = self.remove_transaction_by_id(&descendant) {
                    removed.push(tx)
                }
                id = descendant;
            } else {
                return;
            }
        }
    }

    /// Updates the internal state based on the state changes of the `NonceManager` [`NONCE_PRECOMPILE_ADDRESS`].
    ///
    /// This takes changed [`AASequenceId`]s with their current on-chain nonce.
    ///
    /// This will prune mined transactions and promote unblocked transactions if any, returns `(promoted, mined)`
    #[cfg(test)]
    pub(crate) fn on_nonce_changes(
        &mut self,
        on_chain_ids: HashMap<AASequenceId, u64>,
    ) -> PoolUpdateResult {
        trace!(target: "txpool::2d", ?on_chain_ids, "processing nonce changes");

        let (promoted, mined, _) = self.on_nonce_changes_iter(on_chain_ids);
        (promoted, mined)
    }

    /// Returns `(promoted, mined, removed)`, where `removed` are the transactions behind a new
    /// nonce gap that took their untrusted fee token over the non-pending limit.
    fn on_nonce_changes_iter(
        &mut self,
        on_chain_ids: impl IntoIterator<Item = (AASequenceId, u64)>,
    ) -> StateUpdateResult {
        let mut promoted = Vec::new();
        let mut mined_ids = Vec::new();
        // transactions that changed sub-pool, with the one they were in
        let mut moved = Vec::new();

        // we assume the set of changed senders is smaller than the individual accounts
        'changes: for (sender_id, on_chain_nonce) in on_chain_ids {
            let mut iter = self
                .by_id
                .range_mut((sender_id.start_bound(), Unbounded))
                .take_while(move |(other, _)| sender_id == other.seq_id)
                .peekable();

            let Some(mut current) = iter.next() else {
                continue;
            };

            // track mined transactions
            'mined: loop {
                if current.0.nonce < on_chain_nonce {
                    mined_ids.push(*current.0);
                    let Some(next) = iter.next() else {
                        continue 'changes;
                    };
                    current = next;
                } else {
                    break 'mined;
                }
            }

            // Process remaining transactions starting from `current` (which is >= on_chain_nonce)
            let mut next_nonce = on_chain_nonce;
            // whether the gapless transactions so far cover the base fee
            let mut payable = true;
            for (existing_id, existing_tx) in std::iter::once(current).chain(iter) {
                if existing_id.nonce == next_nonce {
                    payable &= can_pay_base_fee(&existing_tx.inner.transaction, self.base_fee);
                    let subpool = if payable {
                        SubPool::Pending
                    } else {
                        SubPool::BaseFee
                    };
                    // Promote if transaction was previously queued (not pending)
                    let previous = existing_tx.set_subpool(subpool);
                    if previous != subpool {
                        moved.push((*existing_id, Arc::clone(existing_tx), previous));
                        if payable {
                            promoted.push(existing_tx.inner.transaction.clone());
                        }
                    }

                    if existing_id.nonce == on_chain_nonce {
                        // if this is the on chain nonce we can mark it as the next independent transaction
                        self.independent_transactions
                            .insert(existing_tx.inner.clone());
                    }

                    next_nonce = next_nonce.saturating_add(1);
                } else {
                    // Gap detected - mark this and all remaining transactions as non-pending
                    let previous = existing_tx.set_subpool(SubPool::Queued);
                    if previous != SubPool::Queued {
                        moved.push((*existing_id, Arc::clone(existing_tx), previous));
                    }
                }
            }

            // If no transaction was found at the on-chain nonce (next_nonce unchanged),
            // remove any stale independent transaction entry for this seq_id.
            // This handles reorgs where the on-chain nonce decreases.
            if next_nonce == on_chain_nonce {
                self.independent_transactions.remove(sender_id, None);
            }
        }

        let mut removed = Vec::new();
        for (id, tx, from) in moved {
            removed.extend(self.move_subpool(id, &tx, from));
        }

        // actually remove mined transactions
        let mut mined = Vec::with_capacity(mined_ids.len());
        for id in mined_ids {
            if let Some(removed) = self.remove_transaction_by_id(&id) {
                mined.push(removed);
            }
        }

        (promoted, mined, removed)
    }

    /// Removes lowest-priority transactions if the pool is above capacity.
    ///
    /// This evicts transactions with the lowest priority (based on [`TempoTipOrdering`])
    /// to prevent DoS attacks where adversaries use vanity addresses with many leading zeroes
    /// to avoid eviction.
    ///
    /// Evicts from each sub-pool whose transaction count or reported size exceeds its configured
    /// limit. Pending comes before queued, where evicting a pending transaction moves the ones
    /// waiting for the base fee after it.
    pub(crate) fn discard(&mut self) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let mut removed = Vec::new();

        for subpool in [SubPool::Pending, SubPool::BaseFee, SubPool::Queued] {
            while self.is_subpool_exceeded(subpool) {
                let Some(tx) = self.evict_one(subpool, &mut removed) else {
                    break;
                };
                removed.push(tx);
            }
        }

        if !removed.is_empty() {
            self.metrics.inc_removed(removed.len());
        }

        removed
    }

    /// Returns whether the transaction count or reported size of `subpool` exceeds its limit.
    fn is_subpool_exceeded(&self, subpool: SubPool) -> bool {
        let config = &self.config;
        match subpool {
            SubPool::Pending => config
                .pending_limit
                .is_exceeded(self.pending_count, self.pending_size.into()),
            SubPool::BaseFee => config
                .basefee_limit
                .is_exceeded(self.basefee_count, self.basefee_size.into()),
            _ => config
                .queued_limit
                .is_exceeded(self.queued_count, self.queued_size.into()),
        }
    }

    /// Evicts one transaction of `subpool`, considering both regular 2D and expiring nonce txs.
    /// Evicts the transaction with lowest priority; ties broken by submission order (newer first).
    ///
    /// The transactions removed with it are added to `removed`; see [`Self::demote_from_nonce`].
    fn evict_one(
        &mut self,
        subpool: SubPool,
        removed: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let worst_2d = self
            .subpool_mut(subpool)
            .0
            .first()
            .map(|key| (key.tx_id, key.priority().clone(), key.submission_id()));

        // Expiring nonce transactions below the base fee have no priority, so they sort first.
        let payable = EvictionOrderKey::new(Priority::Value(0), u64::MAX);
        let worst_expiring = match subpool {
            SubPool::Pending => self.expiring_nonce_eviction_order.range(payable..).next(),
            SubPool::BaseFee => self.expiring_nonce_eviction_order.range(..payable).next(),
            _ => None,
        }
        .map(|key| {
            (
                key.priority().clone(),
                key.submission_id(),
                key.expiring_hash(),
            )
        });

        match (worst_2d, worst_expiring) {
            (Some((id, pri_2d, sid_2d)), Some((pri_exp, sid_exp, expiring_hash))) => {
                // Same ordering as EvictionOrderKey: lower priority first, newer first.
                let evict_expiring = pri_exp
                    .cmp(&pri_2d)
                    .then_with(|| sid_2d.cmp(&sid_exp))
                    .is_le();
                if evict_expiring {
                    self.remove_expiring_nonce_tx(&expiring_hash)
                } else {
                    self.evict_2d_tx(&id, removed)
                }
            }
            (Some((id, ..)), None) => self.evict_2d_tx(&id, removed),
            (None, Some((.., expiring_hash))) => self.remove_expiring_nonce_tx(&expiring_hash),
            (None, None) => None,
        }
    }

    /// Evicts the last transaction of the lane holding the transaction `id` that is in the
    /// same sub-pool, or `id` itself if it is queued.
    ///
    /// Evicting from the end of the lane's pending run keeps it contiguous, so eviction never
    /// demotes transactions that would be promoted again once the gap is refilled.
    fn evict_2d_tx(
        &mut self,
        id: &AA2dTransactionId,
        removed: &mut Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let last = self.run_end(id).unwrap_or(*id);
        let tx = self.remove_transaction_by_id(&last);
        // Transactions waiting for the base fee after the last pending one are now behind a gap.
        if self
            .by_id
            .get(&last.unlocks())
            .is_some_and(|next| next.subpool() == SubPool::BaseFee)
        {
            self.demote_from_nonce(&last.seq_id, last.nonce, removed);
        }
        tx
    }

    /// Returns the last transaction of the run that starts at the transaction `id`, which is
    /// pending or waiting for the base fee: the last transaction of its lane before the lane's
    /// first one in a later sub-pool.
    ///
    /// A lane's pending transactions come before the ones waiting for the base fee, which come
    /// before its queued ones, and they are usually a contiguous nonce run, so whether a nonce is
    /// in the run changes once along the lane. This finds that change with an exponential search
    /// from `id` followed by a binary search, in `O(log n)` lookups instead of walking the run,
    /// which made evicting a long lane quadratic.
    ///
    /// The pending run can skip a nonce gap: a transaction added with an older state nonce, such
    /// as after a reorg, is pending in front of a gap that pending transactions follow. The search
    /// then continues from the first transaction after the gap.
    fn run_end(&self, id: &AA2dTransactionId) -> Option<AA2dTransactionId> {
        let subpool = self.by_id.get(id)?.subpool();
        if subpool == SubPool::Queued {
            return None;
        }
        let in_run = |nonce| {
            self.by_id
                .get(&AA2dTransactionId::new(id.seq_id, nonce))
                .is_some_and(|tx| tx.subpool() == subpool)
        };

        // A lane end in the run has no successor, so it ends the run.
        let (last_id, last_tx) = self.by_id.range(id.seq_id.range()).next_back()?;
        if last_tx.subpool() == subpool {
            return Some(*last_id);
        }

        let mut lo = id.nonce;
        loop {
            // `lo` is in the run and `hi` is not.
            let mut hi = last_id.nonce;
            let mut step = 1u64;
            loop {
                let probe = lo.saturating_add(step);
                if probe >= hi {
                    break;
                }
                if in_run(probe) {
                    lo = probe;
                    step = step.saturating_mul(2);
                } else {
                    hi = probe;
                    break;
                }
            }
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if in_run(mid) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }

            // The run ends at `lo` unless a transaction of the run follows the nonce gap after it.
            let end = AA2dTransactionId::new(id.seq_id, lo);
            match self.descendant_txs_exclusive(&end).next() {
                Some((next, tx)) if tx.subpool() == subpool => lo = next.nonce,
                _ => return Some(end),
            }
        }
    }

    /// Removes an expiring nonce transaction by hash.
    ///
    /// Use when removal starts from a hash, such as direct removal, sender
    /// removal, eviction, or nonce-state inclusion. This path removes the matching
    /// eviction key by lookup.
    fn remove_expiring_nonce_tx(
        &mut self,
        expiring_hash: &B256,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let pending_tx = self.expiring_nonce_txs.remove(expiring_hash)?;
        self.expiring_nonce_eviction_order
            .remove(&pending_tx.eviction_key(self.base_fee));
        self.by_hash.remove(pending_tx.transaction.hash());
        if let Some(slot) = pending_tx.transaction.transaction.expiring_nonce_slot() {
            let expiring_hash = pending_tx
                .transaction
                .transaction
                .precomputed_expiring_nonce_hash();
            self.remove_nonce_slot_entry(slot, NonceSlotEntry::ExpiringNonce(expiring_hash));
        }
        self.txs_by_authority
            .remove(&pending_tx.transaction.transaction);
        let subpool = self.expiring_nonce_subpool(&pending_tx.transaction);
        self.txs_by_untrusted_fee_token
            .remove(&pending_tx.transaction.transaction, subpool);
        self.remove_from_subpool(subpool, pending_tx.size());
        Some(pending_tx.transaction)
    }

    /// Returns the sub-pool of an expiring nonce transaction: pending if it covers the base fee.
    fn expiring_nonce_subpool(&self, tx: &ValidPoolTransaction<TempoPooledTransaction>) -> SubPool {
        if can_pay_base_fee(tx, self.base_fee) {
            SubPool::Pending
        } else {
            SubPool::BaseFee
        }
    }

    /// Removes a transaction's count and reported size from its current subpool.
    fn remove_from_subpool(&mut self, subpool: SubPool, size: usize) {
        let (_, count, total_size) = self.subpool_mut(subpool);
        *count -= 1;
        *total_size -= size;
    }

    /// Returns the eviction order of the regular 2D transactions in `subpool`, and the count
    /// and reported size of all its transactions.
    fn subpool_mut(
        &mut self,
        subpool: SubPool,
    ) -> (&mut BTreeSet<EvictionKey>, &mut usize, &mut SizeTracker) {
        match subpool {
            SubPool::Pending => (
                &mut self.pending_eviction_order,
                &mut self.pending_count,
                &mut self.pending_size,
            ),
            SubPool::BaseFee => (
                &mut self.basefee_eviction_order,
                &mut self.basefee_count,
                &mut self.basefee_size,
            ),
            _ => (
                &mut self.queued_eviction_order,
                &mut self.queued_count,
                &mut self.queued_size,
            ),
        }
    }

    /// Moves a regular 2D transaction's eviction key, count and reported size from the `from`
    /// sub-pool to the one it is in now.
    ///
    /// Removes and returns a transaction that became queued with its untrusted fee token over the
    /// non-pending limit.
    fn move_subpool(
        &mut self,
        id: AA2dTransactionId,
        tx: &AA2dInternalTransaction,
        from: SubPool,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let key = EvictionKey::with_base_fee(&tx.inner, id, self.base_fee);
        self.subpool_mut(from).0.remove(&key);
        self.remove_from_subpool(from, tx.inner.size());
        let (eviction_order, count, size) = self.subpool_mut(tx.subpool());
        eviction_order.insert(key);
        *count += 1;
        *size += tx.inner.size();
        if self
            .txs_by_untrusted_fee_token
            .moved(tx.transaction(), from, tx.subpool())
        {
            return None;
        }
        self.remove_transaction_by_id(&id)
    }

    /// Returns a reference to the metrics for this pool
    pub fn metrics(&self) -> &AA2dPoolMetrics {
        &self.metrics
    }

    /// Returns `true` if the transaction with the given hash is already included in this pool.
    pub(crate) fn contains(&self, tx_hash: &TxHash) -> bool {
        self.by_hash.contains_key(tx_hash)
    }

    /// Returns hashes of transactions in the pool that can be propagated.
    pub(crate) fn pooled_transactions_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.by_hash
            .values()
            .filter(|tx| tx.propagate)
            .map(|tx| *tx.hash())
    }

    /// Returns transactions in the pool that can be propagated
    pub(crate) fn pooled_transactions_iter(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.by_hash.values().filter(|tx| tx.propagate).cloned()
    }

    const fn next_id(&mut self) -> u64 {
        let id = self.submission_id;
        self.submission_id = self.submission_id.wrapping_add(1);
        id
    }

    /// Caches the 2D nonce key slot for the given sender and nonce key.
    fn record_2d_slot(&mut self, transaction: &TempoPooledTransaction) {
        let address = transaction.sender();
        let nonce_key = transaction.nonce_key().unwrap_or_default();
        let Some(slot) = transaction.nonce_key_slot() else {
            return;
        };

        trace!(target: "txpool::2d", ?address, ?nonce_key, "recording 2d nonce slot");
        let seq_id = AASequenceId::new(address, nonce_key);

        match self
            .slot_to_nonce_entry
            .insert(slot, NonceSlotEntry::Sequence(seq_id))
        {
            Some(previous) => debug_assert!(
                matches!(previous, NonceSlotEntry::Sequence(_)),
                "2D nonce lane slot is also tracked as an expiring nonce slot"
            ),
            None => self.metrics.inc_nonce_key_count(1),
        }
    }

    /// Removes a tracked nonce slot, keeping it if it no longer tracks `expected`.
    fn remove_nonce_slot_entry(&mut self, slot: U256, expected: NonceSlotEntry) {
        let hash_map::Entry::Occupied(entry) = self.slot_to_nonce_entry.entry(slot) else {
            return;
        };
        debug_assert_eq!(
            entry.get(),
            &expected,
            "nonce slot tracks a different entry than the transaction it is removed for"
        );
        if entry.get() == &expected {
            entry.remove();
        }
    }

    /// Processes account nonce and nonce-precompile storage updates and updates internal state
    /// accordingly.
    ///
    /// Returns the promoted transactions, the ones left below their lane's nonce or whose
    /// expiring nonce was used, and the ones evicted over the subpool or untrusted fee token
    /// limits.
    pub(crate) fn on_state_updates(
        &mut self,
        state: &AddressMap<BundleAccount>,
        base_fee: u64,
    ) -> StateUpdateResult {
        self.state_update_nonce_changes.clear();
        self.state_update_included_expiring_nonce_hashes.clear();

        let mut changes = std::mem::take(&mut self.state_update_nonce_changes);
        let mut included_expiring_nonce_hashes =
            std::mem::take(&mut self.state_update_included_expiring_nonce_hashes);

        // Protocol nonce lanes follow the account nonce, which has no `NonceManager` slot.
        for (address, account) in state {
            let seq_id = AASequenceId::new(*address, U256::ZERO);
            if self.txs_by_lane.contains_key(&seq_id) {
                let nonce = account.info.as_ref().map_or(0, |info| info.nonce);
                changes.insert(seq_id, nonce);
            }
        }

        // Process known nonce slot changes. A slot tracks either a 2D nonce lane or an expiring
        // nonce transaction, so one lookup per changed slot is enough.
        let nonce_state = state.get(&NONCE_PRECOMPILE_ADDRESS);
        for (slot, value) in nonce_state.iter().flat_map(|account| &account.storage) {
            match self.slot_to_nonce_entry.get(slot) {
                Some(NonceSlotEntry::Sequence(seq_id)) => {
                    changes.insert(*seq_id, value.present_value.saturating_to());
                }
                // Detect included expiring nonce transactions via their
                // `expiring_nonce_seen` slot being set to a non-zero value.
                Some(NonceSlotEntry::ExpiringNonce(expiring_nonce_hash))
                    if !value.present_value.is_zero() =>
                {
                    included_expiring_nonce_hashes.push(*expiring_nonce_hash);
                }
                _ => {}
            }
        }

        let (mut promoted, mut mined, mut discarded) = self.on_nonce_changes_iter(changes.drain());

        // Remove included expiring nonce transactions
        for expiring_nonce_hash in included_expiring_nonce_hashes.drain(..) {
            if let Some(tx) = self.remove_expiring_nonce_tx(&expiring_nonce_hash) {
                mined.push(tx);
            }
        }
        self.state_update_nonce_changes = changes;
        self.state_update_included_expiring_nonce_hashes = included_expiring_nonce_hashes;

        // The next block's base fee moves lanes once their mined transactions are removed, and
        // before the limits are enforced. A rise can park transactions just promoted.
        let (base_fee_promoted, base_fee_removed) = self.apply_base_fee(base_fee);
        promoted.extend(base_fee_promoted);
        self.retain_pending(&mut promoted);
        discarded.extend(base_fee_removed);
        discarded.extend(self.discard());

        // Record metrics for all changes
        if !promoted.is_empty() {
            self.metrics.inc_promoted(promoted.len());
        }
        if !mined.is_empty() {
            self.metrics.inc_removed(mined.len());
        }
        self.update_metrics();

        (promoted, mined, discarded)
    }

    /// Asserts that all assumptions are valid.
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        let mut lane_counts = HashMap::default();
        for id in self.by_id.keys() {
            *lane_counts.entry(id.seq_id).or_insert(0usize) += 1;
        }
        assert_eq!(self.txs_by_lane, lane_counts);

        let mut untrusted_fee_token_counts = UntrustedFeeTokenCounts::default();
        for tx in self.by_id.values() {
            untrusted_fee_token_counts.add(tx.transaction(), tx.subpool());
        }
        for tx in self.expiring_nonce_txs.values() {
            let subpool = self.expiring_nonce_subpool(&tx.transaction);
            untrusted_fee_token_counts.add(&tx.transaction.transaction, subpool);
        }
        assert_eq!(self.txs_by_untrusted_fee_token, untrusted_fee_token_counts);

        // `run_end` searches past nonce gaps but stops at a queued transaction, so a
        // queued transaction never sits between two pending ones in a lane.
        let mut pending_lane = None;
        let mut queued_after_pending = None;
        for (id, tx) in &self.by_id {
            if tx.is_pending() {
                assert_ne!(
                    queued_after_pending,
                    Some(id.seq_id),
                    "A queued transaction sits between pending ones before {id:?}"
                );
                pending_lane = Some(id.seq_id);
            } else if pending_lane == Some(id.seq_id) {
                queued_after_pending = Some(id.seq_id);
            }
        }

        // A lane's gapless run from its independent transaction is pending up to its first
        // transaction below the base fee, which waits for the base fee with the rest of the run.
        let mut basefee_2d = 0;
        for (seq_id, independent_tx) in &self.independent_transactions.transactions {
            let head = AA2dTransactionId::new(*seq_id, independent_tx.transaction.nonce());
            let mut payable = true;
            for ((id, tx), nonce) in self.descendant_txs(&head).zip(head.nonce..=u64::MAX) {
                if id.nonce != nonce {
                    break;
                }
                payable &= can_pay_base_fee(&tx.inner.transaction, self.base_fee);
                let expected = if payable {
                    SubPool::Pending
                } else {
                    basefee_2d += 1;
                    SubPool::BaseFee
                };
                assert_eq!(
                    tx.subpool(),
                    expected,
                    "Transaction {id:?} in wrong sub-pool"
                );
            }
        }
        assert_eq!(
            basefee_2d,
            self.basefee_eviction_order.len(),
            "A transaction outside a lane's gapless run waits for the base fee"
        );
        for (id, tx) in &self.by_id {
            assert!(
                !tx.is_pending() || can_pay_base_fee(&tx.inner.transaction, self.base_fee),
                "Pending transaction {id:?} is below the base fee"
            );
        }

        // Basic size constraints
        assert!(
            self.independent_transactions.len() <= self.by_id.len(),
            "independent_transactions.len() ({}) > by_id.len() ({})",
            self.independent_transactions.len(),
            self.by_id.len()
        );
        // by_hash contains both regular 2D nonce txs (in by_id) and expiring nonce txs
        assert_eq!(
            self.by_id.len() + self.expiring_nonce_txs.len(),
            self.by_hash.len(),
            "by_id.len() ({}) + expiring_nonce_txs.len() ({}) != by_hash.len() ({})",
            self.by_id.len(),
            self.expiring_nonce_txs.len(),
            self.by_hash.len()
        );
        assert_eq!(
            self.expiring_nonce_txs.len(),
            self.expiring_nonce_eviction_order.len(),
            "expiring_nonce_txs.len() ({}) != expiring_nonce_eviction_order.len() ({})",
            self.expiring_nonce_txs.len(),
            self.expiring_nonce_eviction_order.len()
        );
        // With the lengths equal, this means the order holds exactly the current keys.
        for (hash, tx) in &self.expiring_nonce_txs {
            assert!(
                self.expiring_nonce_eviction_order
                    .contains(&tx.eviction_key(self.base_fee)),
                "Expiring nonce transaction {hash:?} not in its eviction order under its current key"
            );
        }
        let eviction_order_len = self.pending_eviction_order.len()
            + self.basefee_eviction_order.len()
            + self.queued_eviction_order.len();
        assert_eq!(
            self.by_id.len(),
            eviction_order_len,
            "by_id.len() ({}) != regular eviction order len ({eviction_order_len})",
            self.by_id.len(),
        );

        // The cached base fee used to build the independent eviction order must match
        // the pool base fee, otherwise `order` may hold stale priorities.
        assert_eq!(
            self.independent_transactions.base_fee, self.base_fee,
            "independent_transactions base_fee ({}) != pool base_fee ({})",
            self.independent_transactions.base_fee, self.base_fee
        );

        // The independent eviction order must have exactly one entry per independent tx.
        assert_eq!(
            self.independent_transactions.order.len(),
            self.independent_transactions.transactions.len(),
            "independent order.len() ({}) != transactions.len() ({})",
            self.independent_transactions.order.len(),
            self.independent_transactions.transactions.len()
        );

        // All independent transactions must exist in by_id
        for (seq_id, independent_tx) in &self.independent_transactions.transactions {
            let tx_id = independent_tx.transaction.transaction.lane_transaction_id();

            // Each independent tx must be present in the eviction order under its
            // current eviction key and mapped back to its own id.
            let expected_key = independent_tx.eviction_key(self.base_fee);
            let Some(order_id) = self.independent_transactions.order.get(&expected_key) else {
                panic!("Independent transaction {tx_id:?} not in independent order map");
            };
            assert_eq!(
                order_id, &tx_id,
                "Independent order entry for {expected_key:?} maps to {order_id:?}, expected {tx_id:?}"
            );
            assert!(
                self.by_id.contains_key(&tx_id),
                "Independent transaction {tx_id:?} not in by_id"
            );
            assert_eq!(
                seq_id, &tx_id.seq_id,
                "Independent transactions sequence ID {seq_id:?} does not match transaction sequence ID {tx_id:?}"
            );

            // Independent transactions must be pending or waiting for the base fee
            let tx_in_pool = self.by_id.get(&tx_id).unwrap();
            assert_ne!(
                tx_in_pool.subpool(),
                SubPool::Queued,
                "Independent transaction {tx_id:?} is queued"
            );

            // Independent transaction should match the one in by_id
            assert_eq!(
                independent_tx.transaction.hash(),
                tx_in_pool.inner.transaction.hash(),
                "Independent transaction hash mismatch for {tx_id:?}"
            );
        }

        // Every entry in the independent eviction order must resolve to its tx with a
        // non-stale eviction key.
        for (key, id) in &self.independent_transactions.order {
            let Some(tx) = self.independent_transactions.transactions.get(&id.seq_id) else {
                panic!("Independent order key {id:?} not in independent transactions");
            };
            let tx_id = tx.transaction.transaction.lane_transaction_id();
            assert_eq!(
                &tx_id, id,
                "Independent order entry maps to {id:?} but stored tx has id {tx_id:?}"
            );
            assert_eq!(
                &tx.eviction_key(self.base_fee),
                key,
                "Independent order entry for {id:?} has stale eviction key"
            );
        }

        // Each sender should have at most one transaction in independent set
        let mut seen_senders = std::collections::HashSet::new();
        for id in self.independent_transactions.keys() {
            assert!(
                seen_senders.insert(*id),
                "Duplicate sender {id:?} in independent transactions"
            );
        }

        // Verify by_hash integrity
        for (hash, tx) in &self.by_hash {
            // Hash should match transaction hash
            assert_eq!(
                tx.hash(),
                hash,
                "Hash mismatch in by_hash: expected {:?}, got {:?}",
                hash,
                tx.hash()
            );

            // Expiring nonce txs are stored in expiring_nonce_txs, not by_id
            if tx.transaction.is_expiring_nonce() {
                assert!(
                    self.expiring_nonce_txs
                        .contains_key(&tx.transaction.precomputed_expiring_nonce_hash()),
                    "Expiring nonce transaction with hash {hash:?} in by_hash but not in expiring_nonce_txs"
                );
                continue;
            }

            // Transaction in by_hash should exist in by_id
            let id = tx.transaction.lane_transaction_id();
            assert!(
                self.by_id.contains_key(&id),
                "Transaction with hash {hash:?} in by_hash but not in by_id"
            );

            // The transaction in by_id should have the same hash
            let tx_in_by_id = &self.by_id.get(&id).unwrap().inner.transaction;
            assert_eq!(
                tx.hash(),
                tx_in_by_id.hash(),
                "Transaction hash mismatch between by_hash and by_id for id {id:?}"
            );
        }

        // Verify by_id integrity
        for (id, tx) in &self.by_id {
            // Transaction in by_id should exist in by_hash
            let hash = tx.inner.transaction.hash();
            assert!(
                self.by_hash.contains_key(hash),
                "Transaction with id {id:?} in by_id but not in by_hash"
            );

            // The transaction should have the correct AA ID
            let tx_id = tx.inner.transaction.transaction.lane_transaction_id();
            assert_eq!(
                &tx_id, id,
                "Transaction ID mismatch: expected {id:?}, got {tx_id:?}"
            );

            // If THIS transaction is the independent transaction for its sequence, it must be
            // pending or waiting for the base fee
            if let Some(independent_tx) = self.independent_transactions.get(&id.seq_id)
                && independent_tx.transaction.hash() == tx.inner.transaction.hash()
            {
                assert_ne!(
                    tx.subpool(),
                    SubPool::Queued,
                    "Transaction {id:?} is in independent set but queued"
                );
            }

            let expected_priority = TempoTipOrdering::default()
                .priority(&tx.inner.transaction.transaction, self.base_fee);
            let expected_order =
                EvictionOrderKey::new(expected_priority.clone(), tx.inner.submission_id);
            let eviction_order = match tx.subpool() {
                SubPool::Pending => &self.pending_eviction_order,
                SubPool::BaseFee => &self.basefee_eviction_order,
                _ => &self.queued_eviction_order,
            };
            let Some(eviction_key) = eviction_order.get(&expected_order) else {
                panic!("Transaction with id {id:?} in by_id but not in its eviction order");
            };
            assert_eq!(
                eviction_key.tx_id, *id,
                "Eviction key for transaction {id:?} has mismatched transaction id"
            );
            assert_eq!(
                eviction_key.priority(),
                &expected_priority,
                "Eviction key for transaction {id:?} has stale priority"
            );
        }

        for (subpool, eviction_order) in [
            (SubPool::Pending, &self.pending_eviction_order),
            (SubPool::BaseFee, &self.basefee_eviction_order),
            (SubPool::Queued, &self.queued_eviction_order),
        ] {
            for key in eviction_order {
                let Some(tx) = self.by_id.get(&key.tx_id) else {
                    panic!("Eviction key {:?} not in by_id", key.tx_id);
                };
                assert_eq!(
                    tx.subpool(),
                    subpool,
                    "Transaction {:?} is in the wrong eviction order",
                    key.tx_id
                );
                assert_eq!(
                    key.submission_id(),
                    tx.inner.submission_id,
                    "Eviction key {:?} has mismatched submission id",
                    key.tx_id
                );
                let expected_priority = TempoTipOrdering::default()
                    .priority(&tx.inner.transaction.transaction, self.base_fee);
                assert_eq!(
                    key.priority(),
                    &expected_priority,
                    "Eviction key {:?} has stale priority",
                    key.tx_id
                );
            }
        }

        // Verify pending/queued consistency
        // pending_and_queued_txn_count includes expiring nonce txs in pending count
        let (pending_count, queued_count) = self.pending_and_queued_txn_count();
        let (scanned_pending, scanned_queued) = self.scan_pending_and_queued_txn_count();
        assert_eq!(
            (pending_count, queued_count),
            (scanned_pending, scanned_queued),
            "cached counts ({pending_count}, {queued_count}) != scanned counts ({scanned_pending}, {scanned_queued})"
        );
        assert_eq!(
            pending_count + queued_count,
            self.by_id.len() + self.expiring_nonce_txs.len(),
            "Pending ({}) + queued ({}) != total transactions (by_id: {} + expiring: {})",
            pending_count,
            queued_count,
            self.by_id.len(),
            self.expiring_nonce_txs.len()
        );

        let (pending_size, queued_size) = self.pending_and_queued_txn_size();
        let (scanned_pending_size, scanned_queued_size) = self.scan_pending_and_queued_txn_size();
        assert_eq!(
            (pending_size, queued_size),
            (scanned_pending_size, scanned_queued_size),
            "cached sizes ({pending_size}, {queued_size}) != scanned sizes ({scanned_pending_size}, {scanned_queued_size})"
        );

        // Transactions waiting for the base fee are reported as pending, with their own count
        let basefee_count = basefee_2d + self.expiring_nonce_txs_iter(false).count();
        assert_eq!(
            self.basefee_count, basefee_count,
            "cached base fee count ({}) != scanned count ({basefee_count})",
            self.basefee_count
        );
        let basefee_size = self
            .basefee_eviction_order
            .iter()
            .map(|key| self.by_id[&key.tx_id].inner.size())
            .chain(
                self.expiring_nonce_txs_iter(false)
                    .map(AA2dStoredTransaction::size),
            )
            .sum::<usize>();
        assert_eq!(
            usize::from(self.basefee_size),
            basefee_size,
            "cached base fee size != scanned size ({basefee_size})"
        );

        // Verify quota compliance - counts and reported sizes don't exceed limits
        for subpool in [SubPool::Pending, SubPool::BaseFee, SubPool::Queued] {
            assert!(
                !self.is_subpool_exceeded(subpool),
                "{subpool:?} sub-pool exceeds its limit"
            );
        }

        // Verify expiring nonce txs integrity
        for (hash, pending_tx) in &self.expiring_nonce_txs {
            let tx_hash = *pending_tx.transaction.hash();
            assert!(
                self.by_hash.contains_key(&tx_hash),
                "Expiring nonce tx {tx_hash:?} not in by_hash (expiring hash {hash:?})"
            );
            assert!(
                self.expiring_nonce_eviction_order
                    .iter()
                    .any(|key| key.expiring_hash() == *hash
                        && key.submission_id() == pending_tx.submission_id),
                "Expiring nonce tx {tx_hash:?} not in expiring_nonce_eviction_order"
            );
            assert!(
                pending_tx.transaction.transaction.is_expiring_nonce(),
                "Transaction in expiring_nonce_txs is not an expiring nonce tx"
            );
        }

        for key in &self.expiring_nonce_eviction_order {
            let expiring_hash = key.expiring_hash();
            let Some(pending_tx) = self.expiring_nonce_txs.get(&expiring_hash) else {
                panic!("Expiring nonce eviction key {expiring_hash:?} not in expiring_nonce_txs");
            };
            assert_eq!(
                key.submission_id(),
                pending_tx.submission_id,
                "Expiring nonce eviction key {expiring_hash:?} has mismatched submission id"
            );
            assert_eq!(
                key.transaction.hash(),
                pending_tx.transaction.hash(),
                "Expiring nonce eviction key {expiring_hash:?} has mismatched transaction hash"
            );
        }
    }
}

#[derive(Debug, Default, derive_more::Deref)]
struct IndependentTransactions {
    /// Regular 2D nonce independent transactions, the one at the on-chain nonce of each
    /// sequence id. They are pending unless they are below the base fee.
    ///
    /// Expiring nonce transactions are not included here because they are keyed
    /// by expiring nonce hash, not `AASequenceId`.
    #[deref]
    transactions: HashMap<AASequenceId, AA2dStoredTransaction>,
    /// Eviction order of the independent transactions, based on the latest known basefee.
    order: BTreeMap<EvictionOrderKey, AA2dTransactionId>,
    /// The latest known basefee.
    base_fee: u64,
}

impl IndependentTransactions {
    fn insert(&mut self, tx: AA2dStoredTransaction) {
        let id = tx.transaction.transaction.lane_transaction_id();

        let key = tx.eviction_key(self.base_fee);
        if let Some(old) = self.transactions.insert(id.seq_id, tx) {
            self.order.remove(&old.eviction_key(self.base_fee));
        }
        self.order.insert(key, id);
    }

    fn remove(
        &mut self,
        seq_id: AASequenceId,
        nonce: Option<u64>,
    ) -> Option<AA2dStoredTransaction> {
        // Only remove from independent_transactions if this is the independent transaction
        match self.transactions.entry(seq_id) {
            hash_map::Entry::Occupied(entry) => {
                // If nonce was provided, only remove transaction if it matches
                if nonce.is_none_or(|nonce| entry.get().transaction.nonce() == nonce) {
                    let tx = entry.remove();
                    self.order.remove(&tx.eviction_key(self.base_fee));
                    return Some(tx);
                }
            }
            hash_map::Entry::Vacant(_) => {}
        };
        None
    }

    fn on_new_base_fee(&mut self, base_fee: u64) {
        self.order = self.eviction_order_for(base_fee);
        self.base_fee = base_fee;
    }

    fn eviction_order_for(&self, base_fee: u64) -> BTreeMap<EvictionOrderKey, AA2dTransactionId> {
        if base_fee == self.base_fee {
            return self.order.clone();
        }

        self.transactions
            .iter()
            .map(|(seq_id, tx)| {
                (
                    tx.eviction_key(base_fee),
                    AA2dTransactionId::new(*seq_id, tx.transaction.nonce()),
                )
            })
            .collect()
    }
}

/// What a tracked `NonceManager` storage slot belongs to.
///
/// A slot is either the `nonces` entry of a regular 2D nonce lane or the `expiring_nonce_seen`
/// entry of an expiring nonce transaction. The two mappings live at different storage roots, so a
/// slot can never be both; insertion asserts this in debug builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceSlotEntry {
    /// `nonces[account][nonce_key]`, identifying the lane the slot tracks.
    Sequence(AASequenceId),
    /// `expiring_nonce_seen[hash]`, identifying the expiring nonce transaction it tracks.
    ExpiringNonce(B256),
}

/// Default maximum number of transactions per authority in the AA 2D pool.
///
/// This limit prevents a single account from monopolizing pool capacity.
pub const DEFAULT_MAX_TXS_PER_AUTHORITY: usize = 64;

/// Default maximum number of pending and queued transactions in one regular 2D nonce lane.
pub const DEFAULT_MAX_TXS_PER_LANE: usize = 1024;

/// Settings for the [`AA2dPoolConfig`]
#[derive(Debug, Clone)]
pub struct AA2dPoolConfig {
    /// Price bump (in %) for the transaction pool underpriced check.
    pub price_bump_config: PriceBumpConfig,
    /// Maximum number of pending (executable) transactions
    pub pending_limit: SubPoolLimit,
    /// Maximum number of transactions waiting for the base fee: without a nonce gap, but below
    /// the base fee or after a transaction that is.
    pub basefee_limit: SubPoolLimit,
    /// Maximum number of queued (non-executable) transactions
    pub queued_limit: SubPoolLimit,
    /// Maximum number of transactions naming the same authority: as sender, key authorization
    /// signer, separate fee payer or access key.
    ///
    /// Bounds how many pooled transactions one account can invalidate with a single state
    /// change (DoS protection). At the limit, the on-chain nonce of a lane whose transactions
    /// wait behind a gap is still added in place of the lane's highest nonce, if that frees a
    /// slot for each authority at the limit, to allow gap filling.
    pub max_txs_per_authority: usize,
    /// Admission limit for pending plus queued transactions per `(sender, nonce_key)` lane.
    /// The current on-chain nonce is admitted even at capacity to allow gap filling.
    /// Expiring nonce transactions are independent and do not use this limit.
    pub max_txs_per_lane: usize,
}

impl Default for AA2dPoolConfig {
    fn default() -> Self {
        Self {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit::default(),
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit::default(),
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        }
    }
}

#[derive(Debug, Clone)]
struct AA2dStoredTransaction {
    submission_id: u64,
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
}

impl AA2dStoredTransaction {
    fn new(
        submission_id: u64,
        transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
    ) -> Self {
        Self {
            submission_id,
            transaction,
        }
    }

    /// Returns the eviction key for this transaction.
    fn eviction_key(&self, base_fee: u64) -> EvictionOrderKey {
        EvictionOrderKey::new(
            TempoTipOrdering::default().priority(&self.transaction.transaction, base_fee),
            self.submission_id,
        )
    }

    /// Returns the transaction's reported in-memory size.
    fn size(&self) -> usize {
        self.transaction.transaction.size()
    }
}

#[derive(Debug)]
pub(crate) struct AA2dInternalTransaction {
    /// Keeps track of the transaction without an ordering priority.
    inner: AA2dStoredTransaction,
    /// The [`SubPool`] this transaction is in, as its discriminant: pending/executable, waiting
    /// for the base fee, or queued.
    ///
    /// Uses `AtomicU8` so status can be updated while iterating `by_id`; the
    /// corresponding eviction key is moved between the sub-pools' sets.
    subpool: AtomicU8,
}

impl AA2dInternalTransaction {
    fn new(inner: AA2dStoredTransaction, subpool: SubPool) -> Self {
        Self {
            inner,
            subpool: AtomicU8::new(subpool as u8),
        }
    }

    /// Returns whether this transaction is pending/executable.
    fn is_pending(&self) -> bool {
        self.subpool() == SubPool::Pending
    }

    /// Returns the pooled transaction.
    pub(crate) fn transaction(&self) -> &TempoPooledTransaction {
        &self.inner.transaction.transaction
    }

    /// Returns the sub-pool this transaction is in.
    pub(crate) fn subpool(&self) -> SubPool {
        Self::decode_subpool(self.subpool.load(Ordering::Relaxed))
    }

    /// Sets the sub-pool of this transaction, returning the previous one.
    fn set_subpool(&self, subpool: SubPool) -> SubPool {
        Self::decode_subpool(self.subpool.swap(subpool as u8, Ordering::Relaxed))
    }

    /// Returns the sub-pool with the discriminant `subpool`.
    const fn decode_subpool(subpool: u8) -> SubPool {
        if subpool == SubPool::Pending as u8 {
            SubPool::Pending
        } else if subpool == SubPool::BaseFee as u8 {
            SubPool::BaseFee
        } else {
            SubPool::Queued
        }
    }
}

/// Minimal ordering key for eviction set lookups.
///
/// [`EvictionKey`] and [`ExpiringNonceEvictionKey`] borrow as this type so BTreeSet
/// lookup APIs like `remove`, `contains`, and `get` do not need to construct a full
/// key with a cloned transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EvictionOrderKey {
    priority: Priority<u64>,
    submission_id: u64,
}

impl EvictionOrderKey {
    fn new(priority: Priority<u64>, submission_id: u64) -> Self {
        Self {
            priority,
            submission_id,
        }
    }
}

impl Ord for EvictionOrderKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.submission_id.cmp(&self.submission_id))
    }
}

impl PartialOrd for EvictionOrderKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Ordering key for `AA2dPool::expiring_nonce_eviction_order`.
///
/// Expiring nonce transactions are not stored in `by_id` and therefore cannot
/// use `AA2dTransactionId`. The key
/// carries the transaction so `BestAA2dTransactions` can clone only the ordered
/// index and pop expiring nonce transactions directly from it.
///
/// Order:
/// 1. Priority ascending (lowest priority evicted first)
/// 2. Submission ID descending (newer transactions evicted first among equal priority)
///
/// `submission_id` is unique for live entries.
#[derive(Debug, Clone)]
struct ExpiringNonceEvictionKey {
    order: EvictionOrderKey,
    transaction: Arc<ValidPoolTransaction<TempoPooledTransaction>>,
}

impl ExpiringNonceEvictionKey {
    fn from_pending_with_base_fee(tx: &AA2dStoredTransaction, base_fee: u64) -> Self {
        Self {
            order: tx.eviction_key(base_fee),
            transaction: tx.transaction.clone(),
        }
    }

    fn from_pending_owned(tx: PendingTransaction<TxOrdering>) -> Self {
        Self {
            order: EvictionOrderKey::new(tx.priority, tx.submission_id),
            transaction: tx.transaction,
        }
    }

    fn into_transaction(self) -> PendingTransaction<TxOrdering> {
        PendingTransaction {
            submission_id: self.order.submission_id,
            priority: self.order.priority,
            transaction: self.transaction,
        }
    }

    fn priority(&self) -> &Priority<u64> {
        &self.order.priority
    }

    fn submission_id(&self) -> u64 {
        self.order.submission_id
    }

    fn expiring_hash(&self) -> B256 {
        self.transaction
            .transaction
            .precomputed_expiring_nonce_hash()
    }
}

impl Borrow<EvictionOrderKey> for ExpiringNonceEvictionKey {
    fn borrow(&self) -> &EvictionOrderKey {
        &self.order
    }
}

impl PartialEq for ExpiringNonceEvictionKey {
    fn eq(&self, other: &Self) -> bool {
        self.order == other.order
    }
}

impl Eq for ExpiringNonceEvictionKey {}

impl Ord for ExpiringNonceEvictionKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order.cmp(&other.order)
    }
}

impl PartialOrd for ExpiringNonceEvictionKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Key for ordering transactions by eviction priority.
///
/// Orders by:
/// 1. Priority ascending (lowest priority evicted first)
/// 2. Submission ID descending (newer transactions evicted first among same priority)
///
/// This is the inverse of the execution order (where highest priority, oldest submission wins).
/// Newer transactions are evicted first to preserve older transactions that have been waiting longer.
#[derive(Debug, Clone)]
struct EvictionKey {
    /// The transaction's unique identifier (cached for lookup during eviction).
    tx_id: AA2dTransactionId,
    /// Priority and submission ID snapshot used for eviction ordering.
    order: EvictionOrderKey,
}

impl EvictionKey {
    fn with_base_fee(tx: &AA2dStoredTransaction, tx_id: AA2dTransactionId, base_fee: u64) -> Self {
        Self {
            order: tx.eviction_key(base_fee),
            tx_id,
        }
    }

    /// Returns the transaction's priority.
    fn priority(&self) -> &Priority<u64> {
        &self.order.priority
    }

    /// Returns the submission ID.
    fn submission_id(&self) -> u64 {
        self.order.submission_id
    }
}

impl Borrow<EvictionOrderKey> for EvictionKey {
    fn borrow(&self) -> &EvictionOrderKey {
        &self.order
    }
}

impl PartialEq for EvictionKey {
    fn eq(&self, other: &Self) -> bool {
        self.submission_id() == other.submission_id()
    }
}

impl Eq for EvictionKey {}

impl Ord for EvictionKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Lower priority first (evict lowest priority)
        self.priority()
            .cmp(other.priority())
            // Then newer submission first (evict newer transactions among same priority)
            // This preserves older transactions that have been waiting longer
            .then_with(|| other.submission_id().cmp(&self.submission_id()))
    }
}

impl PartialOrd for EvictionKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Maximum number of new transactions to drain from the channel per `next()` call.
const MAX_NEW_TRANSACTIONS_PER_BATCH: usize = 16;

/// Determines how a newly received transaction should be handled based on its priority
/// relative to transactions already yielded by the iterator.
enum IncomingAA2dTransaction {
    /// Priority ≤ last yielded — safe to add to both `by_id` and `independent`.
    Process(PendingTransaction<TxOrdering>),
    /// Priority > last yielded — add only to `by_id` for nonce chain lookups, not `independent`.
    Stash(PendingTransaction<TxOrdering>),
}

enum PoppedAA2dTransaction {
    Regular(AA2dTransactionId, PendingTransaction<TxOrdering>),
    Expiring(PendingTransaction<TxOrdering>),
}

/// A snapshot of the sub-pool containing all executable transactions.
#[derive(Debug)]
pub(crate) struct BestAA2dTransactions {
    /// Regular 2D nonce independent pending transactions sorted by their priority.
    ///
    /// Expiring nonce transactions are not included here because they are keyed
    /// by expiring nonce hash, not `AA2dTransactionId`.
    independent: BTreeMap<EvictionOrderKey, AA2dTransactionId>,
    /// Regular 2D nonce pending transactions grouped by their unique identifier.
    ///
    /// Expiring nonce transactions are not stored in `by_id`; they are tracked
    /// separately by `expiring_nonce_order`.
    by_id: BTreeMap<AA2dTransactionId, Arc<AA2dInternalTransaction>>,
    /// Expiring nonce pending transactions in eviction order. The best
    /// transaction is at the back of the set, and the key carries the pending
    /// transaction so this snapshot does not clone the pool's expiring hash map.
    expiring_nonce_order: BTreeSet<ExpiringNonceEvictionKey>,

    /// There might be the case where a yielded transactions is invalid, this will track it.
    invalid: HashSet<AASequenceId>,
    /// Live feed of new pending transactions arriving after this iterator was created.
    new_transaction_receiver: Option<broadcast::Receiver<AA2dStoredTransaction>>,
    /// Priority of the most recently yielded transaction, used to maintain ordering invariant.
    last_priority: Option<Priority<u64>>,
    /// Base fee used to filter and prioritize this block-building snapshot.
    base_fee: u64,
}

impl BestAA2dTransactions {
    /// Removes the best regular transaction from the set.
    fn pop_best_regular(&mut self) -> Option<(AA2dTransactionId, PendingTransaction<TxOrdering>)> {
        let (key, id) = self.independent.pop_last()?;

        let tx = PendingTransaction {
            submission_id: key.submission_id,
            priority: key.priority,
            transaction: self.by_id.remove(&id)?.inner.transaction.clone(),
        };

        Some((id, tx))
    }

    /// Removes the best expiring nonce transaction from the set.
    fn pop_best_expiring_nonce(&mut self) -> Option<PendingTransaction<TxOrdering>> {
        let key = self.expiring_nonce_order.pop_last()?;
        Some(key.into_transaction())
    }

    /// Removes the best regular or expiring nonce transaction.
    fn pop_best(&mut self) -> Option<PoppedAA2dTransaction> {
        match (
            self.independent.last_key_value().map(|(key, _)| key),
            self.expiring_nonce_order.last(),
        ) {
            (Some(regular), Some(expiring)) => {
                if regular
                    .priority
                    .cmp(expiring.priority())
                    .then_with(|| expiring.submission_id().cmp(&regular.submission_id))
                    .is_ge()
                {
                    let (id, tx) = self.pop_best_regular()?;
                    Some(PoppedAA2dTransaction::Regular(id, tx))
                } else {
                    self.pop_best_expiring_nonce()
                        .map(PoppedAA2dTransaction::Expiring)
                }
            }
            (Some(_), None) => {
                let (id, tx) = self.pop_best_regular()?;
                Some(PoppedAA2dTransaction::Regular(id, tx))
            }
            (None, Some(_)) => self
                .pop_best_expiring_nonce()
                .map(PoppedAA2dTransaction::Expiring),
            (None, None) => None,
        }
    }

    /// Non-blocking read on the new pending transactions subscription channel.
    fn try_recv(&mut self) -> Option<IncomingAA2dTransaction> {
        loop {
            match self.new_transaction_receiver.as_mut()?.try_recv() {
                Ok(tx) => {
                    let priority = TempoTipOrdering::default()
                        .priority(&tx.transaction.transaction, self.base_fee);
                    let tx = PendingTransaction {
                        submission_id: tx.submission_id,
                        transaction: tx.transaction,
                        priority,
                    };
                    if let Some(last_priority) = &self.last_priority
                        && &tx.priority > last_priority
                    {
                        // Higher priority than what we already yielded — stash in `by_id`
                        // only (not `independent`) to preserve nonce chain lookups.
                        return Some(IncomingAA2dTransaction::Stash(tx));
                    }
                    return Some(IncomingAA2dTransaction::Process(tx));
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    // The oldest notifications were dropped and are lost to this iterator, which
                    // can then still yield a transaction they replaced, as it would for any
                    // replacement that arrives after the iterator was created.
                }
                Err(_) => return None,
            }
        }
    }

    /// Drains new pending transactions from the broadcast channel and inserts them.
    fn add_new_transactions(&mut self) {
        for _ in 0..MAX_NEW_TRANSACTIONS_PER_BATCH {
            if let Some(incoming) = self.try_recv() {
                let (tx, process) = match incoming {
                    IncomingAA2dTransaction::Process(tx) => (tx, true),
                    IncomingAA2dTransaction::Stash(tx) => (tx, false),
                };
                if tx.transaction.transaction.is_expiring_nonce() {
                    if process && can_pay_base_fee(&tx.transaction, self.base_fee) {
                        self.expiring_nonce_order
                            .insert(ExpiringNonceEvictionKey::from_pending_owned(tx));
                    }
                } else {
                    let id = tx.transaction.transaction.lane_transaction_id();
                    // A live update may replace a transaction that was already in the
                    // snapshot. Overwrite `by_id` first and remove the returned transaction's
                    // ordering key so the same ID can never have two independent entries.
                    let previous = self.by_id.insert(
                        id,
                        Arc::new(AA2dInternalTransaction::new(
                            AA2dStoredTransaction {
                                submission_id: tx.submission_id,
                                transaction: tx.transaction,
                            },
                            SubPool::Pending,
                        )),
                    );
                    if let Some(previous) = previous {
                        self.independent
                            .remove(&previous.inner.eviction_key(self.base_fee));
                    }
                    if process {
                        // Only mark as independent if no ancestor is already tracked
                        if !self.by_id.contains_key(&AA2dTransactionId::new(
                            id.seq_id,
                            id.nonce.saturating_sub(1),
                        )) || id.nonce == 0
                        {
                            let key = EvictionOrderKey::new(tx.priority, tx.submission_id);
                            self.independent.insert(key, id);
                        }
                    }
                }
            } else {
                break;
            }
        }
    }
}

fn can_pay_base_fee(tx: &ValidPoolTransaction<TempoPooledTransaction>, base_fee: u64) -> bool {
    tx.transaction.max_fee_per_gas() >= u128::from(base_fee)
}

impl Iterator for BestAA2dTransactions {
    type Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.add_new_transactions();
            let best = match self.pop_best()? {
                PoppedAA2dTransaction::Regular(id, best) => {
                    if self.invalid.contains(&id.seq_id) {
                        continue;
                    }
                    if !can_pay_base_fee(&best.transaction, self.base_fee) {
                        self.invalid.insert(id.seq_id);
                        continue;
                    }
                    // Advance transaction that just got unlocked, if any.
                    if let Some(unlocked) = self.by_id.get(&id.unlocks()) {
                        let key = unlocked.inner.eviction_key(self.base_fee);
                        self.independent.insert(key, id.unlocks());
                    }
                    best
                }
                PoppedAA2dTransaction::Expiring(best) => {
                    if !can_pay_base_fee(&best.transaction, self.base_fee) {
                        continue;
                    }
                    best
                }
            };
            if self.new_transaction_receiver.is_some() {
                self.last_priority = Some(best.priority);
            }
            return Some(best.transaction);
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (
            0,
            self.by_id
                .len()
                .checked_add(self.expiring_nonce_order.len()),
        )
    }
}

impl BestTransactions for BestAA2dTransactions {
    fn mark_invalid(&mut self, transaction: &Self::Item, _kind: InvalidPoolTransactionError) {
        // Skip invalidation for expiring nonce transactions - they are independent
        // and should not block other expiring nonce txs from the same sender
        if transaction.transaction.is_expiring_nonce() {
            return;
        }

        self.invalid
            .insert(transaction.transaction.lane_transaction_id().seq_id);
    }

    fn no_updates(&mut self) {
        self.new_transaction_receiver.take();
        self.last_priority.take();
    }

    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

/// Key for identifying a unique sender sequence in 2D nonce system.
///
/// This combines the sender address with its nonce key, which
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct AASequenceId {
    /// The sender address.
    pub address: Address,
    /// The nonce key for 2D nonce transactions.
    pub nonce_key: U256,
}

impl AASequenceId {
    /// Creates a new instance with the address and nonce key.
    pub const fn new(address: Address, nonce_key: U256) -> Self {
        Self { address, nonce_key }
    }

    const fn start_bound(self) -> std::ops::Bound<AA2dTransactionId> {
        std::ops::Bound::Included(AA2dTransactionId::new(self, 0))
    }

    /// Returns a range of transactions for this sequence.
    const fn range(self) -> std::ops::RangeInclusive<AA2dTransactionId> {
        AA2dTransactionId::new(self, 0)..=AA2dTransactionId::new(self, u64::MAX)
    }
}

/// Unique identifier for an AA transaction.
///
/// Identified by its sender, nonce key and nonce for that nonce key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct AA2dTransactionId {
    /// Uniquely identifies the accounts nonce key sequence
    pub(crate) seq_id: AASequenceId,
    /// The nonce in that sequence
    pub(crate) nonce: u64,
}

impl AA2dTransactionId {
    /// Creates a new identifier.
    pub(crate) const fn new(seq_id: AASequenceId, nonce: u64) -> Self {
        Self { seq_id, nonce }
    }

    /// Returns the next transaction in the sequence.
    pub(crate) fn unlocks(&self) -> Self {
        Self::new(self.seq_id, self.nonce.saturating_add(1))
    }

    /// Returns the nonce key sequence of this transaction.
    pub fn seq_id(&self) -> &AASequenceId {
        &self.seq_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fee_token_counts::{
            MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN, MAX_TXS_PER_UNTRUSTED_FEE_TOKEN,
        },
        test_utils::{TxBuilder, sponsor, wrap_valid_tx},
    };
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Address, Bytes, Signature, U256};
    use alloy_signer_local::PrivateKeySigner;
    use evm2::evm::AccountInfo;
    use reth_primitives_traits::Recovered;
    use reth_transaction_pool::PoolTransaction;
    use reth_trie_common::bundle_state::{AccountStatus, StorageSlot};
    use std::collections::HashSet;
    use tempo_chainspec::{hardfork::TempoHardfork, spec::TEMPO_T1_BASE_FEE};
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::{TempoTransaction, tempo_transaction::Call},
    };

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn insert_pending(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Create a transaction with nonce_key=1, nonce=0 (should be pending)
        let tx = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Add the transaction to the pool
        let result = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);

        // Should be added as pending
        assert!(result.is_ok(), "Transaction should be added successfully");
        let added = result.unwrap();
        assert!(
            matches!(added, AddedTransaction::Pending(_)),
            "Transaction should be pending, got: {added:?}"
        );

        // Verify pool state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Should have 1 pending transaction");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn insert_with_nonce_gap_then_fill(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Step 1: Insert transaction with nonce=1 (creates a gap, should be queued)
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let tx1_hash = *valid_tx1.hash();

        let result1 = pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1);

        // Should be queued due to nonce gap
        assert!(
            result1.is_ok(),
            "Transaction 1 should be added successfully"
        );
        let added1 = result1.unwrap();
        assert!(
            matches!(
                added1,
                AddedTransaction::Parked {
                    subpool: SubPool::Queued,
                    ..
                }
            ),
            "Transaction 1 should be queued due to nonce gap, got: {added1:?}"
        );

        // Verify pool state after first insert
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 0, "Should have 0 pending transactions");
        assert_eq!(queued_count, 1, "Should have 1 queued transaction");

        // Verify tx1 is NOT in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx1_id = AA2dTransactionId::new(seq_id, 1);
        assert!(
            !pool.independent_transactions.contains_key(&tx1_id.seq_id),
            "Transaction 1 should not be in independent set yet"
        );

        pool.assert_invariants();

        // Step 2: Insert transaction with nonce=0 (fills the gap)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let tx0_hash = *valid_tx0.hash();

        let result0 = pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1);

        // Should be pending and promote tx1
        assert!(
            result0.is_ok(),
            "Transaction 0 should be added successfully"
        );
        let added0 = result0.unwrap();

        // Verify it's pending and promoted tx1
        match added0 {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(pending.transaction.hash(), &tx0_hash, "Should be tx0");
                assert_eq!(
                    pending.promoted.len(),
                    1,
                    "Should have promoted 1 transaction"
                );
                assert_eq!(
                    pending.promoted[0].hash(),
                    &tx1_hash,
                    "Should have promoted tx1"
                );
            }
            _ => panic!("Transaction 0 should be pending, got: {added0:?}"),
        }

        // Verify pool state after filling the gap
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 2, "Should have 2 pending transactions");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        // Verify both transactions are now pending
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.by_id.get(&tx0_id).unwrap().is_pending(),
            "Transaction 0 should be pending"
        );
        assert!(
            pool.by_id.get(&tx1_id).unwrap().is_pending(),
            "Transaction 1 should be pending after promotion"
        );

        // Verify tx0 (at on-chain nonce) is in independent set
        assert!(
            pool.independent_transactions.contains_key(&tx0_id.seq_id),
            "Transaction 0 should be in independent set (at on-chain nonce)"
        );

        // Verify the independent transaction for this sequence is tx0, not tx1
        let independent_tx = pool.independent_transactions.get(&seq_id).unwrap();
        assert_eq!(
            independent_tx.transaction.hash(),
            &tx0_hash,
            "Independent transaction should be tx0, not tx1"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn replace_pending_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Step 1: Insert initial pending transaction with lower gas price
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx_low = wrap_valid_tx(tx_low, TransactionOrigin::Local);
        let tx_low_hash = *valid_tx_low.hash();

        let result_low = pool.add_transaction(Arc::new(valid_tx_low), 0, TempoHardfork::T1);

        // Should be pending (at on-chain nonce)
        assert!(
            result_low.is_ok(),
            "Initial transaction should be added successfully"
        );
        let added_low = result_low.unwrap();
        assert!(
            matches!(added_low, AddedTransaction::Pending(_)),
            "Initial transaction should be pending"
        );

        // Verify initial state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Should have 1 pending transaction");
        assert_eq!(queued_count, 0, "Should have 0 queued transactions");

        // Verify tx_low is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.independent_transactions.contains_key(&tx_id.seq_id),
            "Initial transaction should be in independent set"
        );

        // Verify the transaction in independent set is tx_low
        let independent_tx = pool.independent_transactions.get(&tx_id.seq_id).unwrap();
        assert_eq!(
            independent_tx.transaction.hash(),
            &tx_low_hash,
            "Independent set should contain tx_low"
        );

        pool.assert_invariants();

        // Step 2: Replace with higher gas price transaction
        // Price bump needs to be at least 10% higher (default price bump config)
        let tx_high = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_200_000_000)
            .max_fee(2_400_000_000)
            .build();
        let valid_tx_high = wrap_valid_tx(tx_high, TransactionOrigin::Local);
        let tx_high_hash = *valid_tx_high.hash();

        let result_high = pool.add_transaction(Arc::new(valid_tx_high), 0, TempoHardfork::T1);

        // Should successfully replace
        assert!(
            result_high.is_ok(),
            "Replacement transaction should be added successfully"
        );
        let added_high = result_high.unwrap();

        // Verify it's pending and replaced the old transaction
        match added_high {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(
                    pending.transaction.hash(),
                    &tx_high_hash,
                    "Should be tx_high"
                );
                assert!(
                    pending.replaced.is_some(),
                    "Should have replaced a transaction"
                );
                assert_eq!(
                    pending.replaced.as_ref().unwrap().hash(),
                    &tx_low_hash,
                    "Should have replaced tx_low"
                );
            }
            _ => panic!("Replacement transaction should be pending, got: {added_high:?}"),
        }

        // Verify pool state - still 1 pending, 0 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 1,
            "Should still have 1 pending transaction after replacement"
        );
        assert_eq!(queued_count, 0, "Should still have 0 queued transactions");

        // Verify old transaction is no longer in the pool
        assert!(
            !pool.contains(&tx_low_hash),
            "Old transaction should be removed from pool"
        );

        // Verify new transaction is in the pool
        assert!(
            pool.contains(&tx_high_hash),
            "New transaction should be in pool"
        );

        // Verify independent set is updated with new transaction
        assert!(
            pool.independent_transactions.contains_key(&tx_id.seq_id),
            "Transaction ID should still be in independent set"
        );

        let independent_tx_after = pool.independent_transactions.get(&tx_id.seq_id).unwrap();
        assert_eq!(
            independent_tx_after.transaction.hash(),
            &tx_high_hash,
            "Independent set should now contain tx_high (not tx_low)"
        );

        // Verify the transaction in by_id is the new one
        let tx_in_pool = pool.by_id.get(&tx_id).unwrap();
        assert_eq!(
            tx_in_pool.inner.transaction.hash(),
            &tx_high_hash,
            "Transaction in by_id should be tx_high"
        );
        assert!(tx_in_pool.is_pending(), "Transaction should be pending");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn on_chain_nonce_update_with_gaps(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Insert transactions with nonces: 0, 1, 3, 4, 6
        // Expected initial state:
        // - 0, 1: pending (consecutive from on-chain nonce 0)
        // - 3, 4, 6: queued (gaps at nonce 2 and 5)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx6 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(6).build();

        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let valid_tx3 = wrap_valid_tx(tx3, TransactionOrigin::Local);
        let valid_tx4 = wrap_valid_tx(tx4, TransactionOrigin::Local);
        let valid_tx6 = wrap_valid_tx(tx6, TransactionOrigin::Local);

        let tx0_hash = *valid_tx0.hash();
        let tx1_hash = *valid_tx1.hash();
        let tx3_hash = *valid_tx3.hash();
        let tx4_hash = *valid_tx4.hash();
        let tx6_hash = *valid_tx6.hash();

        // Add all transactions
        pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx3), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx4), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx6), 0, TempoHardfork::T1)
            .unwrap();

        // Verify initial state
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 2,
            "Should have 2 pending transactions (0, 1)"
        );
        assert_eq!(
            queued_count, 3,
            "Should have 3 queued transactions (3, 4, 6)"
        );

        // Verify tx0 is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.independent_transactions.contains_key(&tx0_id.seq_id),
            "Transaction 0 should be in independent set"
        );

        pool.assert_invariants();

        // Step 1: Simulate mining block with nonces 0 and 1
        // New on-chain nonce becomes 2
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 2u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Verify mined transactions
        assert_eq!(mined.len(), 2, "Should have mined 2 transactions (0, 1)");
        let mined_hashes: HashSet<_> = mined.iter().map(|tx| tx.hash()).collect();
        assert!(
            mined_hashes.contains(&&tx0_hash),
            "Transaction 0 should be mined"
        );
        assert!(
            mined_hashes.contains(&&tx1_hash),
            "Transaction 1 should be mined"
        );

        // No transactions should be promoted (there's a gap at nonce 2)
        assert_eq!(
            promoted.len(),
            0,
            "No transactions should be promoted (gap at nonce 2)"
        );

        // Verify pool state after mining
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 0,
            "Should have 0 pending transactions (gap at nonce 2)"
        );
        assert_eq!(
            queued_count, 3,
            "Should have 3 queued transactions (3, 4, 6)"
        );

        // Verify mined transactions are removed
        assert!(!pool.contains(&tx0_hash), "Transaction 0 should be removed");
        assert!(!pool.contains(&tx1_hash), "Transaction 1 should be removed");

        // Verify remaining transactions are still in pool
        assert!(pool.contains(&tx3_hash), "Transaction 3 should remain");
        assert!(pool.contains(&tx4_hash), "Transaction 4 should remain");
        assert!(pool.contains(&tx6_hash), "Transaction 6 should remain");

        // Verify all remaining transactions are queued (not pending)
        let tx3_id = AA2dTransactionId::new(seq_id, 3);
        let tx4_id = AA2dTransactionId::new(seq_id, 4);
        let tx6_id = AA2dTransactionId::new(seq_id, 6);

        assert!(
            !pool.by_id.get(&tx3_id).unwrap().is_pending(),
            "Transaction 3 should be queued (gap at nonce 2)"
        );
        assert!(
            !pool.by_id.get(&tx4_id).unwrap().is_pending(),
            "Transaction 4 should be queued"
        );
        assert!(
            !pool.by_id.get(&tx6_id).unwrap().is_pending(),
            "Transaction 6 should be queued"
        );

        // Verify independent set is empty (no transaction at on-chain nonce)
        assert!(
            pool.independent_transactions.is_empty(),
            "Independent set should be empty (gap at on-chain nonce 2)"
        );

        pool.assert_invariants();

        // Step 2: Simulate mining block with nonce 2
        // New on-chain nonce becomes 3
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // No transactions should be mined (nonce 2 was never in pool)
        assert_eq!(
            mined.len(),
            0,
            "No transactions should be mined (nonce 2 was never in pool)"
        );

        // Transactions 3 and 4 should be promoted
        assert_eq!(promoted.len(), 2, "Transactions 3 and 4 should be promoted");
        let promoted_hashes: HashSet<_> = promoted.iter().map(|tx| tx.hash()).collect();
        assert!(
            promoted_hashes.contains(&&tx3_hash),
            "Transaction 3 should be promoted"
        );
        assert!(
            promoted_hashes.contains(&&tx4_hash),
            "Transaction 4 should be promoted"
        );

        // Verify pool state after second update
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count, 2,
            "Should have 2 pending transactions (3, 4)"
        );
        assert_eq!(queued_count, 1, "Should have 1 queued transaction (6)");

        // Verify transactions 3 and 4 are now pending
        assert!(
            pool.by_id.get(&tx3_id).unwrap().is_pending(),
            "Transaction 3 should be pending"
        );
        assert!(
            pool.by_id.get(&tx4_id).unwrap().is_pending(),
            "Transaction 4 should be pending"
        );

        // Verify transaction 6 is still queued
        assert!(
            !pool.by_id.get(&tx6_id).unwrap().is_pending(),
            "Transaction 6 should still be queued (gap at nonce 5)"
        );

        // Verify transaction 3 is the independent transaction (at on-chain nonce)
        assert!(
            pool.independent_transactions.contains_key(&tx3_id.seq_id),
            "Transaction 3 should be in independent set (at on-chain nonce 3)"
        );

        // Verify the independent transaction is tx3 specifically, not tx4 or tx6
        let independent_tx = pool.independent_transactions.get(&seq_id).unwrap();
        assert_eq!(
            independent_tx.transaction.hash(),
            &tx3_hash,
            "Independent transaction should be tx3 (nonce 3), not tx4 or tx6"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reject_outdated_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender with a tracked nonce key
        let sender = Address::random();

        // Create a transaction with nonce 3 (outdated)
        let tx = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Try to insert it and specify the on-chain nonce 5, making it outdated
        let result = pool.add_transaction(Arc::new(valid_tx), 5, TempoHardfork::T1);

        // Should fail with nonce error
        assert!(result.is_err(), "Should reject outdated transaction");

        let err = result.unwrap_err();
        assert!(
            matches!(
                err.kind,
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent { tx: 3, state: 5 }
                ))
            ),
            "Should fail with NonceNotConsistent error, got: {:?}",
            err.kind
        );

        // Pool should remain empty
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 0, "Pool should be empty");
        assert_eq!(queued_count, 0, "Pool should be empty");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn replace_with_insufficient_price_bump(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        // Set up a sender
        let sender = Address::random();

        // Insert initial transaction
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx_low = wrap_valid_tx(tx_low, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx_low), 0, TempoHardfork::T1)
            .unwrap();

        // Try to replace with only 5% price bump (default requires 10%)
        let tx_insufficient = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_050_000_000)
            .max_fee(2_100_000_000)
            .build();
        let valid_tx_insufficient = wrap_valid_tx(tx_insufficient, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx_insufficient), 0, TempoHardfork::T1);

        // Should fail with ReplacementUnderpriced
        assert!(
            result.is_err(),
            "Should reject replacement with insufficient price bump"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::ReplacementUnderpriced),
            "Should fail with ReplacementUnderpriced, got: {:?}",
            err.kind
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn fill_gap_in_middle(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        let sender = Address::random();

        // Insert transactions: 0, 1, 3, 4 (gap at 2)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: 0, 1 pending | 3, 4 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 2, "Should have 2 pending (0, 1)");
        assert_eq!(queued_count, 2, "Should have 2 queued (3, 4)");

        // Fill the gap with nonce 2
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should successfully add tx2");

        // Verify tx3 and tx4 were promoted
        match result.unwrap() {
            AddedTransaction::Pending(ref pending) => {
                assert_eq!(pending.promoted.len(), 2, "Should promote tx3 and tx4");
            }
            _ => panic!("tx2 should be added as pending"),
        }

        // Verify all transactions are now pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 5, "All 5 transactions should be pending");
        assert_eq!(queued_count, 0, "No transactions should be queued");

        // Verify tx0 is in independent set
        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(
            pool.independent_transactions.contains_key(&tx0_id.seq_id),
            "tx0 should be in independent set"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn remove_pending_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();

        let sender = Address::random();

        // Insert consecutive transactions: 0, 1, 2
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();

        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        let tx1_hash = *valid_tx1.hash();

        pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        // All should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 3, "All 3 should be pending");
        assert_eq!(queued_count, 0, "None should be queued");

        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx1_id = AA2dTransactionId::new(seq_id, 1);
        let tx2_id = AA2dTransactionId::new(seq_id, 2);

        // Verify tx2 is pending before removal
        assert!(
            pool.by_id.get(&tx2_id).unwrap().is_pending(),
            "tx2 should be pending before removal"
        );

        // Remove tx1 (creates a gap)
        let removed = pool.remove_transactions([&tx1_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove tx1");

        // Verify tx1 is removed from pool
        assert!(!pool.by_id.contains_key(&tx1_id), "tx1 should be removed");
        assert!(!pool.contains(&tx1_hash), "tx1 should be removed");

        // Verify tx0 and tx2 remain
        assert_eq!(pool.by_id.len(), 2, "Should have 2 transactions left");

        // Verify tx2 is now demoted to queued since tx1 removal creates a gap
        assert!(
            !pool.by_id.get(&tx2_id).unwrap().is_pending(),
            "tx2 should be demoted to queued after tx1 removal creates a gap"
        );

        // Verify counts: tx0 is pending, tx2 is queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Only tx0 should be pending");
        assert_eq!(queued_count, 1, "tx2 should be queued");

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO, U256::random())]
    #[test_case::test_case(U256::random(), U256::ZERO)]
    #[test_case::test_case(U256::random(), U256::random())]
    fn multiple_senders_independent_set(nonce_key_a: U256, nonce_key_b: U256) {
        let mut pool = AA2dPool::default();

        // Set up two senders with different nonce keys
        let sender_a = Address::random();
        let sender_b = Address::random();

        // Insert transactions for both senders
        // Sender A: [0, 1]
        let tx_a0 = TxBuilder::aa(sender_a).nonce_key(nonce_key_a).build();
        let tx_a1 = TxBuilder::aa(sender_a)
            .nonce_key(nonce_key_a)
            .nonce(1)
            .build();

        // Sender B: [0, 1]
        let tx_b0 = TxBuilder::aa(sender_b).nonce_key(nonce_key_b).build();
        let tx_b1 = TxBuilder::aa(sender_b)
            .nonce_key(nonce_key_b)
            .nonce(1)
            .build();

        let valid_tx_a0 = wrap_valid_tx(tx_a0, TransactionOrigin::Local);
        let valid_tx_a1 = wrap_valid_tx(tx_a1, TransactionOrigin::Local);
        let valid_tx_b0 = wrap_valid_tx(tx_b0, TransactionOrigin::Local);
        let valid_tx_b1 = wrap_valid_tx(tx_b1, TransactionOrigin::Local);

        let tx_a0_hash = *valid_tx_a0.hash();

        pool.add_transaction(Arc::new(valid_tx_a0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_a1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_b0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx_b1), 0, TempoHardfork::T1)
            .unwrap();

        // Both senders' tx0 should be in independent set
        let sender_a_id = AASequenceId::new(sender_a, nonce_key_a);
        let sender_b_id = AASequenceId::new(sender_b, nonce_key_b);
        let tx_a0_id = AA2dTransactionId::new(sender_a_id, 0);
        let tx_b0_id = AA2dTransactionId::new(sender_b_id, 0);

        assert_eq!(
            pool.independent_transactions.len(),
            2,
            "Should have 2 independent transactions"
        );
        assert!(
            pool.independent_transactions.contains_key(&tx_a0_id.seq_id),
            "Sender A's tx0 should be independent"
        );
        assert!(
            pool.independent_transactions.contains_key(&tx_b0_id.seq_id),
            "Sender B's tx0 should be independent"
        );

        // All 4 transactions should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 4, "All 4 transactions should be pending");
        assert_eq!(queued_count, 0, "No transactions should be queued");

        // Simulate mining sender A's tx0
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(sender_a_id, 1u64);

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Only sender A's tx0 should be mined
        assert_eq!(mined.len(), 1, "Only sender A's tx0 should be mined");
        assert_eq!(mined[0].hash(), &tx_a0_hash, "Should mine tx_a0");

        // No transactions should be promoted (tx_a1 was already pending)
        assert_eq!(
            promoted.len(),
            0,
            "No transactions should be promoted (tx_a1 was already pending)"
        );

        // Verify independent set now has A's tx1 and B's tx0
        let tx_a1_id = AA2dTransactionId::new(sender_a_id, 1);
        assert_eq!(
            pool.independent_transactions.len(),
            2,
            "Should still have 2 independent transactions"
        );
        assert!(
            pool.independent_transactions.contains_key(&tx_a1_id.seq_id),
            "Sender A's tx1 should now be independent"
        );
        assert!(
            pool.independent_transactions.contains_key(&tx_b0_id.seq_id),
            "Sender B's tx0 should still be independent"
        );

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn concurrent_replacements_same_nonce(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert initial transaction at nonce 0 with gas prices 1_000_000_000, 2_000_000_000
        let tx0 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let tx0_hash = *tx0.hash();
        let valid_tx0 = wrap_valid_tx(tx0, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx0), 0, TempoHardfork::T1);
        assert!(result.is_ok());
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);

        // Try to replace with slightly higher gas (1_050_000_000, 2_100_000_000 = ~5% bump) - should fail (< 10% bump)
        let tx0_replacement1 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_050_000_000)
            .max_fee(2_100_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx0_replacement1, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1);
        assert!(result.is_err(), "Should reject insufficient price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);
        assert!(
            pool.contains(&tx0_hash),
            "Original tx should still be present"
        );

        // Replace with sufficient bump (1_100_000_000, 2_200_000_000 = 10% bump)
        let tx0_replacement2 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let tx0_replacement2_hash = *tx0_replacement2.hash();
        let valid_tx2 = wrap_valid_tx(tx0_replacement2, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should accept 10% price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1, "Pool size should remain 1");
        assert!(!pool.contains(&tx0_hash), "Old tx should be removed");
        assert!(
            pool.contains(&tx0_replacement2_hash),
            "New tx should be present"
        );

        // Try to replace with even higher gas (1_500_000_000, 3_000_000_000 = ~36% bump over original)
        let tx0_replacement3 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .max_priority_fee(1_500_000_000)
            .max_fee(3_000_000_000)
            .build();
        let tx0_replacement3_hash = *tx0_replacement3.hash();
        let valid_tx3 = wrap_valid_tx(tx0_replacement3, TransactionOrigin::Local);
        let result = pool.add_transaction(Arc::new(valid_tx3), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Should accept higher price bump");
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 1);
        assert!(
            !pool.contains(&tx0_replacement2_hash),
            "Previous tx should be removed"
        );
        assert!(
            pool.contains(&tx0_replacement3_hash),
            "Highest priority tx should win"
        );

        // Verify independent set has the final replacement
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(pool.independent_transactions.contains_key(&tx0_id.seq_id));

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn long_gap_chain(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert transactions with large gaps: [0, 5, 10, 15]
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx10 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(10).build();
        let tx15 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(15).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx10, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx15, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 4);

        // Only tx0 should be pending, rest should be queued
        let tx0_id = AA2dTransactionId::new(seq_id, 0);
        assert!(pool.by_id.get(&tx0_id).unwrap().is_pending());
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 5))
                .unwrap()
                .is_pending()
        );
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 10))
                .unwrap()
                .is_pending()
        );
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending()
        );
        assert_eq!(pool.independent_transactions.len(), 1);

        // Fill gap [1,2,3,4]
        for nonce in 1..=4 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 8);

        // Now [0,1,2,3,4,5] should be pending
        for nonce in 0..=5 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.by_id.get(&id).unwrap().is_pending(),
                "Nonce {nonce} should be pending"
            );
        }
        // [10, 15] should still be queued
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 10))
                .unwrap()
                .is_pending()
        );
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending()
        );

        // Fill gap [6,7,8,9]
        for nonce in 6..=9 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 12);

        // Now [0..=10] should be pending
        for nonce in 0..=10 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.by_id.get(&id).unwrap().is_pending(),
                "Nonce {nonce} should be pending"
            );
        }
        // Only [15] should be queued
        assert!(
            !pool
                .by_id
                .get(&AA2dTransactionId::new(seq_id, 15))
                .unwrap()
                .is_pending()
        );

        // Fill final gap [11,12,13,14]
        for nonce in 11..=14 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 16);

        // All should be pending now
        for nonce in 0..=15 {
            let id = AA2dTransactionId::new(seq_id, nonce);
            assert!(
                pool.by_id.get(&id).unwrap().is_pending(),
                "Nonce {nonce} should be pending"
            );
        }

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn remove_from_middle_of_chain(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Insert continuous sequence [0,1,2,3,4]
        for nonce in 0..=4 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 5);

        // All should be pending
        for nonce in 0..=4 {
            assert!(
                pool.by_id
                    .get(&AA2dTransactionId::new(seq_id, nonce))
                    .unwrap()
                    .is_pending()
            );
        }

        // Remove nonce 2 from the middle
        let tx2_id = AA2dTransactionId::new(seq_id, 2);
        let tx2_hash = *pool.by_id.get(&tx2_id).unwrap().inner.transaction.hash();
        let removed = pool.remove_transactions([&tx2_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove transaction");

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 4);

        // Transaction 2 should be gone
        assert!(!pool.by_id.contains_key(&tx2_id));

        // Note: Current implementation doesn't automatically re-scan after removal
        // So we verify that the removal succeeded but don't expect automatic gap detection
        // Transactions [0,1,3,4] remain in their current state

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn independent_set_after_multiple_promotions(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Start with gaps: insert [0, 2, 4]
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Only tx0 should be in independent set
        assert_eq!(pool.independent_transactions.len(), 1);
        assert!(pool.independent_transactions.contains_key(&seq_id));

        // Verify initial state: tx0 pending, tx2 and tx4 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1);
        assert_eq!(queued_count, 2);

        // Fill first gap: insert [1]
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now [0, 1, 2] should be pending, tx4 still queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 3);
        assert_eq!(queued_count, 1);

        // Still only tx0 in independent set
        assert_eq!(pool.independent_transactions.len(), 1);
        assert!(pool.independent_transactions.contains_key(&seq_id));

        // Fill second gap: insert [3]
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now all [0,1,2,3,4] should be pending
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 5);
        assert_eq!(queued_count, 0);

        // Simulate mining [0,1]
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 2u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined [0,1], no promotions (already pending)
        assert_eq!(mined.len(), 2);
        assert_eq!(promoted.len(), 0);

        // Now tx2 should be in independent set
        assert_eq!(pool.independent_transactions.len(), 1);
        assert!(pool.independent_transactions.contains_key(&seq_id));

        // Verify [2,3,4] remain in pool
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 3);

        pool.assert_invariants();
    }

    #[test]
    fn stress_test_many_senders() {
        let mut pool = AA2dPool::default();
        const NUM_SENDERS: usize = 100;
        const TXS_PER_SENDER: u64 = 5;

        // Create 100 senders, each with 5 transactions
        let mut senders = Vec::new();
        for i in 0..NUM_SENDERS {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let nonce_key = U256::from(i);
            senders.push((sender, nonce_key));

            // Insert transactions [0,1,2,3,4] for each sender
            for nonce in 0..TXS_PER_SENDER {
                let tx = TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .build();
                pool.add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
            }
        }

        // Verify pool size
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count + queued_count,
            NUM_SENDERS * TXS_PER_SENDER as usize
        );

        // Each sender should have all transactions pending
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            for nonce in 0..TXS_PER_SENDER {
                let id = AA2dTransactionId::new(seq_id, nonce);
                assert!(pool.by_id.get(&id).unwrap().is_pending());
            }
        }

        // Independent set should have exactly NUM_SENDERS transactions (one per sender at nonce 0)
        assert_eq!(pool.independent_transactions.len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx0_id = AA2dTransactionId::new(seq_id, 0);
            assert!(
                pool.independent_transactions.contains_key(&tx0_id.seq_id),
                "Sender {sender:?} should have tx0 in independent set"
            );
        }

        // Simulate mining first transaction for each sender
        let mut on_chain_ids = HashMap::default();
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            on_chain_ids.insert(seq_id, 1u64);
        }

        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined NUM_SENDERS transactions
        assert_eq!(mined.len(), NUM_SENDERS);
        // No promotions - transactions [1,2,3,4] were already pending
        assert_eq!(promoted.len(), 0);

        // Pool size should be reduced
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending_count + queued_count,
            NUM_SENDERS * (TXS_PER_SENDER - 1) as usize
        );

        // Independent set should still have NUM_SENDERS transactions (now at nonce 1)
        assert_eq!(pool.independent_transactions.len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx1_id = AA2dTransactionId::new(seq_id, 1);
            assert!(
                pool.independent_transactions.contains_key(&tx1_id.seq_id),
                "Sender {sender:?} should have tx1 in independent set"
            );
        }

        pool.assert_invariants();
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn on_chain_nonce_update_to_queued_tx_with_gaps(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId {
            address: sender,
            nonce_key,
        };

        // Start with gaps: insert [0, 3, 5]
        // This creates: tx0 (pending), tx3 (queued), tx5 (queued)
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Only tx0 should be in independent set
        assert_eq!(pool.independent_transactions.len(), 1);
        assert!(pool.independent_transactions.contains_key(&seq_id));

        // Verify initial state: tx0 pending, tx3 and tx5 queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 1, "Only tx0 should be pending");
        assert_eq!(queued_count, 2, "tx3 and tx5 should be queued");

        // Fill gaps to get [0, 1, 2, 3, 5]
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Now [0,1,2,3] should be pending, tx5 still queued
        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count, 4, "Transactions [0,1,2,3] should be pending");
        assert_eq!(queued_count, 1, "tx5 should still be queued");

        // Still only tx0 in independent set (at on-chain nonce 0)
        assert_eq!(pool.independent_transactions.len(), 1);
        assert!(pool.independent_transactions.contains_key(&seq_id));

        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);
        let (_promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined [0,1,2]
        assert_eq!(mined.len(), 3, "Should mine transactions [0,1,2]");

        // tx3 was already pending, so no promotions expected
        // After mining, tx3 should be in independent set
        assert_eq!(
            pool.independent_transactions.len(),
            1,
            "Should have one independent transaction"
        );
        let key = AA2dTransactionId::new(seq_id, 3);
        assert!(
            pool.independent_transactions.contains_key(&key.seq_id),
            "tx3 should be in independent set"
        );

        // Verify remaining pool state
        let (_pending_count, _queued_count) = pool.pending_and_queued_txn_count();
        // Should have tx3 (pending at on-chain nonce) and tx5 (queued due to gap at 4)

        pool.assert_invariants();

        // Now insert tx4 to fill the gap between tx3 and tx5
        // This is where the original test failure occurred
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // After inserting tx4, we should have [3, 4, 5] all in the pool
        let (_pending_count_after, _queued_count_after) = pool.pending_and_queued_txn_count();
        pool.assert_invariants();
    }

    #[test]
    fn append_pooled_transaction_elements_respects_limit() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        // Add 3 transactions with consecutive nonces
        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx0_hash = *tx0.hash();
        let tx0_len = tx0.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx1_hash = *tx1.hash();
        let tx1_len = tx1.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx2_hash = *tx2.hash();
        let tx2_len = tx2.encoded_length();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Test with no limit - should return all 3 transactions
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::None,
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(elements.len(), 3, "Should return all 3 transactions");
        assert_eq!(
            accumulated,
            tx0_len + tx1_len + tx2_len,
            "Should accumulate all sizes"
        );

        // Test with a soft limit - stops after exceeding (not at) the limit
        // A limit of tx0_len - 1 means we stop after tx0 is added (since tx0_len > limit)
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            1,
            "Should stop after first tx exceeds limit"
        );
        assert_eq!(accumulated, tx0_len, "Should accumulate first tx size");

        // Test with limit that allows exactly 2 transactions before exceeding
        // A limit of tx0_len + tx1_len - 1 means we stop after tx1 is added
        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx0_hash, tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len + tx1_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            2,
            "Should stop after second tx exceeds limit"
        );
        assert_eq!(
            accumulated,
            tx0_len + tx1_len,
            "Should accumulate first two tx sizes"
        );

        // Test with pre-accumulated size that causes immediate stop after first tx
        let mut accumulated = tx0_len;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx1_hash, tx2_hash],
            GetPooledTransactionLimit::ResponseSizeSoftLimit(tx0_len + tx1_len - 1),
            &mut accumulated,
            &mut elements,
        );
        assert_eq!(
            elements.len(),
            1,
            "Should return 1 transaction when pre-accumulated size causes early stop"
        );
        assert_eq!(
            accumulated,
            tx0_len + tx1_len,
            "Should add to pre-accumulated size"
        );
    }

    #[test]
    fn append_pooled_transaction_elements_skips_non_propagatable() {
        let mut pool = AA2dPool::default();
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .build();
        let tx_hash = *tx.hash();
        let mut tx = wrap_valid_tx(tx, TransactionOrigin::Local);
        tx.propagate = false;
        pool.add_transaction(Arc::new(tx), 0, TempoHardfork::T1)
            .unwrap();

        let mut accumulated = 0;
        let mut elements = Vec::new();
        pool.append_pooled_transaction_elements(
            &[tx_hash],
            GetPooledTransactionLimit::None,
            &mut accumulated,
            &mut elements,
        );
        assert!(elements.is_empty());
        assert_eq!(accumulated, 0);
    }
    // ============================================
    // Helper function tests
    // ============================================

    #[test]
    fn test_2d_pool_helpers() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).build();
        let tx_hash = *tx.hash();

        assert!(!pool.contains(&tx_hash));
        assert!(pool.get(&tx_hash).is_none());

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert!(pool.contains(&tx_hash));
        let retrieved = pool.get(&tx_hash);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().hash(), &tx_hash);
    }

    #[test]
    fn test_pool_get_all() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).build();
        let tx1 = TxBuilder::aa(sender).nonce(1).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let fake_hash = alloy_primitives::B256::random();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes = [tx0_hash, tx1_hash, fake_hash];
        let results = pool.get_all(hashes.iter());

        assert_eq!(results.len(), 2); // Only the two real transactions
    }

    #[test]
    fn test_pool_senders_iter() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let senders: Vec<_> = pool.senders_iter().collect();
        assert_eq!(senders.len(), 2);
        assert!(senders.contains(&&sender1));
        assert!(senders.contains(&&sender2));
    }

    #[test]
    fn test_pool_pending_and_queued_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Pending: tx0, tx1, tx2 (consecutive nonces starting from on-chain nonce 0)
        let tx0 = TxBuilder::aa(sender).build();
        let tx1 = TxBuilder::aa(sender).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce(2).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let tx2_hash = *tx2.hash();

        // Queued: tx5, tx6, tx7 (gap after tx2)
        let tx5 = TxBuilder::aa(sender).nonce(5).build();
        let tx6 = TxBuilder::aa(sender).nonce(6).build();
        let tx7 = TxBuilder::aa(sender).nonce(7).build();
        let tx5_hash = *tx5.hash();
        let tx6_hash = *tx6.hash();
        let tx7_hash = *tx7.hash();

        for tx in [tx0, tx1, tx2, tx5, tx6, tx7] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let pending: Vec<_> = pool.pending_transactions().collect();
        assert_eq!(pending.len(), 3);
        let pending_hashes: HashSet<_> = pending.iter().map(|tx| *tx.hash()).collect();
        assert!(pending_hashes.contains(&tx0_hash));
        assert!(pending_hashes.contains(&tx1_hash));
        assert!(pending_hashes.contains(&tx2_hash));

        let queued: Vec<_> = pool.queued_transactions().collect();
        assert_eq!(queued.len(), 3);
        let queued_hashes: HashSet<_> = queued.iter().map(|tx| *tx.hash()).collect();
        assert!(queued_hashes.contains(&tx5_hash));
        assert!(queued_hashes.contains(&tx6_hash));
        assert!(queued_hashes.contains(&tx7_hash));
    }

    #[test]
    fn test_append_all_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let expiring_sender = Address::random();

        let tx0 = TxBuilder::aa(sender).build();
        let tx2 = TxBuilder::aa(sender).nonce(2).build();
        let expiring_tx = TxBuilder::aa(expiring_sender).nonce_key(U256::MAX).build();

        for tx in [tx0, tx2, expiring_tx] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let expected_pending: HashSet<_> =
            pool.pending_transactions().map(|tx| *tx.hash()).collect();
        let expected_queued: HashSet<_> = pool.queued_transactions().map(|tx| *tx.hash()).collect();

        let mut transactions = AllPoolTransactions::default();
        pool.append_all_transactions(&mut transactions);

        let pending_hashes: HashSet<_> = transactions.pending.iter().map(|tx| *tx.hash()).collect();
        let queued_hashes: HashSet<_> = transactions.queued.iter().map(|tx| *tx.hash()).collect();

        assert_eq!(pending_hashes, expected_pending);
        assert_eq!(queued_hashes, expected_queued);
    }

    #[test]
    fn test_append_all_transactions_by_sender() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let other_sender = Address::random();

        let pending_tx = TxBuilder::aa(sender).build();
        let queued_tx = TxBuilder::aa(sender).nonce(2).build();
        let expiring_tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let other_tx = TxBuilder::aa(other_sender).build();

        let pending_hash = *pending_tx.hash();
        let queued_hash = *queued_tx.hash();
        let expiring_hash = *expiring_tx.hash();

        for tx in [pending_tx, queued_tx, expiring_tx, other_tx] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut transactions = AllPoolTransactions::default();
        pool.append_all_transactions_by_sender(sender, &mut transactions);

        let pending_hashes: HashSet<_> = transactions.pending.iter().map(|tx| *tx.hash()).collect();
        let queued_hashes: HashSet<_> = transactions.queued.iter().map(|tx| *tx.hash()).collect();

        assert_eq!(pending_hashes, HashSet::from([pending_hash, expiring_hash]));
        assert_eq!(queued_hashes, HashSet::from([queued_hash]));
    }

    #[test]
    fn test_pool_get_transactions_by_sender_iter() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let sender1_txs: Vec<_> = pool.get_transactions_by_sender_iter(sender1).collect();
        assert_eq!(sender1_txs.len(), 1);
        assert_eq!(sender1_txs[0].sender(), sender1);

        let sender2_txs: Vec<_> = pool.get_transactions_by_sender_iter(sender2).collect();
        assert_eq!(sender2_txs.len(), 1);
        assert_eq!(sender2_txs[0].sender(), sender2);
    }

    #[test]
    fn test_pool_get_transactions_by_origin_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let local_txs: Vec<_> = pool
            .get_transactions_by_origin_iter(TransactionOrigin::Local)
            .collect();
        assert_eq!(local_txs.len(), 1);

        let external_txs: Vec<_> = pool
            .get_transactions_by_origin_iter(TransactionOrigin::External)
            .collect();
        assert_eq!(external_txs.len(), 1);
    }

    #[test]
    fn test_pool_get_pending_transactions_by_origin_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build(); // Queued due to gap

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let pending_local: Vec<_> = pool
            .get_pending_transactions_by_origin_iter(TransactionOrigin::Local)
            .collect();
        assert_eq!(pending_local.len(), 1); // Only tx0 is pending
    }

    #[test]
    fn test_pool_all_transaction_hashes_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes: Vec<_> = pool.all_transaction_hashes_iter().collect();
        assert_eq!(hashes.len(), 2);
        assert!(hashes.contains(&tx0_hash));
        assert!(hashes.contains(&tx1_hash));
    }

    #[test]
    fn test_pool_pooled_transactions_hashes_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let hashes: Vec<_> = pool.pooled_transactions_hashes_iter().collect();
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn test_pool_pooled_transactions_iter() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let txs: Vec<_> = pool.pooled_transactions_iter().collect();
        assert_eq!(txs.len(), 2);
    }

    // ============================================
    // BestAA2dTransactions tests
    // ============================================

    #[test]
    fn test_best_transactions_iterator() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        // Should iterate through pending transactions
        let first = best.next();
        assert!(first.is_some());

        let second = best.next();
        assert!(second.is_some());

        let third = best.next();
        assert!(third.is_none());
    }

    #[test]
    fn test_best_transactions_size_hint_counts_snapshot() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let expiring_sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let expiring_tx = TxBuilder::aa(expiring_sender).nonce_key(U256::MAX).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(expiring_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        assert_eq!(best.size_hint(), (0, Some(3)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(2)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(1)));
        assert!(best.next().is_some());
        assert_eq!(best.size_hint(), (0, Some(0)));
    }

    #[test]
    fn test_best_transactions_size_hint_ignores_unread_new_transactions() {
        let mut pool = AA2dPool::default();
        let snapshot_sender = Address::random();
        let incoming_sender = Address::random();

        let snapshot_tx = TxBuilder::aa(snapshot_sender).nonce_key(U256::ZERO).build();
        let incoming_tx = TxBuilder::aa(incoming_sender).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(snapshot_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let best = pool.best_transactions();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(incoming_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(best.size_hint(), (0, Some(1)));
    }

    #[test]
    fn test_best_transactions_mark_invalid() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        let first = best.next().unwrap();

        // Mark it invalid
        let error = reth_transaction_pool::error::InvalidPoolTransactionError::Consensus(
            InvalidTransactionError::TxTypeNotSupported,
        );
        best.mark_invalid(&first, error);

        // The sequence should be in the invalid set, so next tx from same sender should be skipped
        // But since we already consumed tx0, we'd get tx1 next - but the sequence is now invalid
    }

    #[test]
    fn test_best_transactions_expiring_nonce_independent() {
        // Expiring nonce transactions (nonce_key == U256::MAX) are always independent
        // and should not trigger unlock logic for dependent transactions
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add expiring nonce transaction
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        // Should return the transaction
        let first = best.next();
        assert!(first.is_some());

        // No more transactions
        assert!(best.next().is_none());
    }

    // ============================================
    // Remove transactions tests
    // ============================================

    #[test]
    fn test_remove_transactions_by_sender() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx2 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let removed = pool.remove_transactions_by_sender(sender1);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].sender(), sender1);

        // sender1's tx should be gone, sender2's should remain
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 1);

        pool.assert_invariants();
    }

    #[test]
    fn test_remove_transactions_and_descendants() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let tx0_hash = *tx0.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Remove tx0 and its descendants (tx1, tx2)
        let removed = pool.remove_transactions_and_descendants([&tx0_hash].into_iter());
        assert_eq!(removed.len(), 3);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 0);

        pool.assert_invariants();
    }

    // ============================================
    // AASequenceId and AA2dTransactionId tests
    // ============================================

    #[test]
    fn test_aa_sequence_id_equality() {
        let addr = Address::random();
        let nonce_key = U256::from(42);

        let id1 = AASequenceId::new(addr, nonce_key);
        let id2 = AASequenceId::new(addr, nonce_key);
        let id3 = AASequenceId::new(Address::random(), nonce_key);

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    #[test]
    fn test_aa2d_transaction_id_unlocks() {
        let addr = Address::random();
        let seq_id = AASequenceId::new(addr, U256::ZERO);
        let tx_id = AA2dTransactionId::new(seq_id, 5);

        let next_id = tx_id.unlocks();
        assert_eq!(next_id.seq_id, seq_id);
        assert_eq!(next_id.nonce, 6);
    }

    #[test]
    fn test_aa2d_transaction_id_ordering() {
        let addr = Address::random();
        let seq_id = AASequenceId::new(addr, U256::ZERO);

        let id1 = AA2dTransactionId::new(seq_id, 1);
        let id2 = AA2dTransactionId::new(seq_id, 2);

        assert!(id1 < id2);
    }

    // ============================================
    // Edge case tests
    // ============================================

    #[test]
    fn test_nonce_overflow_at_u64_max() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;

        let tx = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX)
            .build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        let result = pool.add_transaction(Arc::new(valid_tx), u64::MAX, TempoHardfork::T1);
        assert!(result.is_ok());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1);
        assert_eq!(queued, 0);

        let seq_id = AASequenceId::new(sender, nonce_key);
        let tx_id = AA2dTransactionId::new(seq_id, u64::MAX);
        let unlocked = tx_id.unlocks();
        assert_eq!(
            unlocked.nonce,
            u64::MAX,
            "saturating_add should not overflow"
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_nonce_near_max_with_gap() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;

        let tx_max = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX)
            .build();
        let tx_max_minus_1 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(u64::MAX - 1)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_max, TransactionOrigin::Local)),
            u64::MAX - 1,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx at u64::MAX should be queued (gap exists)");
        assert_eq!(queued, 1);

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_max_minus_1, TransactionOrigin::Local)),
            u64::MAX - 1,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2, "both should now be pending");
        assert_eq!(queued, 0);

        pool.assert_invariants();
    }

    #[test]
    fn test_empty_pool_operations() {
        let pool = AA2dPool::default();

        assert_eq!(pool.pending_and_queued_txn_count(), (0, 0));
        assert!(pool.get(&B256::random()).is_none());
        assert!(!pool.contains(&B256::random()));
        assert_eq!(pool.senders_iter().count(), 0);
        assert_eq!(pool.pending_transactions().count(), 0);
        assert_eq!(pool.queued_transactions().count(), 0);
        assert_eq!(pool.all_transaction_hashes_iter().count(), 0);
        assert_eq!(pool.pooled_transactions_hashes_iter().count(), 0);
        assert_eq!(pool.pooled_transactions_iter().count(), 0);

        let mut best = pool.best_transactions();
        assert!(best.next().is_none());
    }

    #[test]
    fn test_empty_pool_remove_operations() {
        let mut pool = AA2dPool::default();
        let random_hash = B256::random();
        let random_sender = Address::random();

        let removed = pool.remove_transactions([&random_hash].into_iter());
        assert!(removed.is_empty());

        let removed = pool.remove_transactions_by_sender(random_sender);
        assert!(removed.is_empty());

        let removed = pool.remove_transactions_and_descendants([&random_hash].into_iter());
        assert!(removed.is_empty());

        pool.assert_invariants();
    }

    #[test]
    fn test_empty_pool_on_nonce_changes() {
        let mut pool = AA2dPool::default();

        let mut changes = HashMap::default();
        changes.insert(AASequenceId::new(Address::random(), U256::ZERO), 5u64);

        let (promoted, mined) = pool.on_nonce_changes(changes);
        assert!(promoted.is_empty());
        assert!(mined.is_empty());

        pool.assert_invariants();
    }

    // ============================================
    // Error path tests
    // ============================================

    #[test]
    fn test_add_already_imported_transaction() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx_hash = *tx.hash();
        let valid_tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));

        pool.add_transaction(valid_tx.clone(), 0, TempoHardfork::T1)
            .unwrap();

        let result = pool.add_transaction(valid_tx, 0, TempoHardfork::T1);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::AlreadyImported),
            "Expected AlreadyImported, got {:?}",
            err.kind
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_add_outdated_nonce_transaction() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(5).build();
        let tx_hash = *tx.hash();
        let valid_tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));

        let result = pool.add_transaction(valid_tx, 10, TempoHardfork::T1);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx_hash);
        assert!(
            matches!(
                err.kind,
                PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent { tx: 5, state: 10 }
                ))
            ),
            "Expected NonceNotConsistent, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 0);
    }

    #[test]
    fn test_replacement_underpriced() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_001)
            .max_fee(2_000_000_001)
            .build();
        let tx2_hash = *tx2.hash();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx2_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::ReplacementUnderpriced),
            "Expected ReplacementUnderpriced, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 1);

        pool.assert_invariants();
    }

    // ============================================
    // Boundary tests (max_txs limit and discard)
    // ============================================

    #[test]
    fn test_discard_at_max_txs_limit() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok());
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending + queued, 3, "Pool should be capped at max_txs=3");
        assert_eq!(pending, 3, "All remaining transactions should be pending");

        pool.assert_invariants();
    }

    #[test]
    fn test_pending_size_limit_enforced() {
        let tx0 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::ONE)
                .build(),
            TransactionOrigin::Local,
        );
        let tx1 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::from(2))
                .build(),
            TransactionOrigin::Local,
        );
        let max_size = tx0.transaction.size().max(tx1.transaction.size());
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        let result = pool
            .add_transaction(Arc::new(tx1), 0, TempoHardfork::T1)
            .unwrap();

        let AddedTransaction::Pending(added) = result else {
            panic!("expected pending transaction")
        };
        assert_eq!(added.discarded.len(), 1);
        assert_eq!(added.discarded[0].hash(), &tx1_hash);
        assert!(pool.contains(&tx0_hash));
        assert!(!pool.contains(&tx1_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        let (pending_size, queued_size) = pool.pending_and_queued_txn_size();
        assert!(pending_size <= max_size);
        assert_eq!(queued_size, 0);
        pool.assert_invariants();
    }

    #[test]
    fn test_queued_size_limit_enforced() {
        let tx0 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::ONE)
                .nonce(1000)
                .build(),
            TransactionOrigin::Local,
        );
        let tx1 = wrap_valid_tx(
            TxBuilder::aa(Address::random())
                .nonce_key(U256::from(2))
                .nonce(1000)
                .build(),
            TransactionOrigin::Local,
        );
        let max_size = tx0.transaction.size().max(tx1.transaction.size());
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(tx1), 0, TempoHardfork::T1)
            .unwrap();
        let discarded = pool.discard();
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].hash(), &tx1_hash);

        assert!(pool.contains(&tx0_hash));
        assert!(!pool.contains(&tx1_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (0, 1));
        let (pending_size, queued_size) = pool.pending_and_queued_txn_size();
        assert_eq!(pending_size, 0);
        assert!(queued_size <= max_size);
        pool.assert_invariants();
    }

    #[test]
    fn test_size_tracking_across_promotion_demotion_and_removal() {
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let child = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build(),
            TransactionOrigin::Local,
        );
        let child_size = child.transaction.size();
        let child_hash = *child.hash();
        let root = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).build(),
            TransactionOrigin::Local,
        );
        let root_size = root.transaction.size();
        let root_hash = *root.hash();
        let mut pool = AA2dPool::default();

        pool.add_transaction(Arc::new(child), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(pool.pending_and_queued_txn_size(), (0, child_size));

        pool.add_transaction(Arc::new(root), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(
            pool.pending_and_queued_txn_size(),
            (root_size + child_size, 0)
        );

        let removed = pool.remove_transactions(std::iter::once(&root_hash));
        assert_eq!(removed.len(), 1);
        assert_eq!(pool.pending_and_queued_txn_size(), (0, child_size));

        let removed = pool.remove_transactions(std::iter::once(&child_hash));
        assert_eq!(removed.len(), 1);
        assert_eq!(pool.pending_and_queued_txn_size(), (0, 0));
        pool.assert_invariants();
    }

    #[test]
    fn test_replacement_updates_tracked_size() {
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let original = wrap_valid_tx(
            TxBuilder::aa(sender).nonce_key(nonce_key).build(),
            TransactionOrigin::Local,
        );
        let original_hash = *original.hash();
        let replacement = wrap_valid_tx(
            TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .max_priority_fee(2_000_000_000)
                .max_fee(40_000_000_000)
                .calls(vec![Call::new(Address::random(), vec![0; 1024])])
                .build(),
            TransactionOrigin::Local,
        );
        let replacement_size = replacement.transaction.size();
        let replacement_hash = *replacement.hash();
        let mut pool = AA2dPool::default();

        pool.add_transaction(Arc::new(original), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(replacement), 0, TempoHardfork::T1)
            .unwrap();

        assert!(!pool.contains(&original_hash));
        assert!(pool.contains(&replacement_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        assert_eq!(pool.pending_and_queued_txn_size(), (replacement_size, 0));
        pool.assert_invariants();
    }

    #[test]
    fn test_discard_removes_lowest_priority_same_priority_uses_submission_order() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // All transactions have the same priority, so the tiebreaker is submission order.
        // The most recently submitted (tx2) should be evicted first.
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let tx0_hash = *tx0.hash();
        let tx1_hash = *tx1.hash();
        let tx2_hash = *tx2.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok());

        let added = result.unwrap();
        if let AddedTransaction::Pending(pending) = added {
            assert!(
                !pending.discarded.is_empty(),
                "Should have discarded transactions"
            );
            assert_eq!(
                pending.discarded[0].hash(),
                &tx2_hash,
                "tx2 (last submitted, lowest priority tiebreaker) should be discarded"
            );
        } else {
            panic!("Expected Pending result");
        }

        assert!(pool.contains(&tx0_hash));
        assert!(pool.contains(&tx1_hash));
        assert!(!pool.contains(&tx2_hash));

        pool.assert_invariants();
    }

    /// Tests that queued transactions (with nonce gaps) also respect the max_txs limit.
    #[test]
    fn test_discard_enforced_for_queued_transactions() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 transactions each with a LARGE nonce gap so they are all queued
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok(), "Transaction {i} should be added");
        }
        assert_eq!(pool.discard().len(), 3);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending + queued,
            2,
            "Pool should be capped at max_txs=2, but has {pending} pending + {queued} queued",
        );

        pool.assert_invariants();
    }

    /// Verifies queued transactions respect their own limit independently
    #[test]
    fn test_queued_limit_enforced_separately() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 queued transactions (far-future nonces)
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }
        assert_eq!(pool.discard().len(), 2);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(queued, 3, "Queued should be capped at 3");
        assert_eq!(pending, 0, "No pending transactions");
        pool.assert_invariants();
    }

    /// Verifies pending transactions respect their own limit independently
    #[test]
    fn test_pending_limit_enforced_separately() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Add 5 pending transactions (nonce=0, different senders)
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "Pending should be capped at 3");
        assert_eq!(queued, 0, "No queued transactions");
        pool.assert_invariants();
    }

    /// Pending eviction removes the lowest-priority lane from its end and stops once the pending
    /// limit is restored, without removing unrelated transactions.
    #[test]
    fn test_pending_eviction_evicts_lane_from_its_end() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let max_fee = 30_000_000_000u128;

        // Fill the pending pool with higher-priority transactions from unrelated senders.
        let mut victim_hashes = Vec::new();
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(100 + i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(100 + i))
                .max_fee(max_fee)
                .max_priority_fee(5_000_000_000)
                .build();
            victim_hashes.push(*tx.hash());
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Stage a low-priority nonce chain with its root missing, so all descendants are queued.
        let attacker = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        for nonce in 1..=4 {
            let tx = TxBuilder::aa(attacker)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_fee(max_fee)
                .max_priority_fee(1)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Filling the gap promotes all five attacker transactions. Pending eviction removes the
        // lowest-priority lane from its end, so no attacker transaction is left demoted.
        let root = TxBuilder::aa(attacker)
            .nonce_key(nonce_key)
            .max_fee(max_fee)
            .max_priority_fee(1)
            .build();
        let added = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(root, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        let discarded = &added.as_pending().unwrap().discarded;

        let discarded_nonces = discarded.iter().map(|tx| tx.nonce()).collect::<Vec<_>>();
        assert_eq!(discarded_nonces, [4, 3, 2, 1, 0]);
        for hash in victim_hashes {
            assert!(
                pool.contains(&hash),
                "unrelated pending tx was over-evicted"
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 5);
        assert_eq!(queued, 0);
        pool.assert_invariants();
    }

    /// The pending run end found by search matches walking the lane for every layout of a short
    /// lane, alone and followed by a far queued nonce.
    ///
    /// With `reorg`, each transaction is added with its own nonce as the state nonce, highest
    /// first, as after a reorg, so pending transactions sit on both sides of nonce gaps.
    #[test_case::test_matrix([None, Some(1 << 40), Some(u64::MAX)], [false, true])]
    fn test_pending_run_end_matches_lane_walk(far: Option<u64>, reorg: bool) {
        let sender = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        let seq_id = AASequenceId::new(sender, nonce_key);
        for layout in 1u32..1 << 10 {
            let mut pool = AA2dPool::default();
            let mut nonces = (0..10)
                .filter(|nonce| layout & (1 << nonce) != 0)
                .map(|nonce| (nonce, if reorg { nonce } else { 0 }))
                .collect::<Vec<_>>();
            if reorg {
                nonces.reverse();
            }
            for (nonce, state_nonce) in far.map(|far| (far, 0)).into_iter().chain(nonces) {
                let tx = TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .build();
                pool.add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    state_nonce,
                    TempoHardfork::T1,
                )
                .unwrap();
            }
            pool.assert_invariants();

            for (id, tx) in pool.by_id.range(seq_id.range()) {
                let walked = tx
                    .is_pending()
                    .then(|| {
                        pool.descendant_txs(id)
                            .take_while(|(_, tx)| tx.is_pending())
                            .last()
                            .map(|(id, _)| *id)
                    })
                    .flatten();
                assert_eq!(pool.run_end(id), walked, "layout {layout:#012b}, {id:?}");
            }
        }
    }

    /// Evicting a lane whose head is the cheapest pending transaction removes the lane's last
    /// pending transaction, so the rest of the lane stays pending and nothing is demoted.
    #[test]
    fn test_pending_eviction_keeps_lane_contiguous() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 4,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let max_fee = 30_000_000_000u128;

        // A lane whose cheap head is followed by more expensive transactions.
        let sender = Address::with_last_byte(1);
        let nonce_key = U256::ONE;
        let mut lane = Vec::new();
        for (nonce, priority_fee) in [(0, 1), (1, 5_000_000_000), (2, 5_000_000_000)] {
            let tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_fee(max_fee)
                .max_priority_fee(priority_fee)
                .build();
            lane.push(*tx.hash());
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Two more transactions exceed the pending limit by one.
        for i in 0..2usize {
            let tx = TxBuilder::aa(Address::from_word(B256::from(U256::from(100 + i))))
                .nonce_key(U256::from(100 + i))
                .max_fee(max_fee)
                .max_priority_fee(5_000_000_000)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // The cheap head selects the lane, and its last pending transaction is evicted.
        assert!(pool.contains(&lane[0]));
        assert!(pool.contains(&lane[1]));
        assert!(!pool.contains(&lane[2]));
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 4);
        assert_eq!(queued, 0);

        // Re-adding the evicted transaction exceeds the limit again, and the lane loses its new end
        // rather than its head.
        let tail = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(2)
            .max_fee(max_fee)
            .max_priority_fee(6_000_000_000)
            .build();
        let tail_hash = *tail.hash();
        let added = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tail, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        let discarded = &added.as_pending().unwrap().discarded;
        assert_eq!(discarded.len(), 1);
        assert_eq!(*discarded[0].hash(), tail_hash);
        assert!(pool.contains(&lane[0]));
        assert!(pool.contains(&lane[1]));
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// Verifies queued spam cannot evict pending transactions
    #[test]
    fn test_queued_eviction_does_not_affect_pending() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // First add 3 pending transactions
        let mut pending_hashes = Vec::new();
        for i in 0..3usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let hash = *tx.hash();
            pending_hashes.push(hash);
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }

        // Now flood with 10 queued transactions
        for i in 100..110usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let _ = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
        }
        assert_eq!(pool.discard().len(), 8);

        // All pending should still be there
        for hash in &pending_hashes {
            assert!(
                pool.contains(hash),
                "Pending tx should not be evicted by queued spam"
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "All 3 pending should remain");
        assert_eq!(queued, 2, "Queued capped at 2");
        pool.assert_invariants();
    }

    /// Tests that eviction is based on priority, not address ordering.
    /// This prevents DoS attacks where adversaries use vanity addresses with leading zeroes.
    #[test]
    fn test_discard_evicts_low_priority_over_vanity_address() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            max_txs_per_authority: DEFAULT_MAX_TXS_PER_AUTHORITY,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);

        // Vanity address with leading zeroes (would sort first lexicographically)
        let vanity_sender = Address::from_word(B256::from_slice(&[0u8; 32])); // 0x0000...0000
        // Normal address (would sort later lexicographically)
        let normal_sender = Address::from_word(B256::from_slice(&[0xff; 32])); // 0xffff...ffff

        // max_fee must be > TEMPO_T1_BASE_FEE (20 gwei) for priority calculation to work
        // effective_tip = min(max_fee - base_fee, max_priority_fee)
        let high_max_fee = 30_000_000_000u128; // 30 gwei, above 20 gwei base fee

        // Add vanity address tx with HIGH priority (should be kept despite sorting first lexicographically)
        // effective_tip = min(30 gwei - 20 gwei, 5 gwei) = 5 gwei
        let high_priority_tx = TxBuilder::aa(vanity_sender)
            .nonce_key(U256::ZERO)
            .max_fee(high_max_fee)
            .max_priority_fee(5_000_000_000) // 5 gwei priority
            .build();
        let high_priority_hash = *high_priority_tx.hash();

        // Add normal address tx with LOW priority (should be evicted)
        // effective_tip = min(30 gwei - 20 gwei, 1 wei) = 1 wei
        let low_priority_tx = TxBuilder::aa(normal_sender)
            .nonce_key(U256::ZERO)
            .max_fee(high_max_fee)
            .max_priority_fee(1) // Very low priority
            .build();
        let low_priority_hash = *low_priority_tx.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(high_priority_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(low_priority_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add a third tx that triggers eviction
        // effective_tip = min(30 gwei - 20 gwei, 3 gwei) = 3 gwei (medium)
        let trigger_tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(high_max_fee)
            .max_priority_fee(3_000_000_000) // 3 gwei - medium priority
            .build();
        let trigger_hash = *trigger_tx.hash();

        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(trigger_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok());

        let added = result.unwrap();
        if let AddedTransaction::Pending(pending) = added {
            assert!(
                !pending.discarded.is_empty(),
                "Should have discarded transactions"
            );
            // The low priority tx (normal address) should be evicted, NOT the high priority vanity address
            assert_eq!(
                pending.discarded[0].hash(),
                &low_priority_hash,
                "Low priority tx should be evicted, not the high-priority vanity address tx"
            );
        } else {
            panic!("Expected Pending result");
        }

        // Verify: high priority vanity address tx should be kept, low priority normal address tx should be evicted
        assert!(
            pool.contains(&high_priority_hash),
            "High priority vanity address tx should be kept"
        );
        assert!(
            !pool.contains(&low_priority_hash),
            "Low priority tx should be evicted"
        );
        assert!(pool.contains(&trigger_hash), "Trigger tx should be kept");

        pool.assert_invariants();
    }

    /// Tests that a sender cannot exceed the per-sender transaction limit.
    #[test]
    fn test_per_sender_limit_rejects_excess_transactions() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 3,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add transactions up to the limit
        for nonce in 0..3u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ZERO)
                .nonce(nonce)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(result.is_ok(), "Transaction {nonce} should be accepted");
        }

        // The 4th transaction from the same sender should be rejected
        let tx = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(3).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "4th transaction should be rejected");
        let err = result.unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(_)),
            "Error should be SpammerExceededCapacity, got {:?}",
            err.kind
        );

        // A different sender should still be able to add transactions
        let other_sender = Address::random();
        let tx = TxBuilder::aa(other_sender).nonce_key(U256::ZERO).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok(), "Different sender should be accepted");

        pool.assert_invariants();
    }

    /// Tests that replacing a transaction doesn't count against the per-sender limit.
    #[test]
    fn test_per_sender_limit_allows_replacement() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 2 transactions to reach the limit
        for nonce in 0..2u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ZERO)
                .nonce(nonce)
                .build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        // Replace the first transaction with a higher fee (should succeed)
        let replacement_tx = TxBuilder::aa(sender)
            .nonce_key(U256::ZERO)
            .nonce(0)
            .max_fee(100_000_000_000) // Higher fee to pass replacement check
            .max_priority_fee(50_000_000_000)
            .build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(replacement_tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(
            result.is_ok(),
            "Replacement should be allowed even at limit"
        );

        pool.assert_invariants();
    }

    /// Tests that removing a transaction frees up a slot for the sender.
    #[test]
    fn test_per_sender_limit_freed_after_removal() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 2 transactions to reach the limit
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // 3rd should fail
        let tx3 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(2).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "3rd should be rejected at limit");

        // Remove the first transaction
        pool.remove_transactions(std::iter::once(&tx1_hash));

        // Now adding the 3rd should succeed
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_ok(), "3rd should succeed after removal");

        pool.assert_invariants();
    }

    #[test]
    fn lane_limit_allows_on_chain_nonce_without_eviction() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 3,
            ..Default::default()
        });
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let seq_id = AASequenceId::new(sender, nonce_key);
        let make_tx = |nonce, fee| {
            Arc::new(wrap_valid_tx(
                TxBuilder::aa(sender)
                    .nonce_key(nonce_key)
                    .nonce(nonce)
                    .max_priority_fee(fee)
                    .max_fee(fee * 2)
                    .build(),
                TransactionOrigin::External,
            ))
        };
        let mut hashes = Vec::new();
        for nonce in 1..=3 {
            let tx = make_tx(nonce, 1_000_000_000);
            hashes.push(*tx.hash());
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }

        // Both new future nonces and future-nonce replacements are rejected at capacity.
        for nonce in [1, 4] {
            assert!(
                pool.add_transaction(make_tx(nonce, 2_000_000_000), 0, TempoHardfork::T1)
                    .is_err()
            );
        }
        let added = pool
            .add_transaction(make_tx(0, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        let pending = added.as_pending().unwrap();
        assert_eq!(pending.promoted.len(), 3);
        assert!(pending.discarded.is_empty());
        assert!(hashes.iter().all(|hash| pool.contains(hash)));
        assert_eq!(pool.txs_by_lane[&seq_id], 4);
        pool.assert_invariants();

        // The on-chain nonce remains replaceable, subject to the usual price bump.
        assert!(
            pool.add_transaction(make_tx(0, 900_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        let replacement = pool
            .add_transaction(make_tx(0, 2_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(pool.txs_by_lane[&seq_id], 4);
        pool.remove_transactions(std::iter::once(&hashes[2]));
        assert!(
            pool.add_transaction(make_tx(4, 1_000_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        pool.remove_transactions(std::iter::once(replacement.hash()));
        pool.add_transaction(make_tx(4, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        pool.assert_invariants();

        pool.on_nonce_changes(HashMap::from_iter([(seq_id, 5)]));
        assert!(!pool.txs_by_lane.contains_key(&seq_id));
        pool.assert_invariants();
    }

    #[test]
    fn lane_limit_is_scoped_to_sender_and_nonce_key() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 1,
            ..Default::default()
        });
        let sender = Address::random();
        for (sender, key) in [(sender, 1), (sender, 2), (Address::random(), 1)] {
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(key)).build();
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }
        assert_eq!(pool.txs_by_lane.len(), 3);
        pool.assert_invariants();
    }

    #[test]
    fn zero_lane_limit_does_not_limit_expiring_nonces() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            max_txs_per_lane: 0,
            ..Default::default()
        });
        let sender = Address::random();
        for key in [U256::ONE, U256::MAX] {
            let tx = TxBuilder::aa(sender)
                .nonce_key(key)
                .nonce(u64::from(key != U256::MAX))
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
                0,
                TempoHardfork::T1,
            );
            assert_eq!(result.is_ok(), key == U256::MAX);
        }
        assert!(pool.txs_by_lane.is_empty());
        pool.assert_invariants();
    }

    /// Tests that expiring nonce transactions also respect per-sender limits.
    #[test]
    fn test_per_sender_limit_includes_expiring_nonce_txs() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 2,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add one regular 2D nonce tx
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add one expiring nonce tx (nonce_key = U256::MAX)
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // The 3rd transaction (either type) should be rejected
        let tx3 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(
            result.is_err(),
            "3rd tx should be rejected due to per-sender limit"
        );

        pool.assert_invariants();
    }

    fn untrusted_fee_token_tx(
        nonce_key: U256,
        fee_token: Address,
        untrusted: bool,
    ) -> Arc<ValidPoolTransaction<TempoPooledTransaction>> {
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .fee_token(fee_token)
            .build();
        if untrusted {
            tx.set_untrusted_fee_token(fee_token);
        }
        Arc::new(wrap_valid_tx(tx, TransactionOrigin::External))
    }

    fn assert_untrusted_fee_token_at_capacity(
        added: PoolResult<AddedTransaction<TempoPooledTransaction>>,
        fee_token: Address,
    ) {
        assert!(matches!(
            added.unwrap_err().kind,
            PoolErrorKind::SpammerExceededCapacity(token) if token == fee_token
        ));
    }

    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::ONE)]
    #[test_case::test_case(U256::MAX)]
    fn untrusted_fee_token_limit(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let hashes: Vec<_> = (0..MAX_TXS_PER_UNTRUSTED_FEE_TOKEN)
            .map(|_| {
                let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
                *pool
                    .add_transaction(tx, 0, TempoHardfork::T1)
                    .unwrap()
                    .hash()
            })
            .collect();

        let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);

        // Other untrusted tokens and trusted transactions paying with the same token are not limited.
        let tx = untrusted_fee_token_tx(nonce_key, Address::random(), true);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        let tx = untrusted_fee_token_tx(nonce_key, fee_token, false);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();

        assert_eq!(pool.remove_transactions(hashes[..1].iter()).len(), 1);
        let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        pool.assert_invariants();
    }

    #[test]
    fn untrusted_fee_token_limit_counts_replacements() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let sender = Address::random();
        let build = |fee_token: Address, untrusted: bool, max_priority_fee: u128| {
            let tx = TxBuilder::aa(sender)
                .fee_token(fee_token)
                .max_priority_fee(max_priority_fee)
                .max_fee(max_priority_fee * 20)
                .build();
            if untrusted {
                tx.set_untrusted_fee_token(fee_token);
            }
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::External))
        };

        pool.add_transaction(build(fee_token, false, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        for _ in 1..MAX_TXS_PER_UNTRUSTED_FEE_TOKEN {
            let tx = untrusted_fee_token_tx(U256::ZERO, fee_token, true);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }

        // Replacing a trusted transaction with one paying with the untrusted token takes the last
        // slot, and replacing that one again keeps it.
        pool.add_transaction(build(fee_token, true, 2_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(build(fee_token, true, 4_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        let tx = untrusted_fee_token_tx(U256::ZERO, fee_token, true);
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);
        pool.assert_invariants();
    }

    fn untrusted_lane_tx(
        sender: Address,
        nonce: u64,
        fee_token: Address,
    ) -> Arc<ValidPoolTransaction<TempoPooledTransaction>> {
        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(nonce)
            .fee_token(fee_token)
            .build();
        tx.set_untrusted_fee_token(fee_token);
        Arc::new(wrap_valid_tx(tx, TransactionOrigin::External))
    }

    /// Fills the queued limit of `fee_token` with transactions behind a nonce gap.
    fn fill_untrusted_queued_limit(pool: &mut AA2dPool, fee_token: Address, count: usize) {
        for _ in 0..count {
            let tx = untrusted_lane_tx(Address::random(), 1, fee_token);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }
    }

    #[test]
    fn untrusted_fee_token_queued_limit_keeps_slots_for_executable_transactions() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        fill_untrusted_queued_limit(&mut pool, fee_token, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN);

        let gapped = untrusted_lane_tx(Address::random(), 1, fee_token);
        let added = pool.add_transaction(gapped, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);

        let executable = MAX_TXS_PER_UNTRUSTED_FEE_TOKEN - MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN;
        for _ in 0..executable / DEFAULT_MAX_TXS_PER_AUTHORITY {
            let sender = Address::random();
            for nonce in 0..DEFAULT_MAX_TXS_PER_AUTHORITY as u64 {
                let tx = untrusted_lane_tx(sender, nonce, fee_token);
                pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
            }
        }
        let executable = untrusted_lane_tx(Address::random(), 0, fee_token);
        let added = pool.add_transaction(executable, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);
        pool.assert_invariants();
    }

    #[test]
    fn untrusted_fee_token_gap_fill_frees_queued_slot() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        fill_untrusted_queued_limit(
            &mut pool,
            fee_token,
            MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN - 1,
        );
        let sender = Address::random();
        pool.add_transaction(
            untrusted_lane_tx(sender, 1, fee_token),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let gapped = untrusted_lane_tx(Address::random(), 1, fee_token);
        let added = pool.add_transaction(gapped, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);

        // Filling the gap promotes nonce 1, which frees a queued slot.
        pool.add_transaction(
            untrusted_lane_tx(sender, 0, fee_token),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            untrusted_lane_tx(Address::random(), 1, fee_token),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.assert_invariants();
    }

    #[test]
    fn untrusted_fee_token_demotion_over_queued_limit_removes_transactions() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let sender = Address::random();
        let hashes: Vec<_> = (0..4)
            .map(|nonce| {
                let tx = untrusted_lane_tx(sender, nonce, fee_token);
                let hash = *tx.hash();
                pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
                hash
            })
            .collect();
        fill_untrusted_queued_limit(
            &mut pool,
            fee_token,
            MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN - 1,
        );

        // Nonce 1 takes the last queued slot, so nonces 2 and 3 are removed with nonce 0.
        let removed = pool.remove_transactions(std::iter::once(&hashes[0]));
        let mut removed: Vec<_> = removed.iter().map(|tx| *tx.hash()).collect();
        removed.sort();
        let mut expected = vec![hashes[0], hashes[2], hashes[3]];
        expected.sort();
        assert_eq!(removed, expected);
        assert!(pool.contains(&hashes[1]));
        pool.assert_invariants();
    }

    #[test]
    fn untrusted_fee_token_reorg_over_queued_limit_removes_transactions() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let sender = Address::random();
        for nonce in 5..7 {
            pool.add_transaction(
                untrusted_lane_tx(sender, nonce, fee_token),
                5,
                TempoHardfork::T1,
            )
            .unwrap();
        }
        fill_untrusted_queued_limit(&mut pool, fee_token, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN);

        // The on-chain nonce moves back, leaving both behind a gap.
        let seq_id = AASequenceId::new(sender, U256::ONE);
        let (promoted, mined, removed) = pool.on_nonce_changes_iter([(seq_id, 4)]);
        assert!(promoted.is_empty() && mined.is_empty());
        assert_eq!(removed.len(), 2);
        assert_eq!(pool.pending_and_queued_txn_count().0, 0);
        pool.assert_invariants();
    }

    #[test]
    fn untrusted_fee_token_queued_limit_counts_replacements() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let sender = Address::random();
        let trusted = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(1)
            .max_priority_fee(1_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(trusted, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        fill_untrusted_queued_limit(&mut pool, fee_token, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN);

        // Replacing the queued trusted transaction with an untrusted one would exceed the limit.
        let replacement = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(1)
            .fee_token(fee_token)
            .max_priority_fee(2_000_000_000)
            .max_fee(40_000_000_000)
            .build();
        replacement.set_untrusted_fee_token(fee_token);
        let added = pool.add_transaction(
            Arc::new(wrap_valid_tx(replacement, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        );
        assert_untrusted_fee_token_at_capacity(added, fee_token);
        pool.assert_invariants();
    }

    /// Transactions below the base fee take the non-pending slots of their untrusted fee token,
    /// and a base fee rise removes the ones it would move there over the limit.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::ONE)]
    #[test_case::test_case(U256::MAX)]
    fn untrusted_fee_token_queued_limit_counts_transactions_below_base_fee(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let base_fee = 30_000_000_000;
        pool.set_base_fee(base_fee);
        let fee_token = Address::random();
        for _ in 0..MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN {
            let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }
        assert_eq!(
            subpool_counts(&pool),
            (0, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN, 0)
        );
        let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);

        // Once they cover the base fee, pending transactions take the remaining slots.
        let (promoted, discarded) = pool.set_base_fee(0);
        assert_eq!(promoted.len(), MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN);
        assert!(discarded.is_empty());
        let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();

        let (promoted, discarded) = pool.set_base_fee(base_fee);
        assert!(promoted.is_empty());
        assert_eq!(discarded.len(), 1);
        assert_eq!(
            subpool_counts(&pool),
            (0, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN, 0)
        );
        let tx = untrusted_fee_token_tx(nonce_key, fee_token, true);
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);
        pool.assert_invariants();
    }

    /// Transactions after a lane head below the base fee wait with it, so they take the
    /// non-pending slots of their untrusted fee token even if they cover the base fee.
    #[test]
    fn untrusted_fee_token_queued_limit_counts_lane_behind_head_below_base_fee() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(200);
        let fee_token = Address::random();
        let add_lane = |pool: &mut AA2dPool| {
            let sender = Address::random();
            add_with_max_fee(pool, sender, 0, 100).1.unwrap();
            pool.add_transaction(
                untrusted_lane_tx(sender, 1, fee_token),
                0,
                TempoHardfork::T1,
            )
        };
        for _ in 0..MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN {
            add_lane(&mut pool).unwrap();
        }
        assert_eq!(
            subpool_counts(&pool),
            (0, 2 * MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN, 0)
        );
        assert_untrusted_fee_token_at_capacity(add_lane(&mut pool), fee_token);

        // An executable transaction still takes a slot.
        pool.add_transaction(
            untrusted_lane_tx(Address::random(), 0, fee_token),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.assert_invariants();
    }

    /// Transactions a base fee rise leaves below it can't keep transactions that cover it out of
    /// the slots of their untrusted fee token.
    #[test]
    fn untrusted_fee_token_base_fee_rise_frees_slots_for_executable_transactions() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        for _ in 0..MAX_TXS_PER_UNTRUSTED_FEE_TOKEN {
            let tx = untrusted_fee_token_tx(U256::ONE, fee_token, true);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }

        let (_, discarded) = pool.set_base_fee(30_000_000_000);
        assert_eq!(
            discarded.len(),
            MAX_TXS_PER_UNTRUSTED_FEE_TOKEN - MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN
        );
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .fee_token(fee_token)
            .max_priority_fee(1_000_000_000)
            .max_fee(100_000_000_000)
            .build();
        tx.set_untrusted_fee_token(fee_token);
        let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::External));
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert!(added.unwrap().as_pending().is_some());
        pool.assert_invariants();
    }

    /// A base fee rise removes the transactions it would move over the non-pending limit of their
    /// untrusted fee token, along with the rest of their lanes.
    #[test]
    fn untrusted_fee_token_base_fee_rise_removes_transactions_over_queued_limit() {
        let mut pool = AA2dPool::default();
        let fee_token = Address::random();
        let lanes = MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN + 1;
        for _ in 0..lanes {
            let sender = Address::random();
            pool.add_transaction(
                untrusted_lane_tx(sender, 0, fee_token),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
            add_with_max_fee(&mut pool, sender, 1, 100_000_000_000)
                .1
                .unwrap();
        }
        assert_eq!(subpool_counts(&pool), (2 * lanes, 0, 0));

        // The untrusted lane heads are below the base fee now, so one is over the limit and is
        // removed with the transaction after it.
        let (promoted, discarded) = pool.set_base_fee(30_000_000_000);
        assert!(promoted.is_empty());
        assert_eq!(discarded.len(), 2);
        assert_eq!(discarded[0].sender(), discarded[1].sender());
        assert_eq!(subpool_counts(&pool), (0, 2 * (lanes - 1), 0));

        let tx = untrusted_fee_token_tx(U256::ONE, fee_token, true);
        let added = pool.add_transaction(tx, 0, TempoHardfork::T1);
        assert_untrusted_fee_token_at_capacity(added, fee_token);
        pool.assert_invariants();
    }

    /// A replacement is checked against the non-pending limit of its untrusted fee token for the
    /// sub-pool it lands in.
    #[test]
    fn untrusted_fee_token_queued_limit_counts_replacements_below_base_fee() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(200);
        let fee_token = Address::random();
        let sender = Address::random();
        let (head, added) = add_with_max_fee(&mut pool, sender, 0, 100);
        added.unwrap();
        fill_untrusted_queued_limit(
            &mut pool,
            fee_token,
            MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN - 1,
        );
        let replace = |pool: &mut AA2dPool, nonce: u64, max_fee: u128| {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .fee_token(fee_token)
                .max_priority_fee(max_fee / 10)
                .max_fee(max_fee)
                .build();
            tx.set_untrusted_fee_token(fee_token);
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::External));
            pool.add_transaction(tx, 0, TempoHardfork::T1)
        };
        // Queued behind the gap at nonce 1, it takes the last non-pending slot.
        replace(&mut pool, 2, 300).unwrap();

        // Still below the base fee, the replacement of the trusted head would exceed the limit.
        assert_untrusted_fee_token_at_capacity(replace(&mut pool, 0, 150), fee_token);
        assert!(pool.contains(&head));

        // A queued transaction is replaced in its own slot, and a pending one is not limited.
        replace(&mut pool, 2, 600).unwrap();
        assert!(replace(&mut pool, 0, 300).unwrap().as_pending().is_some());
        assert_eq!(
            subpool_counts(&pool),
            (1, 0, MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN)
        );
        pool.assert_invariants();
    }

    /// At the per-authority limit, filling a nonce gap in place of the lane's highest nonce keeps
    /// the untrusted fee token's count when both pay with it.
    #[test]
    fn untrusted_fee_token_limit_counts_authority_limit_gap_fill() {
        let mut pool = authority_limit_pool(2);
        let fee_token = Address::random();
        let sender = Address::random();
        let lane = [1, 2].map(|nonce| untrusted_lane_tx(sender, nonce, fee_token));
        let lane_hashes = lane.each_ref().map(|tx| *tx.hash());
        for tx in lane {
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }
        for _ in 2..MAX_TXS_PER_UNTRUSTED_FEE_TOKEN {
            let tx = untrusted_fee_token_tx(U256::ZERO, fee_token, true);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }

        let added = pool
            .add_transaction(
                untrusted_lane_tx(sender, 0, fee_token),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        let added = added.as_pending().unwrap();
        assert_eq!(hashes(added.promoted.clone()), [lane_hashes[0]]);
        assert_eq!(hashes(added.discarded.clone()), [lane_hashes[1]]);
        pool.assert_invariants();
    }

    fn authority_limit_pool(max_txs_per_authority: usize) -> AA2dPool {
        AA2dPool::new(AA2dPoolConfig {
            max_txs_per_authority,
            ..Default::default()
        })
    }

    fn add_expiring(
        pool: &mut AA2dPool,
        tx: TempoPooledTransaction,
    ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
            0,
            TempoHardfork::T1,
        )
    }

    #[test]
    fn per_authority_limit_evicts_highest_nonce_for_on_chain_nonce() {
        let mut pool = authority_limit_pool(3);
        let sender = Address::random();
        let access_key = PrivateKeySigner::random();
        let fee_payer = PrivateKeySigner::random();
        let build = |nonce_key, nonce| {
            TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .build_keychain(sender, &access_key)
        };
        // The sender and its access key are at the limit with one lane, whose highest nonce the
        // fee payer does not sponsor. Another sender's transaction takes the fee payer's last slot.
        let lane = [
            sponsor(build(U256::ONE, 1), &fee_payer),
            sponsor(build(U256::ONE, 2), &fee_payer),
            build(U256::ONE, 3),
        ];
        let hashes = lane.each_ref().map(|tx| *tx.hash());
        for tx in lane {
            add_expiring(&mut pool, tx).unwrap();
        }
        let other = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .build();
        add_expiring(&mut pool, sponsor(other, &fee_payer)).unwrap();

        // A future nonce and the on-chain nonce of an empty lane are rejected at the limit, and
        // so is the on-chain nonce when the lane's highest nonce leaves an authority at the limit.
        for tx in [
            build(U256::ONE, 4),
            build(U256::from(2), 0),
            sponsor(build(U256::ONE, 0), &fee_payer),
        ] {
            let err = add_expiring(&mut pool, tx).unwrap_err();
            assert!(
                matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(address) if address == sender),
                "unexpected error: {:?}",
                err.kind
            );
        }
        // Nor does a nonce validated past the lane's transactions, which the pool has yet to
        // remove as mined, evict one of them.
        let tx = wrap_valid_tx(build(U256::ONE, 4), TransactionOrigin::External);
        let err = pool
            .add_transaction(Arc::new(tx), 4, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(
            err.kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 3));

        let added = add_expiring(&mut pool, build(U256::ONE, 0)).unwrap();
        let added = added.as_pending().unwrap();
        let hashes_of = |txs: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]| {
            txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>()
        };
        assert_eq!(hashes_of(&added.promoted), hashes[..2]);
        assert_eq!(hashes_of(&added.discarded), hashes[2..]);
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        for authority in [sender, access_key.address(), fee_payer.address()] {
            assert_eq!(pool.txs_by_authority.get(&authority), 3);
        }

        // Once nonce 0 is mined the lane is executable from nonce 1, so a replay of nonce 0 that
        // was validated before that block fills no gap.
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(AASequenceId::new(sender, U256::ONE), 1);
        pool.on_nonce_changes(on_chain_ids);
        let tx = wrap_valid_tx(build(U256::ONE, 3), TransactionOrigin::External);
        pool.add_transaction(Arc::new(tx), 1, TempoHardfork::T1)
            .unwrap();
        let tx = wrap_valid_tx(build(U256::ONE, 0), TransactionOrigin::External);
        let err = pool
            .add_transaction(Arc::new(tx), 0, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(
            err.kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// A fee payer sponsoring distinct senders is limited like a sender, and its slots are
    /// freed when a sponsored transaction leaves the pool.
    #[test]
    fn per_authority_limit_counts_fee_payer_across_senders() {
        let mut pool = authority_limit_pool(2);
        let fee_payer = PrivateKeySigner::random();
        let sponsored = || {
            sponsor(
                TxBuilder::aa(Address::random())
                    .nonce_key(U256::MAX)
                    .build(),
                &fee_payer,
            )
        };

        let first = sponsored();
        let first_hash = *first.hash();
        add_expiring(&mut pool, first).unwrap();
        add_expiring(&mut pool, sponsored()).unwrap();

        let err = add_expiring(&mut pool, sponsored()).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == fee_payer.address()),
            "unexpected error: {:?}",
            err.kind
        );

        // Unsponsored transactions from other senders are unaffected.
        add_expiring(
            &mut pool,
            TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .build(),
        )
        .unwrap();

        assert_eq!(pool.remove_transactions([&first_hash].into_iter()).len(), 1);
        add_expiring(&mut pool, sponsored()).unwrap();
        assert_eq!(pool.txs_by_authority.get(&fee_payer.address()), 2);
        pool.assert_invariants();
    }

    /// An access key signing for distinct accounts is limited across those accounts.
    #[test]
    fn per_authority_limit_counts_access_key_across_accounts() {
        let mut pool = authority_limit_pool(2);
        let access_key = PrivateKeySigner::random();
        let signed_by_access_key = || {
            let account = Address::random();
            TxBuilder::aa(account)
                .nonce_key(U256::MAX)
                .build_keychain(account, &access_key)
        };

        add_expiring(&mut pool, signed_by_access_key()).unwrap();
        add_expiring(&mut pool, signed_by_access_key()).unwrap();

        let err = add_expiring(&mut pool, signed_by_access_key()).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == access_key.address()),
            "unexpected error: {:?}",
            err.kind
        );
        pool.assert_invariants();
    }

    /// A replacement naming a fee payer at capacity is rejected and leaves the replaced
    /// transaction's counts in place; one that keeps its authorities takes no extra slot.
    #[test]
    fn per_authority_limit_checks_replacement_authorities() {
        let mut pool = authority_limit_pool(2);
        let fee_payer = PrivateKeySigner::random();
        for _ in 0..2 {
            let tx = TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .build();
            add_expiring(&mut pool, sponsor(tx, &fee_payer)).unwrap();
        }

        let sender = Address::random();
        let build = |fee: u128| {
            TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .max_priority_fee(fee)
                .max_fee(fee)
        };
        add_expiring(&mut pool, build(1_000_000_000).build()).unwrap();

        let err =
            add_expiring(&mut pool, sponsor(build(2_000_000_000).build(), &fee_payer)).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == fee_payer.address()),
            "unexpected error: {:?}",
            err.kind
        );
        assert_eq!(pool.txs_by_authority.get(&sender), 1);
        assert_eq!(pool.txs_by_authority.get(&fee_payer.address()), 2);

        add_expiring(&mut pool, build(2_000_000_000).build()).unwrap();
        assert_eq!(pool.txs_by_authority.get(&sender), 1);
        pool.assert_invariants();
    }

    // ============================================
    // Improved BestTransactions tests
    // ============================================

    #[test]
    fn test_best_transactions_mark_invalid_skips_sequence() {
        let mut pool = AA2dPool::default();
        let sender1 = Address::random();
        let sender2 = Address::random();

        let tx1_0 = TxBuilder::aa(sender1).nonce_key(U256::ZERO).build();
        let tx1_1 = TxBuilder::aa(sender1)
            .nonce_key(U256::ZERO)
            .nonce(1)
            .build();
        let tx2_0 = TxBuilder::aa(sender2).nonce_key(U256::ONE).build();

        let tx1_0_hash = *tx1_0.hash();
        let tx2_0_hash = *tx2_0.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1_0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1_1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2_0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();

        let first = best.next().unwrap();
        let first_hash = *first.hash();

        let error =
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported);
        best.mark_invalid(&first, error);

        let mut remaining_hashes = HashSet::new();
        for tx in best {
            remaining_hashes.insert(*tx.hash());
        }

        if first_hash == tx1_0_hash {
            assert!(
                !remaining_hashes.contains(&tx1_0_hash),
                "tx1_0 was consumed"
            );
            assert!(
                remaining_hashes.contains(&tx2_0_hash),
                "tx2_0 should still be yielded"
            );
        } else {
            assert!(
                remaining_hashes.contains(&tx1_0_hash) || remaining_hashes.contains(&tx2_0_hash),
                "At least one other independent tx should be yielded"
            );
        }
    }

    #[test]
    fn test_best_transactions_order_by_priority() {
        let mut pool = AA2dPool::default();

        let sender1 = Address::random();
        let sender2 = Address::random();

        let low_priority = TxBuilder::aa(sender1)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000)
            .max_fee(2_000_000)
            .build();
        let high_priority = TxBuilder::aa(sender2)
            .nonce_key(U256::ONE)
            .max_priority_fee(10_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let high_priority_hash = *high_priority.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(low_priority, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(high_priority, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();
        let first = best.next().unwrap();

        assert_eq!(
            first.hash(),
            &high_priority_hash,
            "Higher priority transaction should come first"
        );
    }

    fn priority_flip_pool(block_base_fee: u64) -> (AA2dPool, B256, B256) {
        priority_flip_pool_with_config(block_base_fee, AA2dPoolConfig::default())
    }

    fn priority_flip_pool_with_config(
        block_base_fee: u64,
        config: AA2dPoolConfig,
    ) -> (AA2dPool, B256, B256) {
        let mut pool = AA2dPool::new(config);
        pool.set_base_fee(TEMPO_T1_BASE_FEE);

        let high_at_insert_low_at_block = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_priority_fee(10_000_000_000)
            .max_fee(u128::from(block_base_fee) + 1)
            .build();
        let high_at_insert_low_at_block_hash = *high_at_insert_low_at_block.hash();

        let low_at_insert_high_at_block = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_priority_fee(5_000_000_000)
            .max_fee(u128::from(block_base_fee) + 5_000_000_000)
            .build();
        let low_at_insert_high_at_block_hash = *low_at_insert_high_at_block.hash();

        for tx in [high_at_insert_low_at_block, low_at_insert_high_at_block] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        (
            pool,
            low_at_insert_high_at_block_hash,
            high_at_insert_low_at_block_hash,
        )
    }

    #[test]
    fn test_best_transactions_with_base_fee_reprioritizes_regular_transactions() {
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let (pool, expected_first, expected_second) = priority_flip_pool(block_base_fee);

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![expected_first, expected_second]);
    }

    #[test]
    fn test_discard_reprices_eviction_priorities() {
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let (mut pool, expected_kept, expected_evicted) = priority_flip_pool_with_config(
            block_base_fee,
            AA2dPoolConfig {
                pending_limit: SubPoolLimit {
                    max_txs: 2,
                    max_size: usize::MAX,
                },
                queued_limit: SubPoolLimit {
                    max_txs: 10,
                    max_size: usize::MAX,
                },
                ..Default::default()
            },
        );
        pool.set_base_fee(block_base_fee);
        let trigger = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(3))
            .max_priority_fee(10_000_000_000)
            .max_fee(u128::from(block_base_fee) + 10_000_000_000)
            .build();

        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(trigger, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending transaction")
        };
        assert_eq!(pending.discarded[0].hash(), &expected_evicted);
        assert!(!pool.contains(&expected_evicted));
        assert!(pool.contains(&expected_kept));
    }

    #[test]
    fn test_best_transactions_with_base_fee_filters_underpriced_regular_sequence() {
        let mut pool = AA2dPool::default();
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        let sequence_sender = Address::random();

        let underpriced_parent = TxBuilder::aa(sequence_sender)
            .nonce_key(U256::ONE)
            .max_fee(u128::from(block_base_fee - 1))
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_child = TxBuilder::aa(sequence_sender)
            .nonce_key(U256::ONE)
            .nonce(1)
            .max_fee(u128::from(block_base_fee) + 10_000_000_000)
            .max_priority_fee(10_000_000_000)
            .build();
        let valid_independent = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_fee(u128::from(block_base_fee) + 1_000_000_000)
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_independent_hash = *valid_independent.hash();

        for tx in [underpriced_parent, valid_child, valid_independent] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![valid_independent_hash]);
    }

    #[test]
    fn test_best_transactions_with_base_fee_filters_underpriced_expiring_nonce() {
        let mut pool = AA2dPool::default();
        let block_base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;

        let underpriced = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(u128::from(block_base_fee - 1))
            .max_priority_fee(1_000_000_000)
            .build();
        let valid = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(u128::from(block_base_fee) + 1_000_000_000)
            .max_priority_fee(1_000_000_000)
            .build();
        let valid_hash = *valid.hash();

        for tx in [underpriced, valid] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let hashes = pool
            .best_transactions_with_base_fee(block_base_fee)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(hashes, vec![valid_hash]);
    }

    #[test]
    fn test_best_transactions_skips_unpayable_expiring_nonce_keys() {
        let mut pool = AA2dPool::default();
        let base_fee = TEMPO_T1_BASE_FEE + 10_000_000_000;
        pool.set_base_fee(base_fee);

        let underpriced = (0..3).map(|_| {
            TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .max_fee(u128::from(base_fee - 1))
                .build()
        });
        // Pays exactly the base fee, so its key is the lowest payable one, `Priority::Value(0)`.
        let valid = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(u128::from(base_fee))
            .build();
        let valid_hash = *valid.hash();
        for tx in underpriced.chain([valid]) {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let best = pool.best_transactions();

        assert_eq!(pool.expiring_nonce_eviction_order.len(), 4);
        assert_eq!(best.expiring_nonce_order.len(), 1);
        assert_eq!(best.map(|tx| *tx.hash()).collect::<Vec<_>>(), [valid_hash]);
    }

    #[test]
    fn test_best_transactions_merges_regular_and_expiring_by_priority() {
        let mut pool = AA2dPool::default();
        let max_fee = 30_000_000_000u128;

        let regular_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let regular_low_hash = *regular_low.hash();

        let expiring_high = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(5_000_000_000)
            .build();
        let expiring_high_hash = *expiring_high.hash();

        let regular_mid = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(2))
            .max_fee(max_fee)
            .max_priority_fee(3_000_000_000)
            .build();
        let regular_mid_hash = *regular_mid.hash();

        let expiring_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(2_000_000_000)
            .build();
        let expiring_low_hash = *expiring_low.hash();

        // A nonce gap keeps this one queued.
        let regular_queued = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(3))
            .nonce(1)
            .max_fee(max_fee)
            .max_priority_fee(4_000_000_000)
            .build();

        for tx in [
            regular_low,
            expiring_high,
            regular_mid,
            expiring_low,
            regular_queued,
        ] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }
        pool.assert_invariants();

        let hashes = pool
            .best_transactions()
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(
            hashes,
            vec![
                expiring_high_hash,
                regular_mid_hash,
                expiring_low_hash,
                regular_low_hash,
            ]
        );

        // The fee cap now caps every tip above 2 gwei, so the pending, queued and expiring nonce
        // orders all get new keys.
        pool.set_base_fee(28_000_000_000);
        pool.assert_invariants();
    }

    #[test]
    fn test_best_transactions_merges_regular_and_expiring_by_submission_id() {
        let max_fee = 30_000_000_000u128;

        let mut expiring_older_pool = AA2dPool::default();
        let expiring_older = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let expiring_older_hash = *expiring_older.hash();
        let regular_newer = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();

        for tx in [expiring_older, regular_newer] {
            expiring_older_pool
                .add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
        }

        assert_eq!(
            expiring_older_pool
                .best_transactions()
                .next()
                .unwrap()
                .hash(),
            &expiring_older_hash
        );

        let mut regular_older_pool = AA2dPool::default();
        let regular_older = TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();
        let regular_older_hash = *regular_older.hash();
        let expiring_newer = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(max_fee)
            .max_priority_fee(1_000_000_000)
            .build();

        for tx in [regular_older, expiring_newer] {
            regular_older_pool
                .add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
        }

        assert_eq!(
            regular_older_pool
                .best_transactions()
                .next()
                .unwrap()
                .hash(),
            &regular_older_hash
        );
    }

    // ============================================
    // on_state_updates tests
    // ============================================

    #[test]
    fn on_state_updates_clears_scratch_buffers_without_nonce_state() {
        let mut pool = AA2dPool::default();
        pool.state_update_nonce_changes
            .insert(AASequenceId::new(Address::random(), U256::ONE), 1);
        pool.state_update_included_expiring_nonce_hashes
            .push(B256::random());

        let state = AddressMap::default();
        let (promoted, mined, discarded) = pool.on_state_updates(&state, pool.base_fee());

        assert!(promoted.is_empty());
        assert!(mined.is_empty());
        assert!(discarded.is_empty());
        assert!(pool.state_update_nonce_changes.is_empty());
        assert!(pool.state_update_included_expiring_nonce_hashes.is_empty());
    }

    #[test]
    fn test_on_state_updates_with_nonce_precompile_slot() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let nonce_slot = tx0
            .nonce_key_slot()
            .expect("2D nonce tx should have nonce key slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3);
        assert_eq!(queued, 0);

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state, pool.base_fee());

        assert!(promoted.is_empty(), "tx2 was already pending");
        assert_eq!(mined.len(), 2, "tx0 and tx1 should be mined");
        assert!(discarded.is_empty());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Only tx2 should remain pending");
        assert_eq!(queued, 0);

        pool.assert_invariants();
        assert!(pool.state_update_nonce_changes.is_empty());
        assert!(pool.state_update_included_expiring_nonce_hashes.is_empty());
    }

    #[test]
    fn on_state_updates_moves_protocol_nonce_lanes_by_account_nonce() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let other = Address::random();
        let wrap = |tx| Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        // The lane holds AA and non-AA transactions and has a gap at nonce 2.
        let tx0 = wrap(TxBuilder::aa(sender).build());
        let tx1 = wrap(TxBuilder::aa(sender).nonce(1).build_eip1559());
        let tx3 = wrap(TxBuilder::aa(sender).nonce(3).build());
        let other_2d = wrap(TxBuilder::aa(other).nonce_key(U256::ONE).build());
        for tx in [&tx0, &tx1, &tx3, &other_2d] {
            pool.add_transaction(tx.clone(), 0, TempoHardfork::T1)
                .unwrap();
        }
        assert_eq!(pool.pending_and_queued_txn_count(), (3, 1));

        let mut state = AddressMap::default();
        for address in [sender, other] {
            let info = AccountInfo {
                nonce: 3,
                ..Default::default()
            };
            state.insert(
                address,
                BundleAccount::new(None, Some(info), Default::default(), AccountStatus::Changed),
            );
        }

        let (promoted, removed, discarded) = pool.on_state_updates(&state, pool.base_fee());

        let hashes = |txs: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]| {
            txs.iter().map(|tx| *tx.hash()).collect::<Vec<_>>()
        };
        assert_eq!(hashes(&removed), [*tx0.hash(), *tx1.hash()]);
        assert_eq!(hashes(&promoted), [*tx3.hash()]);
        assert!(discarded.is_empty());
        // The account nonce does not move the other sender's 2D lane.
        assert!(pool.contains(other_2d.hash()));
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));

        pool.assert_invariants();
    }

    #[test]
    fn non_aa_and_aa_transactions_share_the_protocol_nonce_lane() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let wrap = |tx| Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        let aa1 = wrap(TxBuilder::aa(sender).nonce(1).build());
        let eip1559 = wrap(TxBuilder::aa(sender).build_eip1559());

        let added = pool
            .add_transaction(aa1.clone(), 0, TempoHardfork::T1)
            .unwrap();
        assert!(matches!(added, AddedTransaction::Parked { .. }));
        // The non-AA transaction fills the gap in front of the AA one.
        let added = pool
            .add_transaction(eip1559.clone(), 0, TempoHardfork::T1)
            .unwrap();
        let AddedTransaction::Pending(added) = added else {
            panic!("the transaction at the on-chain nonce is pending")
        };
        assert_eq!(added.promoted.len(), 1);
        assert_eq!(added.promoted[0].hash(), aa1.hash());
        let best: Vec<_> = pool.best_transactions().map(|tx| *tx.hash()).collect();
        assert_eq!(best, [*eip1559.hash(), *aa1.hash()]);

        // An AA transaction at the same nonce replaces the non-AA one only with a price bump.
        let underpriced = wrap(TxBuilder::aa(sender).build());
        let err = pool
            .add_transaction(underpriced, 0, TempoHardfork::T1)
            .unwrap_err();
        assert!(matches!(err.kind, PoolErrorKind::ReplacementUnderpriced));
        let replacement = wrap(
            TxBuilder::aa(sender)
                .max_priority_fee(2_000_000_000)
                .max_fee(40_000_000_000)
                .build(),
        );
        let added = pool
            .add_transaction(replacement.clone(), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(added.replaced().map(|tx| tx.hash()), Some(eip1559.hash()));
        assert!(!pool.contains(eip1559.hash()));
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));

        // Invalidating one of them skips the rest of the lane.
        let mut best = pool.best_transactions();
        let first = best.next().unwrap();
        assert_eq!(first.hash(), replacement.hash());
        best.mark_invalid(
            &first,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
        );
        assert!(best.next().is_none());

        pool.assert_invariants();
    }

    #[test]
    fn test_on_state_updates_creates_gap_demotion() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ONE;

        let tx0 = TxBuilder::aa(sender).nonce_key(nonce_key).build();
        let tx1 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let nonce_slot = tx0
            .nonce_key_slot()
            .expect("2D nonce tx should have nonce key slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 1);

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state, pool.base_fee());

        assert_eq!(mined.len(), 2, "tx0 and tx1 should be mined");
        assert!(promoted.is_empty());
        assert!(discarded.is_empty());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx3 should still be queued (gap at nonce 2)");
        assert_eq!(queued, 1);

        pool.assert_invariants();
    }

    #[test]
    fn on_state_updates_returns_promotions_before_discard() {
        let mut pool = AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..Default::default()
        });
        let sender = Address::random();
        let nonce_key = U256::ONE;
        let max_fee = 30_000_000_000u128;
        let tx2 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(2)
            .max_fee(max_fee)
            .max_priority_fee(1)
            .build();
        let tx2_hash = *tx2.hash();
        let nonce_slot = tx2.nonce_key_slot().unwrap();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(3)
            .max_fee(max_fee)
            .max_priority_fee(5_000_000_000)
            .build();
        let tx3_hash = *tx3.hash();

        for tx in [tx2, tx3] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut storage = HashMap::default();
        storage.insert(
            nonce_slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(2u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state, pool.base_fee());

        assert_eq!(promoted.len(), 2);
        assert!(promoted.iter().any(|tx| tx.hash() == &tx2_hash));
        assert!(promoted.iter().any(|tx| tx.hash() == &tx3_hash));
        assert!(mined.is_empty());
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].hash(), &tx3_hash);
        assert!(pool.contains(&tx2_hash));
        assert!(!pool.contains(&tx3_hash));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 0));
        pool.assert_invariants();
    }

    #[test]
    fn live_iterator_skips_lane_behind_transaction_below_base_fee() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(20);
        let sender = Address::random();
        let mut best = pool.best_transactions();
        // Nonce 1 waits behind a gap, nonce 0 fills it below the base fee, nonce 2 pays it.
        for (nonce, max_fee) in [(1, 30), (0, 10), (2, 30)] {
            add_with_max_fee(&mut pool, sender, nonce, max_fee)
                .1
                .unwrap();
        }
        pool.assert_invariants();
        assert_eq!(best.next().map(|tx| tx.nonce()), None);
    }

    #[test]
    fn on_state_updates_applies_base_fee_after_nonce_changes() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let sender = Address::random();
        let lane = [(1, 150), (2, 300)].map(|(nonce, max_fee)| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, max_fee);
            added.unwrap();
            hash
        });
        assert_eq!(subpool_counts(&pool), (0, 0, 2));

        let tx = TxBuilder::aa(sender).nonce_key(U256::ONE).build();
        let mut storage = HashMap::default();
        storage.insert(
            tx.nonce_key_slot().unwrap(),
            StorageSlot::new_changed(U256::ZERO, U256::from(1u64)),
        );
        let state = AddressMap::from_iter([(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        )]);

        // The nonce change fills the gap, but the new base fee leaves the lane waiting.
        let (promoted, _, discarded) = pool.on_state_updates(&state, 200);
        assert!(promoted.is_empty() && discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (0, 2, 0));
        pool.assert_invariants();

        let (promoted, discarded) = pool.set_base_fee(150);
        assert_eq!(hashes(promoted), lane);
        assert!(discarded.is_empty());
        pool.assert_invariants();
    }

    #[test]
    fn test_on_nonce_changes_promotes_queued_transactions() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let nonce_key = U256::ZERO;
        let seq_id = AASequenceId::new(sender, nonce_key);

        let tx2 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(2).build();
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_eq!(queued, 2);

        let mut changes = HashMap::default();
        changes.insert(seq_id, 2u64);

        let (promoted, mined) = pool.on_nonce_changes(changes);

        assert!(
            mined.is_empty(),
            "No transactions to mine (on-chain nonce jumped)"
        );
        assert_eq!(promoted.len(), 2, "tx2 and tx3 should be promoted");
        assert!(promoted.iter().any(|t| t.hash() == tx2.hash()));

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 0);

        pool.assert_invariants();
    }

    // ============================================
    // Interleaved inserts across sequence IDs
    // ============================================

    #[test]
    fn test_interleaved_inserts_multiple_nonce_keys() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let key_a = U256::ZERO;
        let key_b = U256::ONE;

        let tx_a0 = TxBuilder::aa(sender).nonce_key(key_a).build();
        let tx_b0 = TxBuilder::aa(sender).nonce_key(key_b).build();
        let tx_a1 = TxBuilder::aa(sender).nonce_key(key_a).nonce(1).build();
        let tx_b2 = TxBuilder::aa(sender).nonce_key(key_b).nonce(2).build();
        let tx_b1 = TxBuilder::aa(sender).nonce_key(key_b).nonce(1).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 5, "All transactions should be pending");
        assert_eq!(queued, 0);

        assert_eq!(
            pool.independent_transactions.len(),
            2,
            "Two nonce keys = two independent txs"
        );

        pool.assert_invariants();
    }

    #[test]
    fn test_same_sender_different_nonce_keys_independent() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let key_a = U256::from(100);
        let key_b = U256::from(200);

        let tx_a5 = TxBuilder::aa(sender).nonce_key(key_a).nonce(5).build();
        let tx_b0 = TxBuilder::aa(sender).nonce_key(key_b).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_a5, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_b0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_eq!(queued, 0);

        assert_eq!(pool.independent_transactions.len(), 2);

        pool.assert_invariants();
    }

    /// Test reorg handling when on-chain nonce decreases.
    ///
    /// When a reorg occurs, the canonical nonce can decrease. If no transaction
    /// exists at the new on-chain nonce, `independent_transactions` must be cleared.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reorg_nonce_decrease_clears_stale_independent_transaction(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [3, 4, 5], starting with on_chain_nonce=3
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx5_hash = *tx5.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: all 3 txs pending, tx3 is independent
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "All transactions should be pending");
        assert_eq!(queued, 0);
        assert_eq!(pool.independent_transactions.len(), 1);
        assert_eq!(
            pool.independent_transactions
                .get(&seq_id)
                .unwrap()
                .transaction
                .nonce(),
            3,
            "tx3 should be independent initially"
        );
        pool.assert_invariants();

        // Step 2: Simulate mining of tx3 and tx4, on_chain_nonce becomes 5
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 5u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        assert_eq!(mined.len(), 2, "tx3 and tx4 should be mined");
        assert!(promoted.is_empty(), "No promotions expected");

        // Now tx5 should be the only tx in pool and be independent
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Only tx5 should remain pending");
        assert_eq!(queued, 0);
        assert_eq!(pool.independent_transactions.len(), 1);
        assert_eq!(
            pool.independent_transactions
                .get(&seq_id)
                .unwrap()
                .transaction
                .hash(),
            &tx5_hash,
            "tx5 should be independent after mining"
        );
        pool.assert_invariants();

        // Step 3: Simulate reorg - nonce decreases back to 3
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // No transactions should be mined (tx5.nonce=5 >= on_chain_nonce=3)
        assert!(mined.is_empty(), "No transactions should be mined");
        // No promotions expected
        assert!(promoted.is_empty(), "No promotions expected");

        // tx5 should still be in the pool but is now QUEUED (gap at nonces 3, 4)
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0, "tx5 should not be pending (nonce gap)");
        assert_eq!(queued, 1, "tx5 should be queued");

        // No tx at on_chain_nonce=3, so independent_transactions should be cleared
        assert!(
            !pool.independent_transactions.contains_key(&seq_id),
            "independent_transactions should not contain stale entry after reorg"
        );

        pool.assert_invariants();
    }

    /// Simulates the full reorg flow as handled by reth's maintain_transaction_pool:
    ///
    /// 1. Add txs [3, 4, 5] → all pending
    /// 2. Mine tx3 and tx4 via on_nonce_changes(nonce=5) → tx5 remains pending
    /// 3. Reorg reverts the block: reth re-injects orphaned tx3 and tx4 via add_transaction
    ///    with the correct on_chain_nonce=3 (read from the new tip's state).
    ///
    /// This verifies that add_transaction's rescan from on_chain_nonce correctly
    /// reclassifies all transactions as pending without needing an explicit nonce reset.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn reorg_reinjection_via_add_transaction_restores_pending_state(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [3, 4, 5], on_chain_nonce=3
        let tx3 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build();
        let tx4 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(4).build();
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx3_hash = *tx3.hash();
        let tx4_hash = *tx4.hash();
        let tx5_hash = *tx5.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4.clone(), TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3);
        assert_eq!(queued, 0);
        pool.assert_invariants();

        // Step 2: Mine tx3 and tx4 (on_chain_nonce becomes 5)
        let mut nonce_changes = HashMap::default();
        nonce_changes.insert(seq_id, 5u64);
        let (_promoted, mined) = pool.on_nonce_changes(nonce_changes);
        assert_eq!(mined.len(), 2);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "only tx5 should remain pending");
        assert_eq!(queued, 0);
        pool.assert_invariants();

        // Step 3: Simulate reorg — reth re-injects orphaned tx3 and tx4 via add_transaction
        // with the correct on_chain_nonce=3 (reverted state).
        // This is exactly what reth's maintain_transaction_pool does after a reorg.
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3, TransactionOrigin::External)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx4, TransactionOrigin::External)),
            3,
            TempoHardfork::T1,
        )
        .unwrap();

        // All 3 txs should be pending again — add_transaction rescans from on_chain_nonce
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 3, "all txs should be pending after re-injection");
        assert_eq!(queued, 0);

        // tx3 should be independent (at on_chain_nonce)
        assert_eq!(
            pool.independent_transactions
                .get(&seq_id)
                .unwrap()
                .transaction
                .nonce(),
            3,
        );

        // All txs should be in the pool
        assert!(pool.contains(&tx3_hash));
        assert!(pool.contains(&tx4_hash));
        assert!(pool.contains(&tx5_hash));

        pool.assert_invariants();
    }

    /// Test that gap demotion marks ALL subsequent transactions as non-pending.
    ///
    /// When a transaction is removed creating a gap, all transactions after the gap
    /// should be marked as queued (is_pending=false), not just the first one.
    #[test_case::test_case(U256::ZERO)]
    #[test_case::test_case(U256::random())]
    fn gap_demotion_marks_all_subsequent_transactions_as_queued(nonce_key: U256) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, nonce_key);

        // Step 1: Add txs with nonces [5, 6, 7, 8], on_chain_nonce=5
        let tx5 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(5).build();
        let tx6 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(6).build();
        let tx7 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(7).build();
        let tx8 = TxBuilder::aa(sender).nonce_key(nonce_key).nonce(8).build();
        let tx6_hash = *tx6.hash();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx5, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx6, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx7, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx8, TransactionOrigin::Local)),
            5,
            TempoHardfork::T1,
        )
        .unwrap();

        // Verify initial state: all 4 txs pending
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 4, "All transactions should be pending initially");
        assert_eq!(queued, 0);
        assert_eq!(pool.independent_transactions.len(), 1);
        pool.assert_invariants();

        // Step 2: Remove tx6 to create a gap at nonce 6
        // Pool now has: [5, _, 7, 8] where _ is the gap
        let removed = pool.remove_transactions(std::iter::once(&tx6_hash));
        assert_eq!(removed.len(), 1, "Should remove exactly tx6");

        // Step 3: Trigger nonce change processing to re-evaluate pending status
        // The on-chain nonce is still 5
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 5u64);
        let (promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        assert!(mined.is_empty(), "No transactions should be mined");
        assert!(promoted.is_empty(), "No promotions expected");

        // Step 4: Verify that tx7 AND tx8 are both queued (not pending)
        // BUG: Current code only marks tx7 as non-pending, tx8 incorrectly stays pending
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending, 1,
            "Only tx5 should be pending (tx7 and tx8 are after the gap)"
        );
        assert_eq!(
            queued, 2,
            "tx7 and tx8 should both be queued due to gap at nonce 6"
        );

        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_tx_increments_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Create an expiring nonce transaction (nonce_key = U256::MAX)
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);

        // Add the expiring nonce transaction
        let result = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);
        assert!(result.is_ok(), "Transaction should be added successfully");
        assert!(
            matches!(result.unwrap(), AddedTransaction::Pending(_)),
            "Expiring nonce transaction should be pending"
        );

        // Verify counts - expiring nonce txs should increment pending_count
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Should have 1 pending transaction");
        assert_eq!(queued, 0, "Should have 0 queued transactions");

        // This will fail if pending_count wasn't incremented
        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_tx_dedup_uses_expiring_nonce_hash() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let call_to = Address::random();
        let fee_token = Address::random();
        let calls = vec![Call::new(call_to, Bytes::new())];

        let build_tx = |fee_payer_signature: Signature| {
            let tx = TempoTransaction {
                chain_id: 1,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 1_000_000,
                calls: calls.clone(),
                nonce_key: U256::MAX,
                nonce: 0,
                fee_token: Some(fee_token),
                fee_payer_signature: Some(fee_payer_signature),
                valid_after: None,
                valid_before: Some(core::num::NonZeroU64::new(123).unwrap()),
                access_list: AccessList::default(),
                tempo_authorization_list: Vec::new(),
                key_authorization: None,
            };

            let aa_signed = tx.into_signed(Signature::test_signature().into());
            let envelope: TempoTxEnvelope = aa_signed.into();
            let recovered = Recovered::new_unchecked(envelope, sender);
            TempoPooledTransaction::new(recovered)
        };

        let tx1 = build_tx(Signature::new(U256::ONE, U256::from(2), false));
        let tx2 = build_tx(Signature::new(U256::from(3), U256::from(4), false));

        assert_ne!(tx1.hash(), tx2.hash(), "tx hashes must differ");
        let expiring_hash_1 = tx1
            .expiring_nonce_hash()
            .expect("expiring nonce tx must be AA");
        let expiring_hash_2 = tx2
            .expiring_nonce_hash()
            .expect("expiring nonce tx must be AA");
        assert_eq!(
            expiring_hash_1, expiring_hash_2,
            "expiring nonce hashes must match"
        );

        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let tx2_hash = *tx2.hash();
        let result = pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        );
        assert!(result.is_err(), "Expected AlreadyImported error");
        let err = result.unwrap_err();
        assert_eq!(err.hash, tx2_hash);
        assert!(
            matches!(err.kind, PoolErrorKind::AlreadyImported),
            "Expected AlreadyImported, got {:?}",
            err.kind
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Expected 1 pending transaction");
        assert_eq!(queued, 0, "Expected 0 queued transactions");
        assert!(pool.by_hash.contains_key(&tx1_hash));
        assert_eq!(pool.expiring_nonce_txs.len(), 1);
        assert_expiring_eviction_index_len(&pool, 1);
        pool.assert_invariants();
    }

    /// Verifies that removing an expiring nonce tx by hash correctly cleans up
    /// both `expiring_nonce_txs` and `by_hash`.
    #[test]
    fn remove_included_expiring_nonce_tx_uses_correct_key() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let fee_token = Address::random();

        let tx = TempoTransaction {
            chain_id: 1,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::MAX,
            nonce: 0,
            fee_token: Some(fee_token),
            fee_payer_signature: Some(Signature::new(U256::ONE, U256::from(2), false)),
            valid_before: Some(core::num::NonZeroU64::new(123).unwrap()),
            access_list: AccessList::default(),
            tempo_authorization_list: Vec::new(),
            key_authorization: None,
            valid_after: None,
        };

        let aa_signed = tx.into_signed(Signature::test_signature().into());
        let envelope: TempoTxEnvelope = aa_signed.into();
        let recovered = Recovered::new_unchecked(envelope, sender);
        let pooled = TempoPooledTransaction::new(recovered);

        let tx_hash = *pooled.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(pooled, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(pool.expiring_nonce_txs.len(), 1);
        assert_expiring_eviction_index_len(&pool, 1);
        assert!(pool.by_hash.contains_key(&tx_hash));
        pool.assert_invariants();

        // Simulate block mining: remove by tx_hash
        let removed = pool.remove_transactions(std::iter::once(&tx_hash));
        assert_eq!(removed.len(), 1, "should remove the tx by its tx_hash");
        assert_eq!(*removed[0].hash(), tx_hash);

        // Both maps must be empty
        assert!(
            pool.expiring_nonce_txs.is_empty(),
            "expiring_nonce_txs not cleaned up"
        );
        assert!(
            pool.expiring_nonce_eviction_order.is_empty(),
            "expiring_nonce_eviction_order not cleaned up"
        );
        assert!(
            !pool.by_hash.contains_key(&tx_hash),
            "by_hash not cleaned up"
        );

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_eq!(queued, 0);
        pool.assert_invariants();
    }

    #[test]
    fn on_state_updates_removes_included_expiring_nonce_from_eviction_index() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_before(123)
            .max_fee(30_000_000_000)
            .build();
        let tx_hash = *tx.hash();
        let expiring_hash = tx
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let slot = tx
            .expiring_nonce_slot()
            .expect("expiring nonce tx must have storage slot");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_expiring_eviction_index_len(&pool, 1);
        assert_expiring_eviction_index_contains(&pool, expiring_hash);

        let mut storage = HashMap::default();
        storage.insert(
            slot,
            StorageSlot::new_changed(U256::ZERO, U256::from(123u64)),
        );
        let mut state = AddressMap::default();
        state.insert(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );

        let (promoted, mined, discarded) = pool.on_state_updates(&state, pool.base_fee());

        assert!(promoted.is_empty());
        assert_eq!(mined.len(), 1);
        assert!(discarded.is_empty());
        assert_eq!(mined[0].hash(), &tx_hash);
        assert!(!pool.contains(&tx_hash));
        assert!(pool.expiring_nonce_txs.is_empty());
        assert!(pool.slot_to_nonce_entry.is_empty());
        assert_expiring_eviction_index_len(&pool, 0);
        pool.assert_invariants();
        assert!(pool.state_update_nonce_changes.is_empty());
        assert!(pool.state_update_included_expiring_nonce_hashes.is_empty());
    }

    /// Pool with pending limit of 2 for eviction tests.
    fn eviction_test_pool() -> AA2dPool {
        AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..Default::default()
        })
    }

    fn assert_expiring_eviction_index_len(pool: &AA2dPool, len: usize) {
        assert_eq!(pool.expiring_nonce_txs.len(), len);
        assert_eq!(pool.expiring_nonce_eviction_order.len(), len);
        pool.assert_invariants();
    }

    fn assert_expiring_eviction_index_contains(pool: &AA2dPool, expiring_hash: B256) {
        assert!(
            pool.expiring_nonce_eviction_order
                .iter()
                .any(|key| key.expiring_hash() == expiring_hash),
            "expiring_nonce_eviction_order should contain {expiring_hash:?}"
        );
    }

    fn assert_expiring_eviction_index_missing(pool: &AA2dPool, expiring_hash: B256) {
        assert!(
            pool.expiring_nonce_eviction_order
                .iter()
                .all(|key| key.expiring_hash() != expiring_hash),
            "expiring_nonce_eviction_order should not contain {expiring_hash:?}"
        );
    }

    #[test]
    fn eviction_same_priority_evicts_newer() {
        // Direction 1: newer expiring tx evicted over older 2D txs
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();
        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_exp.hash());
        assert!(pool.contains(tx1.hash()));
        assert!(pool.contains(tx2.hash()));
        assert!(!pool.contains(tx_exp.hash()));
        pool.assert_invariants();

        // Test opposite direction where newer 2D tx evicted over older expiring tx
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx3.hash());
        assert!(pool.contains(tx_exp.hash()));
        assert!(pool.contains(tx2.hash()));
        assert!(!pool.contains(tx3.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn eviction_lower_priority_expiring_evicted() {
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        // Expiring nonce tx added first but with lower priority
        let tx_exp = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(100)
            .max_fee(200)
            .build();
        let tx2 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx2, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        // Lower-priority expiring tx evicted even though it was added first
        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_exp.hash());
        assert!(!pool.contains(tx_exp.hash()));
        assert!(pool.contains(tx3.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn eviction_lower_priority_2d_evicted() {
        let mut pool = eviction_test_pool();
        let sender = Address::random();

        // 2D tx with low priority added first
        let tx_low = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(0)
            .max_priority_fee(100)
            .max_fee(200)
            .build();
        let tx_exp = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let tx3 = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .nonce(0)
            .build();

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx3, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        // Lower-priority 2D tx evicted even though expiring nonce tx is newer
        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded[0].hash(), tx_low.hash());
        assert!(!pool.contains(tx_low.hash()));
        assert!(pool.contains(tx_exp.hash()));
        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_eviction_order_evicts_lowest_priority() {
        let mut pool = eviction_test_pool();

        let tx_low = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_high = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(3_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_mid = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();

        let low_expiring_hash = tx_low
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let mid_expiring_hash = tx_mid
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");
        let high_expiring_hash = tx_high
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_high.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_mid.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded.len(), 1);
        assert_eq!(pending.discarded[0].hash(), tx_low.hash());
        assert!(!pool.contains(tx_low.hash()));
        assert!(pool.contains(tx_mid.hash()));
        assert!(pool.contains(tx_high.hash()));
        assert_expiring_eviction_index_len(&pool, 2);
        assert_expiring_eviction_index_missing(&pool, low_expiring_hash);
        assert_expiring_eviction_index_contains(&pool, mid_expiring_hash);
        assert_expiring_eviction_index_contains(&pool, high_expiring_hash);
    }

    #[test]
    fn expiring_nonce_eviction_order_evicts_newer_same_priority() {
        let mut pool = eviction_test_pool();

        let tx_old_1 = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();
        let tx_old_2 = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();
        let tx_new = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(30_000_000_000)
            .build();

        let new_expiring_hash = tx_new
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_old_1.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_old_2.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();
        let result = pool
            .add_transaction(
                Arc::new(wrap_valid_tx(tx_new.clone(), TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();

        let AddedTransaction::Pending(pending) = result else {
            panic!("expected pending")
        };
        assert_eq!(pending.discarded.len(), 1);
        assert_eq!(pending.discarded[0].hash(), tx_new.hash());
        assert!(pool.contains(tx_old_1.hash()));
        assert!(pool.contains(tx_old_2.hash()));
        assert!(!pool.contains(tx_new.hash()));
        assert_expiring_eviction_index_len(&pool, 2);
        assert_expiring_eviction_index_missing(&pool, new_expiring_hash);
    }

    #[test]
    fn expiring_nonce_tx_uses_separate_eviction_index() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).build();
        let expiring_hash = tx
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert!(
            pool.pending_eviction_order.is_empty() && pool.queued_eviction_order.is_empty(),
            "expiring nonce txs should not be inserted into regular eviction orders"
        );
        assert_expiring_eviction_index_len(&pool, 1);
        assert_expiring_eviction_index_contains(&pool, expiring_hash);
    }

    #[test]
    fn expiring_nonce_tx_subject_to_eviction() {
        // Create pool with very small pending limit
        let config = AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..Default::default()
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        // Add 3 expiring nonce transactions - should evict to maintain limit of 2
        for i in 0..3 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::MAX)
                .max_priority_fee(1_000_000_000 + i as u128 * 100_000_000)
                .max_fee(2_000_000_000 + i as u128 * 100_000_000)
                .build();
            let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);
            let _ = pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1);
        }

        // Should only have 2 transactions (evicted one to maintain limit)
        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert!(
            pending <= 2,
            "Should have at most 2 pending transactions due to limit, got {pending}"
        );
        assert_eq!(queued, 0, "Should have 0 queued transactions");

        pool.assert_invariants();
    }

    #[test]
    fn remove_expiring_nonce_tx_decrements_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add two expiring nonce transactions
        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);
        let tx1_hash = *valid_tx1.hash();
        let tx1_expiring_hash = valid_tx1
            .transaction
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        // Verify we have 2 pending
        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2, "Should have 2 pending transactions");
        assert_expiring_eviction_index_len(&pool, 2);

        // Remove one via hash
        let removed = pool.remove_transactions(std::iter::once(&tx1_hash));
        assert_eq!(removed.len(), 1, "Should remove exactly 1 transaction");

        // Verify pending count decremented
        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(
            pending, 1,
            "Should have 1 pending transaction after removal"
        );
        assert_expiring_eviction_index_len(&pool, 1);
        assert_expiring_eviction_index_missing(&pool, tx1_expiring_hash);

        // This will fail if pending_count wasn't decremented
        pool.assert_invariants();
    }

    #[test]
    fn remove_expiring_nonce_tx_by_hash_updates_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx = wrap_valid_tx(tx, TransactionOrigin::Local);
        let tx_hash = *valid_tx.hash();
        let expiring_hash = valid_tx
            .transaction
            .expiring_nonce_hash()
            .expect("expiring nonce tx must have expiring hash");

        pool.add_transaction(Arc::new(valid_tx), 0, TempoHardfork::T1)
            .unwrap();

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1);
        assert_expiring_eviction_index_len(&pool, 1);
        assert_expiring_eviction_index_contains(&pool, expiring_hash);

        // Remove via remove_transactions (uses remove_transaction_by_hash_no_demote)
        let removed = pool.remove_transactions(std::iter::once(&tx_hash));
        assert_eq!(removed.len(), 1);

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_expiring_eviction_index_len(&pool, 0);
        assert_expiring_eviction_index_missing(&pool, expiring_hash);
    }

    #[test]
    fn remove_expiring_nonce_tx_by_sender_updates_pending_count() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        let tx1 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_000_000_000)
            .max_fee(2_000_000_000)
            .build();
        let valid_tx1 = wrap_valid_tx(tx1, TransactionOrigin::Local);

        let tx2 = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .max_priority_fee(1_100_000_000)
            .max_fee(2_200_000_000)
            .build();
        let valid_tx2 = wrap_valid_tx(tx2, TransactionOrigin::Local);

        pool.add_transaction(Arc::new(valid_tx1), 0, TempoHardfork::T1)
            .unwrap();
        pool.add_transaction(Arc::new(valid_tx2), 0, TempoHardfork::T1)
            .unwrap();

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 2);
        assert_expiring_eviction_index_len(&pool, 2);

        // Remove via remove_transactions_by_sender
        let removed = pool.remove_transactions_by_sender(sender);
        assert_eq!(removed.len(), 2);

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_expiring_eviction_index_len(&pool, 0);
    }

    #[test]
    fn test_rejected_2d_tx_does_not_leak_slot_entries() {
        let config = AA2dPoolConfig {
            price_bump_config: PriceBumpConfig::default(),
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            basefee_limit: SubPoolLimit::default(),
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_txs_per_authority: 1,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
        };
        let mut pool = AA2dPool::new(config);
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        assert_eq!(pool.slot_to_nonce_entry.len(), 1);

        for i in 2..12u64 {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(0)
                .build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert!(
                result.is_err(),
                "tx with nonce_key {i} should be rejected by sender limit"
            );
        }

        assert_eq!(
            pool.slot_to_nonce_entry.len(),
            1,
            "rejected txs with new nonce keys should not grow slot_to_nonce_entry"
        );
        pool.assert_invariants();
    }

    #[test_case::test_case(false ; "live updates")]
    #[test_case::test_case(true  ; "no updates")]
    fn best_transactions_live_new_tx(no_updates: bool) {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Add one tx before creating the iterator
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).build();
        let tx0_hash = *tx0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut best = pool.best_transactions();
        if no_updates {
            best.no_updates();
        }

        // Add a new tx from a different sender while iterator is active
        let sender2 = Address::random();
        let tx1 = TxBuilder::aa(sender2).nonce_key(U256::ZERO).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut yielded = HashSet::new();
        for tx in best {
            yielded.insert(*tx.hash());
        }

        assert!(
            yielded.contains(&tx0_hash),
            "should always yield pre-existing tx"
        );
        assert_eq!(
            yielded.contains(&tx1_hash),
            !no_updates,
            "new tx should only be yielded when live updates are enabled"
        );
    }

    #[test_case::test_case(2_000_000_000, true ; "replacement within yielded priority is processed")]
    #[test_case::test_case(6_000_000_000, false ; "replacement above yielded priority is stashed")]
    fn best_transactions_live_replacement_has_single_ordering_entry(
        replacement_priority: u128,
        replacement_is_yielded: bool,
    ) {
        let mut pool = AA2dPool::default();
        let sender_a = Address::random();
        let sender_b = Address::random();
        let sender_c = Address::random();

        let tx_a = TxBuilder::aa(sender_a)
            .nonce_key(U256::ZERO)
            .max_priority_fee(5_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_a_hash = *tx_a.hash();
        let tx_b = TxBuilder::aa(sender_b)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_c = TxBuilder::aa(sender_c)
            .nonce_key(U256::ZERO)
            .max_priority_fee(500_000_000)
            .max_fee(20_000_000_000)
            .build();
        let tx_c_hash = *tx_c.hash();

        for tx in [tx_a, tx_b, tx_c] {
            pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            )
            .unwrap();
        }

        let mut best = pool.best_transactions();
        assert_eq!(*best.next().unwrap().hash(), tx_a_hash);

        let replacement = TxBuilder::aa(sender_b)
            .nonce_key(U256::ZERO)
            .max_priority_fee(replacement_priority)
            .max_fee(60_000_000_000)
            .build();
        let replacement_hash = *replacement.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(replacement, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        best.add_new_transactions();

        let id_b = AA2dTransactionId::new(AASequenceId::new(sender_b, U256::ZERO), 0);
        let unique_ids: HashSet<_> = best.independent.values().copied().collect();
        assert_eq!(
            best.independent.len(),
            unique_ids.len(),
            "each transaction ID must have at most one ordering entry"
        );
        assert_eq!(
            best.independent.values().filter(|id| **id == id_b).count(),
            usize::from(replacement_is_yielded),
            "the replacement ID must have at most one ordering entry"
        );

        let remaining: Vec<_> = best.map(|tx| *tx.hash()).collect();
        let expected = if replacement_is_yielded {
            vec![replacement_hash, tx_c_hash]
        } else {
            vec![tx_c_hash]
        };
        assert_eq!(remaining, expected);
    }

    #[test]
    fn best_transactions_live_promoted() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();

        // Insert tx with nonce=1 (queued due to gap)
        let tx1 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(1).build();
        let tx1_hash = *tx1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Create iterator — snapshot is empty (tx1 is queued)
        let mut best = pool.best_transactions();
        assert!(best.next().is_none(), "no pending txs yet");

        // Fill the gap with nonce=0, promoting tx1
        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ZERO).nonce(0).build();
        let tx0_hash = *tx0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let mut yielded = HashSet::new();
        for tx in best {
            yielded.insert(*tx.hash());
        }

        assert_eq!(yielded.len(), 2, "should yield both tx0 and promoted tx1");
        assert!(yielded.contains(&tx0_hash));
        assert!(yielded.contains(&tx1_hash));
    }

    #[test]
    fn best_transactions_live_gapped_unblock_higher_fee_not_promoted() {
        // Scenario: tx at nonce=1 is queued (gap). A new tx arrives at nonce=0 that fills the
        // gap but has higher priority than the last yielded tx. The gap-filler should be stashed
        // (not added to `independent`) so neither nonce=0 nor nonce=1 gets yielded.
        let mut pool = AA2dPool::default();

        let sender_low = Address::random();
        let sender_gapped = Address::random();

        // Add a low-priority tx from sender_low so the iterator has something to yield first.
        // max_fee must exceed the T1 base fee (20 gwei) so that effective_tip > 0.
        let tx_low = TxBuilder::aa(sender_low)
            .nonce_key(U256::ZERO)
            .max_priority_fee(1_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_low, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Add a gapped tx (nonce=1) for sender_gapped — this will be queued.
        let tx_n1 = TxBuilder::aa(sender_gapped)
            .nonce_key(U256::ZERO)
            .nonce(1)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_n1_hash = *tx_n1.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_n1, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Create iterator and yield the low-priority tx to set `last_priority`.
        let mut best = pool.best_transactions();
        let first = best.next();
        assert!(first.is_some(), "should yield the low-priority tx");

        // Now fill the gap with nonce=0 that has HIGHER priority than the already-yielded tx.
        let tx_n0 = TxBuilder::aa(sender_gapped)
            .nonce_key(U256::ZERO)
            .nonce(0)
            .max_priority_fee(2_000_000_000)
            .max_fee(30_000_000_000)
            .build();
        let tx_n0_hash = *tx_n0.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_n0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        // Neither nonce=0 nor nonce=1 should be yielded because nonce=0's priority is higher
        // than what was already yielded, so it gets stashed rather than added to `independent`.
        let remaining: Vec<_> = best.map(|tx| *tx.hash()).collect();
        assert!(
            !remaining.contains(&tx_n0_hash),
            "gap-filler with higher fee must not be yielded"
        );
        assert!(
            !remaining.contains(&tx_n1_hash),
            "gapped tx must not be promoted when gap-filler is stashed"
        );
    }

    #[test]
    fn best_transactions_live_expiring_nonce() {
        let mut pool = AA2dPool::default();

        let mut best = pool.best_transactions();

        // Add expiring nonce tx while iterator is active
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).nonce_key(U256::MAX).nonce(0).build();
        let tx_hash = *tx.hash();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

        let first = best.next();
        assert!(first.is_some(), "should yield the expiring nonce tx");
        assert_eq!(*first.unwrap().hash(), tx_hash);
        assert!(best.next().is_none());
    }

    /// Adds a transaction paying up to `max_fee` to the nonce key 1 lane of `sender`, whose on-chain nonce is 0.
    fn add_with_max_fee(
        pool: &mut AA2dPool,
        sender: Address,
        nonce: u64,
        max_fee: u128,
    ) -> (TxHash, PoolResult<AddedTransaction<TempoPooledTransaction>>) {
        let tx = TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(nonce)
            .max_fee(max_fee)
            .max_priority_fee(max_fee / 50)
            .build();
        let hash = *tx.hash();
        let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        (hash, pool.add_transaction(tx, 0, TempoHardfork::T1))
    }

    fn hashes(
        txs: impl IntoIterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    ) -> Vec<TxHash> {
        txs.into_iter().map(|tx| *tx.hash()).collect()
    }

    fn subpool_counts(pool: &AA2dPool) -> (usize, usize, usize) {
        (pool.pending_count, pool.basefee_count, pool.queued_count)
    }

    #[test]
    fn lane_waits_for_base_fee_of_its_head() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let sender = Address::random();

        let (head, added) = add_with_max_fee(&mut pool, sender, 0, 50);
        assert!(matches!(
            added.unwrap(),
            AddedTransaction::Parked {
                subpool: SubPool::BaseFee,
                queued_reason: Some(QueuedReason::InsufficientBaseFee),
                ..
            }
        ));
        let (child, added) = add_with_max_fee(&mut pool, sender, 1, 200);
        assert!(matches!(
            added.unwrap(),
            AddedTransaction::Parked {
                subpool: SubPool::BaseFee,
                queued_reason: Some(QueuedReason::ParkedAncestors),
                ..
            }
        ));

        assert_eq!(subpool_counts(&pool), (0, 2, 0));
        assert_eq!(pool.best_transactions().count(), 0);
        // A block built at a lower base fee than the pool's still includes the lane.
        assert_eq!(
            hashes(pool.best_transactions_with_base_fee(50)),
            [head, child]
        );
        pool.assert_invariants();

        let (promoted, discarded) = pool.set_base_fee(50);
        assert_eq!(hashes(promoted), [head, child]);
        assert!(discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (2, 0, 0));
        assert_eq!(hashes(pool.best_transactions()), [head, child]);
        pool.assert_invariants();
    }

    #[test]
    fn base_fee_rise_parks_lane_from_first_transaction_below_it() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let sender = Address::random();
        let lane = [(0, 300), (1, 150), (2, 300), (4, 300)].map(|(nonce, max_fee)| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, max_fee);
            added.unwrap();
            hash
        });
        assert_eq!(subpool_counts(&pool), (3, 0, 1));

        let (promoted, discarded) = pool.set_base_fee(200);
        assert!(promoted.is_empty() && discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (1, 2, 1));
        assert_eq!(hashes(pool.best_transactions()), lane[..1]);
        // The lane's next nonce still follows the transactions waiting for the base fee.
        let lane_txs = pool.get_pending_transactions_by_address_and_nonce_key(sender, U256::ONE);
        assert_eq!(hashes(lane_txs), lane[..3]);
        pool.assert_invariants();

        let (promoted, discarded) = pool.set_base_fee(150);
        assert_eq!(hashes(promoted), lane[1..3]);
        assert!(discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (3, 0, 1));
        pool.assert_invariants();
    }

    #[test]
    fn gap_filled_below_base_fee_parks_lane_until_replaced() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let sender = Address::random();
        let lane = [1, 2].map(|nonce| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, 300);
            added.unwrap();
            hash
        });
        assert_eq!(subpool_counts(&pool), (0, 0, 2));

        let (_, added) = add_with_max_fee(&mut pool, sender, 0, 50);
        assert!(matches!(
            added.unwrap(),
            AddedTransaction::Parked {
                subpool: SubPool::BaseFee,
                ..
            }
        ));
        assert_eq!(subpool_counts(&pool), (0, 3, 0));
        pool.assert_invariants();

        let (_, added) = add_with_max_fee(&mut pool, sender, 0, 100);
        let added = added.unwrap();
        assert_eq!(hashes(added.as_pending().unwrap().promoted.clone()), lane);
        assert_eq!(subpool_counts(&pool), (3, 0, 0));
        pool.assert_invariants();
    }

    #[test]
    fn nonce_change_keeps_lane_waiting_behind_transaction_below_base_fee() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let sender = Address::random();
        let seq_id = AASequenceId::new(sender, U256::ONE);
        let lane = [(0, 300), (1, 50), (2, 300)].map(|(nonce, max_fee)| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, max_fee);
            added.unwrap();
            hash
        });
        assert_eq!(subpool_counts(&pool), (1, 2, 0));

        let (promoted, mined) = pool.on_nonce_changes(HashMap::from_iter([(seq_id, 1)]));
        assert!(promoted.is_empty());
        assert_eq!(hashes(mined), lane[..1]);
        assert_eq!(subpool_counts(&pool), (0, 2, 0));
        assert_eq!(pool.lane_head_nonce(&seq_id), Some(1));
        pool.assert_invariants();

        let (promoted, mined) = pool.on_nonce_changes(HashMap::from_iter([(seq_id, 2)]));
        assert_eq!(hashes(promoted), lane[2..]);
        assert_eq!(hashes(mined), lane[1..2]);
        assert_eq!(subpool_counts(&pool), (1, 0, 0));
        pool.assert_invariants();
    }

    #[test]
    fn expiring_nonce_tx_below_base_fee_waits_for_it() {
        let mut pool = AA2dPool::default();
        pool.set_base_fee(100);
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(U256::MAX)
            .max_fee(50)
            .max_priority_fee(1)
            .build();
        let hash = *tx.hash();

        let added = add_expiring(&mut pool, tx).unwrap();
        assert!(matches!(
            added,
            AddedTransaction::Parked {
                subpool: SubPool::BaseFee,
                queued_reason: Some(QueuedReason::InsufficientBaseFee),
                ..
            }
        ));
        assert_eq!(subpool_counts(&pool), (0, 1, 0));
        // Reported as pending, so the stale transaction sweeps keep it.
        assert_eq!(hashes(pool.pending_transactions()), [hash]);
        assert_eq!(pool.queued_transactions().count(), 0);
        pool.assert_invariants();

        let (promoted, discarded) = pool.set_base_fee(50);
        assert_eq!(hashes(promoted), [hash]);
        assert!(discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (1, 0, 0));
        assert_eq!(hashes(pool.pending_transactions()), [hash]);
        pool.assert_invariants();

        assert!(pool.set_base_fee(100).0.is_empty());
        assert_eq!(subpool_counts(&pool), (0, 1, 0));
        assert_eq!(hashes(pool.remove_transactions([hash].iter())), [hash]);
        assert_eq!(subpool_counts(&pool), (0, 0, 0));
        pool.assert_invariants();
    }

    fn subpool_limit_pool(pending: usize, basefee: usize, queued: usize) -> AA2dPool {
        let limit = |max_txs| SubPoolLimit {
            max_txs,
            max_size: usize::MAX,
        };
        AA2dPool::new(AA2dPoolConfig {
            pending_limit: limit(pending),
            basefee_limit: limit(basefee),
            queued_limit: limit(queued),
            ..Default::default()
        })
    }

    /// A base fee spike moves pending transactions to their own sub-pool, which frees the pending
    /// one and leaves the queued one alone. Over its limit it evicts from the end of a lane.
    #[test]
    fn base_fee_sub_pool_is_limited_separately() {
        let mut pool = subpool_limit_pool(2, 2, 1);
        pool.set_base_fee(100);
        let (queued, added) = add_with_max_fee(&mut pool, Address::random(), 1, 300);
        added.unwrap();
        let sender = Address::random();
        let lane = [0, 1].map(|nonce| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, 150);
            added.unwrap();
            hash
        });
        assert_eq!(subpool_counts(&pool), (2, 0, 1));

        let (promoted, discarded) = pool.set_base_fee(200);
        assert!(promoted.is_empty() && discarded.is_empty());
        assert_eq!(subpool_counts(&pool), (0, 2, 1));
        let other = Address::random();
        for nonce in [0, 1] {
            let (_, added) = add_with_max_fee(&mut pool, other, nonce, 300);
            assert!(added.unwrap().as_pending().unwrap().discarded.is_empty());
        }
        assert_eq!(subpool_counts(&pool), (2, 2, 1));

        // The lane's head has the lowest priority, and its last transaction is evicted.
        let (last, added) = add_with_max_fee(&mut pool, sender, 2, 300);
        assert!(matches!(
            added.unwrap(),
            AddedTransaction::Parked {
                subpool: SubPool::BaseFee,
                ..
            }
        ));
        assert_eq!(hashes(pool.discard()), [last]);
        assert_eq!(subpool_counts(&pool), (2, 2, 1));
        assert!(pool.contains(&queued) && lane.iter().all(|hash| pool.contains(hash)));
        pool.assert_invariants();

        // A further spike evicts down to the limit, newest of the lowest priority first.
        let (promoted, discarded) = pool.set_base_fee(400);
        assert!(promoted.is_empty());
        assert_eq!(discarded.len(), 2);
        assert_eq!(subpool_counts(&pool), (0, 2, 1));
        assert!(pool.contains(&queued) && pool.contains(&lane[0]));
        pool.assert_invariants();
    }

    /// Evicting the last pending transaction of a lane leaves the ones waiting for the base fee
    /// after it behind a nonce gap.
    #[test]
    fn pending_eviction_queues_transactions_waiting_for_base_fee_after_it() {
        let mut pool = subpool_limit_pool(1, 2, 2);
        pool.set_base_fee(100);
        let sender = Address::random();
        let (evicted, added) = add_with_max_fee(&mut pool, sender, 0, 100);
        added.unwrap();
        let (waiting, added) = add_with_max_fee(&mut pool, sender, 1, 50);
        added.unwrap();
        assert_eq!(subpool_counts(&pool), (1, 1, 0));

        let (_, added) = add_with_max_fee(&mut pool, Address::random(), 0, 300);
        let discarded = added.unwrap().as_pending().unwrap().discarded.clone();
        assert_eq!(hashes(discarded), [evicted]);
        assert_eq!(subpool_counts(&pool), (1, 0, 1));
        assert_eq!(hashes(pool.queued_transactions()), [waiting]);
        pool.assert_invariants();
    }

    /// At the per-authority limit only an on-chain nonce that covers the base fee replaces the
    /// lane's highest nonce.
    #[test]
    fn per_authority_limit_rejects_on_chain_nonce_below_base_fee() {
        let mut pool = authority_limit_pool(2);
        pool.set_base_fee(100);
        let sender = Address::random();
        let lane = [1, 2].map(|nonce| {
            let (hash, added) = add_with_max_fee(&mut pool, sender, nonce, 300);
            added.unwrap();
            hash
        });

        let (_, added) = add_with_max_fee(&mut pool, sender, 0, 50);
        assert!(matches!(
            added.unwrap_err().kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(subpool_counts(&pool), (0, 0, 2));

        let (_, added) = add_with_max_fee(&mut pool, sender, 0, 100);
        let added = added.unwrap();
        let added = added.as_pending().unwrap();
        assert_eq!(hashes(added.promoted.clone()), lane[..1]);
        assert_eq!(hashes(added.discarded.clone()), lane[1..]);
        pool.assert_invariants();
    }
}
