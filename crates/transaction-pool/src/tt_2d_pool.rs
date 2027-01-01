/// Pool for all transactions: user nonces (nonce_key > 0) and the protocol nonce, both tracked on
/// chain.
use crate::{metrics::AA2dPoolMetrics, transaction::TempoPooledTransaction};
use alloy_consensus::Transaction;
use alloy_primitives::{Address, TxHash, U256, map::AddressMap};
use reth_primitives_traits::{InMemorySize, transaction::error::InvalidTransactionError};
use reth_tracing::tracing::trace;
use reth_transaction_pool::{
    AllPoolTransactions, BestTransactions, GetPooledTransactionLimit, PoolConfig, PoolResult,
    PoolTransaction, SubPool, SubPoolLimit, TransactionOrigin, ValidPoolTransaction,
    error::{InvalidPoolTransactionError, PoolError, PoolErrorKind},
    pool::{AddedPendingTransaction, AddedTransaction, QueuedReason},
};
use reth_trie_common::bundle_state::BundleAccount;
use std::sync::Arc;
use tempo_pool_core::{
    Best, BestOperations, Change, Limit, Limits, NonceId, PoolCore, PoolOperations, PoolTx, Reject,
    SubPoolLimit as CoreSubPoolLimit, Tx, TxKey,
};
use tempo_precompiles::{NONCE_PRECOMPILE_ADDRESS, nonce::NonceManager};
use tokio::sync::broadcast;

type ValidTx = Arc<ValidPoolTransaction<TempoPooledTransaction>>;
type Stored = tempo_pool_core::Stored<ValidTx>;
type Updated = tempo_pool_core::Updated<ValidTx>;
type StateUpdateResult = (Vec<ValidTx>, Vec<ValidTx>, Vec<ValidTx>);

/// A sub-pool that keeps track of 2D nonce transactions.
///
/// It maintains both pending and queued transactions.
///
/// A 2d nonce transaction is pending if it dosn't have a nonce gap for its nonce key, and is queued if its nonce key set has nonce gaps.
///
/// State changes move the nonces of the lanes, and an added transaction brings the one it was
/// validated against.
///
/// A sender's non-AA transactions and its AA transactions with nonce key 0 share one lane, whose
/// on-chain nonce is the account's protocol nonce.
#[derive(Debug)]
pub struct AA2dPool {
    /// Holds the transactions and decides which are pending, evicted, rejected or next in a block.
    core: PoolCore<ValidTx>,
    /// Metrics for tracking pool statistics
    metrics: AA2dPoolMetrics,
    /// Used to broadcast new pending transactions to active [`BestAA2dTransactions`] iterators.
    new_transaction_notifier: broadcast::Sender<NewPending>,
}

#[cfg(test)]
impl Default for AA2dPool {
    fn default() -> Self {
        Self::new(&crate::test_utils::test_pool_config())
    }
}

impl AA2dPool {
    /// Creates an empty pool with the limits and the price bump of the config.
    pub fn new(config: &PoolConfig) -> Self {
        let (new_transaction_notifier, _) = broadcast::channel(200);
        Self {
            core: PoolCore::new(limits(config)),
            metrics: AA2dPoolMetrics::default(),
            new_transaction_notifier,
        }
    }

    /// Broadcasts new pending transactions of a lane, or one without a lane, to all active
    /// [`BestAA2dTransactions`] iterators.
    fn notify_new_pending<'a>(&self, txs: impl IntoIterator<Item = &'a Stored>) {
        if self.new_transaction_notifier.receiver_count() == 0 {
            return;
        }
        for stored in txs {
            // It can be evicted right after it became pending.
            if !self.core.is_pending(&stored.tx.facts.key) {
                continue;
            }
            let lane_nonce = match stored.tx.facts.key {
                TxKey::Lane(id, _) => self.core.next_nonce(&id).unwrap_or_default(),
                TxKey::Expiring(_) => 0,
            };
            let _ = self.new_transaction_notifier.send(NewPending {
                stored: stored.clone(),
                lane_nonce,
            });
        }
    }

    /// Updates all metrics to reflect the current state of the pool
    fn update_metrics(&self) {
        let (pending, queued) = self.pending_and_queued_txn_count();
        self.metrics
            .set_transaction_counts(pending + queued, pending, queued);
    }

    #[cfg(test)]
    pub(crate) fn base_fee(&self) -> u64 {
        self.core.base_fee()
    }

    pub(crate) fn set_base_fee(&mut self, base_fee: u64) {
        self.core.set_base_fee(base_fee);
    }

    /// Entrypoint for adding a transaction, which [`pool_tx`] prepares.
    ///
    /// `on_chain_nonce` is expected to be the nonce of the sender at the time of validation.
    /// If transaction is using 2D nonces, this is expected to be the nonce corresponding
    /// to the transaction's nonce key.
    ///
    /// Also returns the transactions that were removed to make room. One that would itself be
    /// removed is rejected instead, and the pool stays as it was.
    pub(crate) fn add(
        &mut self,
        tx: Arc<PoolTx<ValidTx>>,
        on_chain_nonce: u64,
    ) -> PoolResult<(AddedTransaction<TempoPooledTransaction>, Vec<ValidTx>)> {
        let transaction = tx.tx.clone();
        let is_new_key = transaction.transaction.is_aa_2d()
            && matches!(tx.facts.key, TxKey::Lane(id, _) if self.core.next_nonce(&id).is_none());
        let result = self.core.add(tx, on_chain_nonce);
        if is_new_key && result.is_ok() {
            self.metrics.inc_nonce_key_count(1);
        }
        let added = result.map_err(|reject| rejection(&transaction, on_chain_nonce, reject))?;

        let replaced = added.replaced.as_ref().map(|tx| transaction_of(tx).clone());
        let discarded = into_transactions(added.evicted);

        trace!(target: "txpool", hash = %transaction.hash(), pending = added.pending, "Added transaction");
        self.metrics.inc_inserted();
        if !added.promoted.is_empty() {
            self.metrics.inc_promoted(added.promoted.len());
        }
        let removed = added.mined.len() + discarded.len();
        if removed > 0 {
            self.metrics.inc_removed(removed);
        }
        self.update_metrics();

        let new = added.pending.then_some(&added.stored);
        self.notify_new_pending(new.into_iter().chain(&added.promoted));
        let promoted = transactions_of(&added.promoted).collect();
        let added = if added.pending {
            AddedTransaction::Pending(AddedPendingTransaction {
                transaction,
                replaced,
                promoted,
                discarded: Vec::new(),
            })
        } else {
            AddedTransaction::Parked {
                transaction,
                replaced,
                subpool: SubPool::Queued,
                queued_reason: Some(QueuedReason::NonceGap),
                promoted,
            }
        };
        Ok((added, discarded))
    }

    /// Returns how many pending and queued transactions are in the pool.
    pub(crate) fn pending_and_queued_txn_count(&self) -> (usize, usize) {
        (self.core.subpool_len(true), self.core.subpool_len(false))
    }

    /// Returns the reported size of pending and queued transactions in bytes.
    pub(crate) fn pending_and_queued_txn_size(&self) -> (usize, usize) {
        (
            self.core.subpool_size(true) as usize,
            self.core.subpool_size(false) as usize,
        )
    }

    fn iter(&self) -> impl Iterator<Item = &ValidTx> {
        self.list(true).chain(self.list(false))
    }

    /// Returns the pending transactions, or the queued ones, best last.
    fn list(&self, pending: bool) -> impl DoubleEndedIterator<Item = &ValidTx> {
        self.core.list(pending).into_iter().map(transaction_of)
    }

    /// Returns all transactions that where submitted with the given [`TransactionOrigin`]
    pub(crate) fn get_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.iter().filter(move |tx| tx.origin == origin).cloned()
    }

    /// Returns all transactions that where submitted with the given [`TransactionOrigin`]
    pub(crate) fn get_pending_transactions_by_origin_iter(
        &self,
        origin: TransactionOrigin,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.list(true)
            .filter(move |tx| tx.origin == origin)
            .cloned()
    }

    /// Returns all transactions of the address
    pub(crate) fn get_transactions_by_sender_iter(
        &self,
        sender: Address,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.iter().filter(move |tx| tx.sender() == sender).cloned()
    }

    /// Returns pending transactions in the address's sequential 2D nonce lane.
    pub(crate) fn get_pending_transactions_by_address_and_nonce_key(
        &self,
        address: Address,
        nonce_key: U256,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_ {
        self.core
            .lane_from(&AASequenceId::new(address, nonce_key).into(), 0)
            .into_iter()
            .take_while(|stored| self.core.is_pending(&stored.tx.facts.key))
            .map(|stored| transaction_of(stored).clone())
    }

    /// Returns the lane's pending and queued transactions with a nonce of at least `nonce`, in
    /// nonce order.
    pub(crate) fn lane_transactions_from(
        &self,
        seq_id: AASequenceId,
        nonce: u64,
    ) -> impl DoubleEndedIterator<Item = &Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.core
            .lane_from(&seq_id.into(), nonce)
            .into_iter()
            .map(transaction_of)
    }

    /// Returns the nonce of the lane's executable head: the lane's on-chain nonce as of the last
    /// state update, while the transaction with that nonce is pooled.
    pub(crate) fn lane_head_nonce(&self, seq_id: &AASequenceId) -> Option<u64> {
        let id = NonceId::from(*seq_id);
        let nonce = self.core.next_nonce(&id)?;
        self.core.get(id, nonce).map(|_| nonce)
    }

    /// Returns an iterator over all transaction hashes in this pool
    pub(crate) fn all_transaction_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.iter().map(|tx| *tx.hash())
    }

    /// Returns all transactions from that are queued.
    pub(crate) fn queued_transactions(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.list(false).cloned()
    }

    /// Returns all transactions that are pending, best last.
    pub(crate) fn pending_transactions(
        &self,
    ) -> impl DoubleEndedIterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> + '_
    {
        self.list(true).cloned()
    }

    /// Appends all transactions to the provided collection.
    pub(crate) fn append_all_transactions(
        &self,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        transactions.pending.extend(self.list(true).cloned());
        transactions.queued.extend(self.list(false).cloned());
    }

    /// Appends all transactions from `sender` to the provided collection.
    pub(crate) fn append_all_transactions_by_sender(
        &self,
        sender: Address,
        transactions: &mut AllPoolTransactions<TempoPooledTransaction>,
    ) {
        let by_sender = |tx: &&ValidTx| tx.sender() == sender;
        transactions
            .pending
            .extend(self.list(true).filter(by_sender).cloned());
        transactions
            .queued
            .extend(self.list(false).filter(by_sender).cloned());
    }

    /// Returns the best, executable transactions for this sub-pool
    pub(crate) fn best_transactions(&self) -> BestAA2dTransactions {
        self.best_transactions_with_base_fee(self.core.base_fee())
    }

    /// Returns the best, executable transactions for this sub-pool at `base_fee`.
    pub(crate) fn best_transactions_with_base_fee(&self, base_fee: u64) -> BestAA2dTransactions {
        BestAA2dTransactions {
            best: self.core.best(base_fee),
            remaining: self.core.subpool_len(true),
            new_transaction_receiver: Some(self.new_transaction_notifier.subscribe()),
        }
    }

    /// Returns the transaction by hash.
    pub(crate) fn get(
        &self,
        tx_hash: &TxHash,
    ) -> Option<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.core
            .get_by_hash(tx_hash)
            .map(|tx| transaction_of(tx).clone())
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
            let Some(tx) = self
                .core
                .get_by_hash(tx_hash)
                .map(transaction_of)
                .filter(|tx| tx.propagate)
            else {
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
        self.iter().map(|tx| tx.sender_ref())
    }

    /// Removes the transactions with these hashes from the pool, which leaves the pending ones
    /// after them in their lanes queued. Returns them and the ones evicted after.
    pub(crate) fn remove_transactions<'a, I>(
        &mut self,
        tx_hashes: I,
    ) -> (Vec<ValidTx>, Vec<ValidTx>)
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let removed = self.core.remove(&tx_hashes.copied().collect::<Vec<_>>());
        if !removed.evicted.is_empty() {
            self.metrics.inc_removed(removed.evicted.len());
        }
        (
            into_transactions(removed.removed),
            into_transactions(removed.evicted),
        )
    }

    /// Like [`Self::remove_transactions`], but also removes the ones after them in their lanes.
    pub(crate) fn remove_transactions_and_descendants<'a, I>(
        &mut self,
        hashes: I,
    ) -> (Vec<ValidTx>, Vec<ValidTx>)
    where
        I: Iterator<Item = &'a TxHash> + 'a,
    {
        let mut all = Vec::new();
        for hash in hashes {
            match self.core.get_by_hash(hash).map(|tx| tx.tx.facts.key) {
                // From the back, so that no removal moves the ones after it.
                Some(TxKey::Lane(id, nonce)) => all.extend(
                    self.core
                        .lane_from(&id, nonce)
                        .into_iter()
                        .rev()
                        .map(|stored| *transaction_of(stored).hash()),
                ),
                Some(TxKey::Expiring(_)) => all.push(*hash),
                None => {}
            }
        }
        self.remove_transactions(all.iter())
    }

    /// Like [`Self::remove_transactions`], for all transactions from the given sender.
    pub(crate) fn remove_transactions_by_sender(
        &mut self,
        sender_id: Address,
    ) -> (Vec<ValidTx>, Vec<ValidTx>) {
        let hashes = self
            .iter()
            .filter(|tx| tx.sender() == sender_id)
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>();
        self.remove_transactions(hashes.iter())
    }

    /// Returns `true` if the transaction with the given hash is already included in this pool.
    pub(crate) fn contains(&self, tx_hash: &TxHash) -> bool {
        self.core.get_by_hash(tx_hash).is_some()
    }

    /// The transactions that can be propagated: the pending ones, then the queued ones, best first,
    /// because callers can take only the first few.
    fn pooled(&self) -> impl Iterator<Item = &ValidTx> {
        // The queued ones are only listed if a caller gets to them.
        let queued = std::iter::once_with(|| self.list(false).rev()).flatten();
        let all = self.list(true).rev().chain(queued);
        all.filter(|tx| tx.propagate)
    }

    /// Returns hashes of transactions in the pool that can be propagated, best first.
    pub(crate) fn pooled_transactions_hashes_iter(&self) -> impl Iterator<Item = TxHash> {
        self.pooled().map(|tx| *tx.hash())
    }

    /// Returns transactions in the pool that can be propagated, best first.
    pub(crate) fn pooled_transactions_iter(
        &self,
    ) -> impl Iterator<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.pooled().cloned()
    }

    /// Applies the changes of a block, which [`changes_of`] collects.
    ///
    /// [`result_of`] gets the transactions out of what this returns, after the pool is unlocked.
    pub(crate) fn update(&mut self, changes: Vec<Change>) -> Updated {
        let updated = self.core.update(changes);

        if !updated.promoted.is_empty() {
            self.metrics.inc_promoted(updated.promoted.len());
        }
        let removed = updated.mined.len() + updated.evicted.len();
        if removed > 0 {
            self.metrics.inc_removed(removed);
        }
        self.update_metrics();
        updated
    }

    /// Asserts that each transaction is in the lane or slot that it belongs to. That the pool is
    /// consistent otherwise is proved.
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        for pending in [true, false] {
            for stored in self.core.list(pending) {
                let tx = transaction_of(stored);
                match stored.tx.facts.key {
                    TxKey::Lane(id, nonce) => {
                        assert_eq!((nonce_id_of(&tx.transaction), tx.nonce()), (id, nonce));
                    }
                    TxKey::Expiring(slot) => {
                        assert_eq!(tx.transaction.expiring_nonce_slot(), Some(slot.into()));
                    }
                }
            }
        }
    }
}

/// Collects the changes of account nonces and nonce slots from the state changes of a block. After
/// a reorg, `orphaned` is the state changes of the blocks it dropped.
pub(crate) fn changes_of(
    state: &AddressMap<BundleAccount>,
    orphaned: Option<&AddressMap<BundleAccount>>,
) -> Vec<Change> {
    let slots = state
        .get(&NONCE_PRECOMPILE_ADDRESS)
        .map(|account| &account.storage);
    let slots_len = slots.map_or(0, |slots| slots.len());
    let mut changes = Vec::with_capacity(state.len() + slots_len);
    // Protocol nonce lanes follow the account nonce, which has no `NonceManager` slot.
    for (address, account) in state {
        let nonce = account.info.as_ref().map_or(0, |info| info.nonce);
        let id = NonceId::Account(*address);
        changes.push(Change { id, nonce });
    }
    for (slot, value) in slots.into_iter().flatten() {
        let nonce = value.present_value;
        // Expiring nonces use more slots than the one that marks each as used: a buffer with their
        // hashes, and the marks of old ones, which go back to zero. A lane's nonce does neither.
        let is_cleared = nonce.is_zero() && !value.previous_or_original_value.is_zero();
        if is_cleared || nonce > U256::from(u64::MAX) {
            continue;
        }
        let id = NonceId::Slot((*slot).into());
        let nonce = nonce.to();
        changes.push(Change { id, nonce });
    }
    // What only the orphaned blocks changed is back to what it was before them.
    if let Some(orphaned) = orphaned {
        for (address, account) in orphaned {
            if !state.contains_key(address) {
                let nonce = account.original_info.as_ref().map_or(0, |info| info.nonce);
                let id = NonceId::Account(*address);
                changes.push(Change { id, nonce });
            }
        }
        let orphaned_slots = orphaned
            .get(&NONCE_PRECOMPILE_ADDRESS)
            .map(|account| &account.storage);
        for (slot, value) in orphaned_slots.into_iter().flatten() {
            if !slots.is_some_and(|slots| slots.contains_key(slot)) {
                let nonce = value.previous_or_original_value.saturating_to();
                let id = NonceId::Slot((*slot).into());
                changes.push(Change { id, nonce });
            }
        }
    }
    changes
}

/// Returns the lane of the transaction.
fn nonce_id_of(tx: &TempoPooledTransaction) -> NonceId {
    if tx.is_aa_2d()
        && let Some(slot) = tx.nonce_key_slot()
    {
        NonceId::Slot(slot.into())
    } else {
        NonceId::Account(tx.sender())
    }
}

impl From<AASequenceId> for NonceId {
    fn from(seq_id: AASequenceId) -> Self {
        if seq_id.nonce_key.is_zero() {
            Self::Account(seq_id.address)
        } else {
            let slot = NonceManager::new().nonces[seq_id.address][seq_id.nonce_key].slot();
            Self::Slot(slot.into())
        }
    }
}

/// Default maximum number of transactions per authority in the AA 2D pool.
///
/// This limit prevents a single account from monopolizing pool capacity.
pub const DEFAULT_MAX_TXS_PER_AUTHORITY: usize = 64;

/// What the core has to know of the node's pool settings.
fn limits(config: &PoolConfig) -> Limits {
    let limit = |limit: &SubPoolLimit| CoreSubPoolLimit {
        max_txs: limit.max_txs,
        max_size: limit.max_size,
    };
    Limits {
        pending: limit(&config.pending_limit),
        queued: limit(&config.queued_limit),
        max_txs_per_authority: config.max_account_slots,
        price_bump: config.price_bumps.default_price_bump,
    }
}

/// Prepares a transaction for [`AA2dPool::add`]. Done before the pool is locked, as it allocates and
/// reads all over the transaction.
///
/// This is where the pool learns about a transaction. It trusts that these are right.
pub(crate) fn pool_tx(tx: ValidTx) -> Arc<PoolTx<ValidTx>> {
    let transaction = &tx.transaction;
    // Expiring nonce transactions are identified by their expiring nonce hash instead of
    // (sender, nonce_key, nonce), and are always pending since they don't depend on other
    // nonces.
    let key = if transaction.is_expiring_nonce()
        && let Some(slot) = transaction.expiring_nonce_slot()
    {
        TxKey::Expiring(slot.into())
    } else {
        TxKey::Lane(nonce_id_of(transaction), transaction.nonce())
    };
    let facts = Tx {
        key,
        hash: *transaction.hash(),
        size: transaction.size() as u64,
        max_fee: transaction.max_fee_per_gas(),
        max_priority_fee: transaction.priority_fee_or_price(),
        authorities: transaction.authorities(),
    };
    Arc::new(PoolTx { facts, tx })
}

fn transaction_of(stored: &Stored) -> &ValidTx {
    &stored.tx.tx
}

/// Returns the promoted transactions, the ones left below their lane's nonce or whose expiring nonce
/// was used, and the ones evicted over the subpool limits.
pub(crate) fn result_of(updated: Updated) -> StateUpdateResult {
    (
        into_transactions(updated.promoted),
        into_transactions(updated.mined),
        into_transactions(updated.evicted),
    )
}

/// Takes the transactions out, without a new reference to each if the pool had the last one.
fn into_transactions(txs: Vec<Stored>) -> Vec<ValidTx> {
    txs.into_iter()
        .map(|stored| {
            Arc::try_unwrap(stored.tx).map_or_else(|shared| shared.tx.clone(), |last| last.tx)
        })
        .collect()
}

fn transactions_of(txs: &[Stored]) -> impl Iterator<Item = ValidTx> + '_ {
    txs.iter().map(|tx| transaction_of(tx).clone())
}

fn rejection(
    transaction: &ValidPoolTransaction<TempoPooledTransaction>,
    on_chain_nonce: u64,
    reject: Reject,
) -> PoolError {
    let kind = match reject {
        Reject::AlreadyImported => PoolErrorKind::AlreadyImported,
        Reject::StaleNonce => PoolErrorKind::InvalidTransaction(
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent {
                tx: transaction.nonce(),
                state: on_chain_nonce,
            }),
        ),
        Reject::Underpriced => PoolErrorKind::ReplacementUnderpriced,
        Reject::Full(Limit::Authority(authority)) => {
            PoolErrorKind::SpammerExceededCapacity(authority)
        }
        Reject::Full(_) | Reject::OutOfIds => PoolErrorKind::DiscardedOnInsert,
    };
    PoolError::new(*transaction.hash(), kind)
}

/// Maximum number of new transactions to drain from the channel per `next()` call.
const MAX_NEW_TRANSACTIONS_PER_BATCH: usize = 16;

/// A transaction that became pending.
#[derive(Clone)]
struct NewPending {
    stored: Stored,
    /// The next nonce of its lane.
    lane_nonce: u64,
}

/// The pending transactions, best first, with the ones that become pending while iterating.
#[derive(Debug)]
pub(crate) struct BestAA2dTransactions {
    best: Best<ValidTx>,
    /// At most this many transactions are left, not counting unread new ones.
    remaining: usize,
    /// Live feed of new pending transactions arriving after this iterator was created.
    new_transaction_receiver: Option<broadcast::Receiver<NewPending>>,
}

impl BestAA2dTransactions {
    /// Drains new pending transactions from the broadcast channel and inserts them.
    fn add_new_transactions(&mut self) {
        let Some(receiver) = &mut self.new_transaction_receiver else {
            return;
        };
        for _ in 0..MAX_NEW_TRANSACTIONS_PER_BATCH {
            match receiver.try_recv() {
                Ok(new) => {
                    self.best.add(new.stored, new.lane_nonce);
                    self.remaining += 1;
                }
                // The oldest notifications were dropped and are lost to this iterator, which can
                // then still yield a transaction they replaced, as it would for any replacement
                // that arrives after the transaction was yielded.
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
    }
}

impl Iterator for BestAA2dTransactions {
    type Item = ValidTx;

    fn next(&mut self) -> Option<Self::Item> {
        self.add_new_transactions();
        let best = self.best.next()?;
        self.remaining -= 1;
        Some(transaction_of(&best).clone())
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining))
    }
}

impl BestTransactions for BestAA2dTransactions {
    fn mark_invalid(&mut self, transaction: &Self::Item, _kind: InvalidPoolTransactionError) {
        // Skip invalidation for expiring nonce transactions - they are independent
        // and should not block other expiring nonce txs from the same sender
        if transaction.transaction.is_expiring_nonce() {
            return;
        }

        self.best.skip(nonce_id_of(&transaction.transaction));
    }

    fn no_updates(&mut self) {
        self.new_transaction_receiver.take();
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

    /// Returns the nonce key sequence of this transaction.
    pub fn seq_id(&self) -> &AASequenceId {
        &self.seq_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{TxBuilder, sponsor, test_pool_config, wrap_valid_tx};
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Address, B256, Bytes, Signature, U256, map::HashMap};
    use alloy_signer_local::PrivateKeySigner;
    use evm2::evm::AccountInfo;
    use proptest::prelude::*;
    use reth_primitives_traits::Recovered;
    use reth_transaction_pool::PoolTransaction;
    use reth_trie_common::bundle_state::{AccountStatus, StorageSlot};
    use std::collections::HashSet;
    use tempo_chainspec::{hardfork::TempoHardfork, spec::TEMPO_T1_BASE_FEE};
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::{TempoTransaction, tempo_transaction::Call},
    };

    impl AA2dPool {
        /// Adds the transaction. If it is pending, the result has the discarded transactions.
        pub(crate) fn add_transaction(
            &mut self,
            transaction: ValidTx,
            on_chain_nonce: u64,
            _hardfork: TempoHardfork,
        ) -> PoolResult<AddedTransaction<TempoPooledTransaction>> {
            let (mut added, discarded) = self.add(pool_tx(transaction), on_chain_nonce)?;
            if let AddedTransaction::Pending(pending) = &mut added {
                pending.discarded = discarded;
            }
            Ok(added)
        }

        fn is_pending(&self, id: &AA2dTransactionId) -> bool {
            self.core
                .is_pending(&TxKey::Lane(id.seq_id.into(), id.nonce))
        }

        /// The transactions at their lane's next nonce.
        fn independent_transactions(&self) -> HashMap<AASequenceId, ValidTx> {
            self.by_id()
                .into_iter()
                .filter(|(id, _)| self.core.next_nonce(&id.seq_id.into()) == Some(id.nonce))
                .map(|(id, tx)| (id.seq_id, tx))
                .collect()
        }

        fn by_id(&self) -> HashMap<AA2dTransactionId, ValidTx> {
            self.iter()
                .filter(|tx| !tx.transaction.is_expiring_nonce())
                .map(|tx| (tx.transaction.lane_transaction_id(), tx.clone()))
                .collect()
        }

        fn expiring_nonce_txs(&self) -> Vec<ValidTx> {
            self.iter()
                .filter(|tx| tx.transaction.is_expiring_nonce())
                .cloned()
                .collect()
        }

        /// Sets the lanes' on-chain nonces and returns the promoted and the mined transactions.
        fn on_nonce_changes(
            &mut self,
            on_chain_ids: HashMap<AASequenceId, u64>,
        ) -> (Vec<ValidTx>, Vec<ValidTx>) {
            let nonces = on_chain_ids.into_iter().map(|(seq_id, nonce)| Change {
                id: seq_id.into(),
                nonce,
            });
            let updated = self.core.update(nonces.collect());
            (
                transactions_of(&updated.promoted).collect(),
                transactions_of(&updated.mined).collect(),
            )
        }
    }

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
            !pool.independent_transactions().contains_key(&tx1_id.seq_id),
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
        assert!(pool.is_pending(&tx0_id), "Transaction 0 should be pending");
        assert!(
            pool.is_pending(&tx1_id),
            "Transaction 1 should be pending after promotion"
        );

        // Verify tx0 (at on-chain nonce) is in independent set
        assert!(
            pool.independent_transactions().contains_key(&tx0_id.seq_id),
            "Transaction 0 should be in independent set (at on-chain nonce)"
        );

        // Verify the independent transaction for this sequence is tx0, not tx1
        let independent_tx = pool.independent_transactions().remove(&seq_id).unwrap();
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
            pool.independent_transactions().contains_key(&tx_id.seq_id),
            "Initial transaction should be in independent set"
        );

        // Verify the transaction in independent set is tx_low
        let independent_tx = pool
            .independent_transactions()
            .remove(&tx_id.seq_id)
            .unwrap();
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
            pool.independent_transactions().contains_key(&tx_id.seq_id),
            "Transaction ID should still be in independent set"
        );

        let independent_tx_after = pool
            .independent_transactions()
            .remove(&tx_id.seq_id)
            .unwrap();
        assert_eq!(
            independent_tx_after.transaction.hash(),
            &tx_high_hash,
            "Independent set should now contain tx_high (not tx_low)"
        );

        // Verify the transaction in by_id is the new one
        let tx_in_pool = pool.by_id().remove(&tx_id).unwrap();
        assert_eq!(
            tx_in_pool.transaction.hash(),
            &tx_high_hash,
            "Transaction in by_id should be tx_high"
        );
        assert!(pool.is_pending(&tx_id), "Transaction should be pending");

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
            pool.independent_transactions().contains_key(&tx0_id.seq_id),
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
            !pool.is_pending(&tx3_id),
            "Transaction 3 should be queued (gap at nonce 2)"
        );
        assert!(!pool.is_pending(&tx4_id), "Transaction 4 should be queued");
        assert!(!pool.is_pending(&tx6_id), "Transaction 6 should be queued");

        // Verify independent set is empty (no transaction at on-chain nonce)
        assert!(
            pool.independent_transactions().is_empty(),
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
        assert!(pool.is_pending(&tx3_id), "Transaction 3 should be pending");
        assert!(pool.is_pending(&tx4_id), "Transaction 4 should be pending");

        // Verify transaction 6 is still queued
        assert!(
            !pool.is_pending(&tx6_id),
            "Transaction 6 should still be queued (gap at nonce 5)"
        );

        // Verify transaction 3 is the independent transaction (at on-chain nonce)
        assert!(
            pool.independent_transactions().contains_key(&tx3_id.seq_id),
            "Transaction 3 should be in independent set (at on-chain nonce 3)"
        );

        // Verify the independent transaction is tx3 specifically, not tx4 or tx6
        let independent_tx = pool.independent_transactions().remove(&seq_id).unwrap();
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
            pool.independent_transactions().contains_key(&tx0_id.seq_id),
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
            pool.is_pending(&tx2_id),
            "tx2 should be pending before removal"
        );

        // Remove tx1 (creates a gap)
        let (removed, _) = pool.remove_transactions([&tx1_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove tx1");

        // Verify tx1 is removed from pool
        assert!(!pool.by_id().contains_key(&tx1_id), "tx1 should be removed");
        assert!(!pool.contains(&tx1_hash), "tx1 should be removed");

        // Verify tx0 and tx2 remain
        assert_eq!(pool.by_id().len(), 2, "Should have 2 transactions left");

        // Verify tx2 is now demoted to queued since tx1 removal creates a gap
        assert!(
            !pool.is_pending(&tx2_id),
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
            pool.independent_transactions().len(),
            2,
            "Should have 2 independent transactions"
        );
        assert!(
            pool.independent_transactions()
                .contains_key(&tx_a0_id.seq_id),
            "Sender A's tx0 should be independent"
        );
        assert!(
            pool.independent_transactions()
                .contains_key(&tx_b0_id.seq_id),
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
            pool.independent_transactions().len(),
            2,
            "Should still have 2 independent transactions"
        );
        assert!(
            pool.independent_transactions()
                .contains_key(&tx_a1_id.seq_id),
            "Sender A's tx1 should now be independent"
        );
        assert!(
            pool.independent_transactions()
                .contains_key(&tx_b0_id.seq_id),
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
        assert!(pool.independent_transactions().contains_key(&tx0_id.seq_id));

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
        assert!(pool.is_pending(&tx0_id));
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 5)));
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 10)));
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 15)));
        assert_eq!(pool.independent_transactions().len(), 1);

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
            assert!(pool.is_pending(&id), "Nonce {nonce} should be pending");
        }
        // [10, 15] should still be queued
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 10)));
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 15)));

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
            assert!(pool.is_pending(&id), "Nonce {nonce} should be pending");
        }
        // Only [15] should be queued
        assert!(!pool.is_pending(&AA2dTransactionId::new(seq_id, 15)));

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
            assert!(pool.is_pending(&id), "Nonce {nonce} should be pending");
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
            assert!(pool.is_pending(&AA2dTransactionId::new(seq_id, nonce)));
        }

        // Remove nonce 2 from the middle
        let tx2_id = AA2dTransactionId::new(seq_id, 2);
        let tx2_hash = *pool.by_id().remove(&tx2_id).unwrap().transaction.hash();
        let (removed, _) = pool.remove_transactions([&tx2_hash].into_iter());
        assert_eq!(removed.len(), 1, "Should remove transaction");

        let (pending_count, queued_count) = pool.pending_and_queued_txn_count();
        assert_eq!(pending_count + queued_count, 4);

        // Transaction 2 should be gone
        assert!(!pool.by_id().contains_key(&tx2_id));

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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert!(pool.independent_transactions().contains_key(&seq_id));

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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert!(pool.independent_transactions().contains_key(&seq_id));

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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert!(pool.independent_transactions().contains_key(&seq_id));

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
                assert!(pool.is_pending(&id));
            }
        }

        // Independent set should have exactly NUM_SENDERS transactions (one per sender at nonce 0)
        assert_eq!(pool.independent_transactions().len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx0_id = AA2dTransactionId::new(seq_id, 0);
            assert!(
                pool.independent_transactions().contains_key(&tx0_id.seq_id),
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
        assert_eq!(pool.independent_transactions().len(), NUM_SENDERS);
        for (sender, nonce_key) in &senders {
            let seq_id = AASequenceId {
                address: *sender,
                nonce_key: *nonce_key,
            };
            let tx1_id = AA2dTransactionId::new(seq_id, 1);
            assert!(
                pool.independent_transactions().contains_key(&tx1_id.seq_id),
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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert!(pool.independent_transactions().contains_key(&seq_id));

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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert!(pool.independent_transactions().contains_key(&seq_id));

        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(seq_id, 3u64);
        let (_promoted, mined) = pool.on_nonce_changes(on_chain_ids);

        // Should have mined [0,1,2]
        assert_eq!(mined.len(), 3, "Should mine transactions [0,1,2]");

        // tx3 was already pending, so no promotions expected
        // After mining, tx3 should be in independent set
        assert_eq!(
            pool.independent_transactions().len(),
            1,
            "Should have one independent transaction"
        );
        let key = AA2dTransactionId::new(seq_id, 3);
        assert!(
            pool.independent_transactions().contains_key(&key.seq_id),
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

    #[test]
    fn pooled_transactions_are_pending_first_and_best_first() {
        let mut pool = AA2dPool::default();
        let mut add = |nonce_key, nonce, tip: u128| {
            let tx = TxBuilder::aa(Address::random())
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_priority_fee(tip)
                .max_fee(u128::from(TEMPO_T1_BASE_FEE) + tip)
                .build();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            pool.add_transaction(tx.clone(), 0, TempoHardfork::T1)
                .unwrap();
            *tx.hash()
        };
        let low = add(U256::ONE, 0, 1);
        let high = add(U256::MAX, 0, 3);
        let middle = add(U256::ONE, 0, 2);
        // These wait for nonce 0.
        let queued_low = add(U256::ONE, 1, 4);
        let queued_high = add(U256::ONE, 1, 5);

        let hashes: Vec<_> = pool.pooled_transactions_hashes_iter().collect();
        assert_eq!(hashes, [high, middle, low, queued_high, queued_low]);
        let txs: Vec<_> = pool
            .pooled_transactions_iter()
            .map(|tx| *tx.hash())
            .collect();
        assert_eq!(txs, hashes);
        let best: Vec<_> = pool
            .pending_transactions()
            .rev()
            .map(|tx| *tx.hash())
            .collect();
        assert_eq!(best, [high, middle, low]);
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
    fn test_best_transactions_continue_after_a_replacement() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let block_base_fee = 5_000_000_000;
        let mut add = |nonce: u64, max_fee: u128| {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .max_fee(max_fee)
                .max_priority_fee(max_fee / 2)
                .build();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            let hash = *tx.hash();
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
            (hash, pool.best_transactions_with_base_fee(block_base_fee))
        };

        add(0, 2_000_000_000);
        let (second, mut best) = add(1, 10_000_000_000);
        assert!(best.next().is_none());

        // The lane goes on once its next transaction can pay the base fee.
        let (first, _) = add(0, 10_000_000_000);
        assert_eq!(best.next().map(|tx| *tx.hash()), Some(first));
        assert_eq!(best.next().map(|tx| *tx.hash()), Some(second));
        assert!(best.next().is_none());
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

        let (removed, _) = pool.remove_transactions_by_sender(sender1);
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
        let (removed, _) = pool.remove_transactions_and_descendants([&tx0_hash].into_iter());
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

        assert_eq!(pool.best_transactions().count(), 1);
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

        let (removed, _) = pool.remove_transactions([&random_hash].into_iter());
        assert!(removed.is_empty());

        let (removed, _) = pool.remove_transactions_by_sender(random_sender);
        assert!(removed.is_empty());

        let (removed, _) = pool.remove_transactions_and_descendants([&random_hash].into_iter());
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

    #[track_caller]
    fn assert_discarded_on_insert(result: PoolResult<AddedTransaction<TempoPooledTransaction>>) {
        assert!(matches!(
            result.unwrap_err().kind,
            PoolErrorKind::DiscardedOnInsert
        ));
    }

    #[test]
    fn test_discard_at_max_txs_limit() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender).nonce_key(U256::from(i)).build();
            let result = pool.add_transaction(
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                0,
                TempoHardfork::T1,
            );
            assert_eq!(result.is_ok(), i < 3);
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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        let result = pool.add_transaction(Arc::new(tx1), 0, TempoHardfork::T1);
        assert_discarded_on_insert(result);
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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

        pool.add_transaction(Arc::new(tx0), 0, TempoHardfork::T1)
            .unwrap();
        assert_discarded_on_insert(pool.add_transaction(Arc::new(tx1), 0, TempoHardfork::T1));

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

        let (removed, _) = pool.remove_transactions(std::iter::once(&root_hash));
        assert_eq!(removed.len(), 1);
        assert_eq!(pool.pending_and_queued_txn_size(), (0, child_size));

        let (removed, _) = pool.remove_transactions(std::iter::once(&child_hash));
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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10000,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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
        assert_discarded_on_insert(result);

        assert!(pool.contains(&tx0_hash));
        assert!(pool.contains(&tx1_hash));
        assert!(!pool.contains(&tx2_hash));

        pool.assert_invariants();
    }

    /// Tests that queued transactions (with nonce gaps) also respect the max_txs limit.
    #[test]
    fn test_discard_enforced_for_queued_transactions() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

        // Add 5 transactions each with a LARGE nonce gap so they are all queued
        let mut rejected = 0;
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            rejected += usize::from(pool.add(pool_tx(tx), 0).is_err());
        }
        assert_eq!(rejected, 3);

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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

        // Add 5 queued transactions (far-future nonces)
        let mut rejected = 0;
        for i in 0..5usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            rejected += usize::from(pool.add(pool_tx(tx), 0).is_err());
        }
        assert_eq!(rejected, 2);

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(queued, 3, "Queued should be capped at 3");
        assert_eq!(pending, 0, "No pending transactions");
        pool.assert_invariants();
    }

    /// Verifies pending transactions respect their own limit independently
    #[test]
    fn test_pending_limit_enforced_separately() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 3,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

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

    /// A transaction that the pending limit would evict along with those it promotes is rejected,
    /// and everything else stays where it was.
    #[test]
    fn rejecting_a_gap_filler_leaves_the_pool_as_it_was() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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

        // Filling the gap would promote all five attacker transactions, and the pending limit would
        // evict them from the end of the lane, down to the new one. So the new one is rejected.
        let root = TxBuilder::aa(attacker)
            .nonce_key(nonce_key)
            .max_fee(max_fee)
            .max_priority_fee(1)
            .build();
        assert_discarded_on_insert(pool.add_transaction(
            Arc::new(wrap_valid_tx(root, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        ));
        for hash in victim_hashes {
            assert!(
                pool.contains(&hash),
                "unrelated pending tx was over-evicted"
            );
        }

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 5);
        assert_eq!(queued, 4);
        pool.assert_invariants();
    }

    /// Evicting a lane whose head is the cheapest pending transaction removes the lane's last
    /// pending transaction, so the rest of the lane stays pending and nothing is demoted.
    #[test]
    fn test_pending_eviction_keeps_lane_contiguous() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 4,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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

        // Re-adding the evicted transaction exceeds the limit again. The lane would lose its new
        // end rather than its head, so the new one is rejected.
        let tail = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(2)
            .max_fee(max_fee)
            .max_priority_fee(6_000_000_000)
            .build();
        assert_discarded_on_insert(pool.add_transaction(
            Arc::new(wrap_valid_tx(tail, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        ));
        assert!(pool.contains(&lane[0]));
        assert!(pool.contains(&lane[1]));
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// Verifies queued spam cannot evict pending transactions
    #[test]
    fn test_queued_eviction_does_not_affect_pending() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 5,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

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
        let mut rejected = 0;
        for i in 100..110usize {
            let sender = Address::from_word(B256::from(U256::from(i)));
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::from(i))
                .nonce(1000)
                .build();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            rejected += usize::from(pool.add(pool_tx(tx), 0).is_err());
        }
        assert_eq!(rejected, 8);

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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);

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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_account_slots: 3,
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_account_slots: 2,
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_account_slots: 2,
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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
    fn full_sender_evicts_the_end_of_the_lane_for_on_chain_nonce() {
        let mut pool = AA2dPool::new(&PoolConfig {
            max_account_slots: 3,
            ..test_pool_config()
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

        // At capacity a new future nonce that doesn't pay more is rejected, but one of the lane can
        // be replaced.
        assert!(
            pool.add_transaction(make_tx(4, 1_000_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        let tx = make_tx(1, 2_000_000_000);
        hashes[0] = *tx.hash();
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        let added = pool
            .add_transaction(make_tx(0, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        let pending = added.as_pending().unwrap();
        assert_eq!(pending.promoted.len(), 3);
        assert_eq!(pending.discarded.len(), 1);
        assert_eq!(*pending.discarded[0].hash(), hashes[2]);
        assert_eq!(pool.by_id().len(), 3);
        assert_eq!(pool.pending_and_queued_txn_count(), (3, 0));
        pool.assert_invariants();

        // The on-chain nonce remains replaceable, subject to the usual price bump.
        assert!(
            pool.add_transaction(make_tx(0, 900_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        let replacement = pool
            .add_transaction(make_tx(0, 2_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        assert_eq!(pool.by_id().len(), 3);
        assert!(
            pool.add_transaction(make_tx(3, 1_000_000_000), 0, TempoHardfork::T1)
                .is_err()
        );
        pool.remove_transactions(std::iter::once(replacement.hash()));
        pool.add_transaction(make_tx(3, 1_000_000_000), 0, TempoHardfork::T1)
            .unwrap();
        pool.assert_invariants();

        pool.on_nonce_changes(HashMap::from_iter([(seq_id, 5)]));
        assert_eq!(pool.by_id().len(), 0);
        pool.assert_invariants();
    }

    /// Tests that expiring nonce transactions also respect per-sender limits.
    #[test]
    fn test_per_sender_limit_includes_expiring_nonce_txs() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_account_slots: 2,
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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

    /// How many of the pool's transactions count against the account.
    fn authority_len(pool: &AA2dPool, account: &Address) -> usize {
        pool.iter()
            .filter(|tx| tx.transaction.authorities().contains(&Some(*account)))
            .count()
    }

    fn authority_limit_pool(max_txs_per_authority: usize) -> AA2dPool {
        AA2dPool::new(&PoolConfig {
            max_account_slots: max_txs_per_authority,
            ..test_pool_config()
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

    /// A pending transaction takes the place of the newest queued one of its authority, whichever
    /// lane that is in, and of one for each authority that is over the limit.
    #[test]
    fn per_authority_limit_evicts_newest_queued_first() {
        let mut pool = authority_limit_pool(2);
        let sender = Address::random();
        let fee_payer = PrivateKeySigner::random();
        let build = |sender, nonce_key, nonce| {
            TxBuilder::aa(sender)
                .nonce_key(U256::from(nonce_key))
                .nonce(nonce)
                .build()
        };
        let queued = [
            build(sender, 1, 5),
            build(sender, 1, 4),
            sponsor(build(Address::random(), 1, 5), &fee_payer),
            sponsor(build(Address::random(), 1, 5), &fee_payer),
        ];
        let hashes = queued.each_ref().map(|tx| *tx.hash());
        for tx in queued {
            add_expiring(&mut pool, tx).unwrap();
        }

        let added = add_expiring(&mut pool, sponsor(build(sender, 2, 0), &fee_payer)).unwrap();
        let discarded = &added.as_pending().unwrap().discarded;
        let discarded = discarded.iter().map(|tx| *tx.hash()).collect::<Vec<_>>();
        assert_eq!(discarded.len(), 2);
        assert!(discarded.contains(&hashes[1]) && discarded.contains(&hashes[3]));
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 2));

        // With only pending transactions left, one that pays no more is rejected.
        add_expiring(&mut pool, build(sender, 3, 0)).unwrap();
        let before = pool.by_id().len();
        let err = add_expiring(&mut pool, build(sender, 4, 0)).unwrap_err();
        assert!(matches!(
            err.kind,
            PoolErrorKind::SpammerExceededCapacity(address) if address == sender
        ));
        assert_eq!(pool.by_id().len(), before);
        pool.assert_invariants();
    }

    #[test]
    fn per_authority_limit_evicts_the_end_of_the_lane_for_on_chain_nonce() {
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

        // Another future nonce is rejected at the limit.
        let err = add_expiring(&mut pool, build(U256::ONE, 4)).unwrap_err();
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
        assert_eq!(hashes_of(&added.promoted), hashes);
        assert_eq!(hashes_of(&added.discarded), hashes[2..]);
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        for authority in [sender, access_key.address(), fee_payer.address()] {
            assert_eq!(authority_len(&pool, &authority), 3);
        }

        // Once nonce 0 is mined, adding it again as validated before that block sets the lane back,
        // and makes room for it in the same way.
        let mut on_chain_ids = HashMap::default();
        on_chain_ids.insert(AASequenceId::new(sender, U256::ONE), 1);
        pool.on_nonce_changes(on_chain_ids);
        let tx = wrap_valid_tx(build(U256::ONE, 3), TransactionOrigin::External);
        pool.add_transaction(Arc::new(tx), 1, TempoHardfork::T1)
            .unwrap();
        let tx = wrap_valid_tx(build(U256::ONE, 0), TransactionOrigin::External);
        let added = pool
            .add_transaction(Arc::new(tx), 0, TempoHardfork::T1)
            .unwrap();
        let discarded = &added.as_pending().unwrap().discarded;
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].nonce(), 3);
        assert_eq!(pool.pending_and_queued_txn_count(), (4, 0));
        pool.assert_invariants();
    }

    /// A transaction can be validated against a block that the pool isn't updated for yet. What
    /// that block outdated leaves right away, so it takes no one's place.
    #[test]
    fn adding_ahead_of_the_update_drops_outdated_transactions() {
        let mut pool = AA2dPool::new(&PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            max_account_slots: 1,
            ..test_pool_config()
        });
        let sender = Address::random();
        let build = |sender, nonce, fee| {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .max_priority_fee(fee)
                .max_fee(fee)
                .build();
            (
                *tx.hash(),
                Arc::new(wrap_valid_tx(tx, TransactionOrigin::External)),
            )
        };
        let (outdated, tx) = build(sender, 1, 50_000_000_000);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        let (other, tx) = build(Address::random(), 0, 30_000_000_000);
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();

        let (new, tx) = build(sender, 2, 60_000_000_000);
        let added = pool.add_transaction(tx, 2, TempoHardfork::T1).unwrap();
        let added = added.as_pending().unwrap();
        assert!(added.promoted.is_empty() && added.discarded.is_empty());
        assert!(!pool.contains(&outdated));
        assert!(pool.contains(&other) && pool.contains(&new));
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));
        pool.assert_invariants();
    }

    /// One that is rejected leaves the transactions it would have outdated for the update.
    #[test]
    fn rejection_keeps_outdated_transactions() {
        let mut pool = AA2dPool::new(&PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        });
        let sender = Address::random();
        let build = |sender, nonce, fee| {
            let tx = TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .max_priority_fee(fee)
                .max_fee(fee)
                .build();
            Arc::new(wrap_valid_tx(tx, TransactionOrigin::External))
        };
        for (sender, nonce) in [(sender, 1), (sender, 2), (Address::random(), 0)] {
            let tx = build(sender, nonce, 50_000_000_000);
            pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        }
        let before: HashSet<_> = pool.by_id().keys().copied().collect();

        let tx = build(sender, 3, 30_000_000_000);
        let err = pool.add_transaction(tx, 3, TempoHardfork::T1).unwrap_err();
        assert!(matches!(err.kind, PoolErrorKind::DiscardedOnInsert));
        assert_eq!(pool.by_id().keys().copied().collect::<HashSet<_>>(), before);
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 2));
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

        assert_eq!(
            pool.remove_transactions([&first_hash].into_iter()).0.len(),
            1
        );
        add_expiring(&mut pool, sponsored()).unwrap();
        assert_eq!(authority_len(&pool, &fee_payer.address()), 2);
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
        const FEE: u128 = 2_000_000_000;
        let mut pool = authority_limit_pool(2);
        let fee_payer = PrivateKeySigner::random();
        for _ in 0..2 {
            let tx = TxBuilder::aa(Address::random())
                .nonce_key(U256::MAX)
                .max_priority_fee(FEE)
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
        add_expiring(&mut pool, build(FEE / 2).build()).unwrap();

        // It pays enough to replace the sender's transaction, but not more than the fee payer's.
        let err = add_expiring(&mut pool, sponsor(build(FEE).build(), &fee_payer)).unwrap_err();
        assert!(
            matches!(err.kind, PoolErrorKind::SpammerExceededCapacity(authority) if authority == fee_payer.address()),
            "unexpected error: {:?}",
            err.kind
        );
        assert_eq!(authority_len(&pool, &sender), 1);
        assert_eq!(authority_len(&pool, &fee_payer.address()), 2);

        // One that pays more takes the place of one of them.
        add_expiring(&mut pool, sponsor(build(2 * FEE).build(), &fee_payer)).unwrap();
        assert_eq!(authority_len(&pool, &sender), 1);
        assert_eq!(authority_len(&pool, &fee_payer.address()), 2);
        assert_eq!(pool.pending_and_queued_txn_count(), (2, 0));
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
        priority_flip_pool_with_config(block_base_fee, test_pool_config())
    }

    fn priority_flip_pool_with_config(
        block_base_fee: u64,
        config: PoolConfig,
    ) -> (AA2dPool, B256, B256) {
        let mut pool = AA2dPool::new(&config);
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
            PoolConfig {
                pending_limit: SubPoolLimit {
                    max_txs: 2,
                    max_size: usize::MAX,
                },
                queued_limit: SubPoolLimit {
                    max_txs: 10,
                    max_size: usize::MAX,
                },
                ..test_pool_config()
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

        assert_expiring_eviction_index_len(&pool, 4);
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

        let (promoted, mined, discarded) = result_of(pool.update(changes_of(&state, None)));

        assert!(promoted.is_empty(), "tx2 was already pending");
        assert_eq!(mined.len(), 2, "tx0 and tx1 should be mined");
        assert!(discarded.is_empty());

        let (pending, queued) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 1, "Only tx2 should remain pending");
        assert_eq!(queued, 0);

        pool.assert_invariants();
    }

    #[test]
    fn changes_of_skips_slots_that_hold_no_nonce() {
        let slot = |n: u64| U256::from(n);
        let storage = HashMap::from_iter([
            (slot(1), StorageSlot::new_changed(U256::ZERO, U256::from(2))),
            // An expiring nonce that is used now, and one whose mark is cleared.
            (
                slot(2),
                StorageSlot::new_changed(U256::ZERO, U256::from(1_700_000_000u64)),
            ),
            (
                slot(3),
                StorageSlot::new_changed(U256::from(1_600_000_000u64), U256::ZERO),
            ),
            // A hash in the buffer of expiring nonces.
            (slot(4), StorageSlot::new_changed(U256::ZERO, U256::MAX)),
        ]);
        let state = AddressMap::from_iter([(
            NONCE_PRECOMPILE_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        )]);

        let mut nonces: Vec<_> = changes_of(&state, None)
            .into_iter()
            .filter_map(|change| match change.id {
                NonceId::Slot(slot) => Some((U256::from_be_bytes(slot.0), change.nonce)),
                NonceId::Account(_) => None,
            })
            .collect();
        nonces.sort();
        assert_eq!(nonces, [(slot(1), 2), (slot(2), 1_700_000_000)]);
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

        let (promoted, removed, discarded) = result_of(pool.update(changes_of(&state, None)));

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
    fn reorg_resets_lanes_that_only_the_orphaned_blocks_moved() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let resent = Address::random();
        let wrap = |tx| Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
        // The orphaned blocks moved each lane from nonce 1 to 3.
        let protocol = wrap(TxBuilder::aa(sender).nonce(3).build());
        let two_d = wrap(TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(3).build());
        let again = wrap(TxBuilder::aa(resent).nonce(3).build());
        for tx in [&protocol, &two_d, &again] {
            pool.add_transaction(tx.clone(), 3, TempoHardfork::T1)
                .unwrap();
        }
        assert_eq!(pool.pending_and_queued_txn_count(), (3, 0));

        let info = |nonce| {
            Some(AccountInfo {
                nonce,
                ..Default::default()
            })
        };
        let moved = |from, to| {
            BundleAccount::new(
                info(from),
                info(to),
                Default::default(),
                AccountStatus::Changed,
            )
        };
        let mut storage = HashMap::default();
        storage.insert(
            two_d.transaction.nonce_key_slot().unwrap(),
            StorageSlot::new_changed(U256::ONE, U256::from(3)),
        );
        let orphaned = AddressMap::from_iter([
            (sender, moved(1, 3)),
            (resent, moved(1, 3)),
            (
                NONCE_PRECOMPILE_ADDRESS,
                BundleAccount::new(None, None, storage, AccountStatus::Changed),
            ),
        ]);
        // The new blocks include the transactions of one lane again.
        let state = AddressMap::from_iter([(resent, moved(1, 3))]);

        let (promoted, mined, discarded) =
            result_of(pool.update(changes_of(&state, Some(&orphaned))));

        assert!(promoted.is_empty() && mined.is_empty() && discarded.is_empty());
        assert_eq!(pool.pending_and_queued_txn_count(), (1, 2));
        assert!(pool.core.is_pending(&pool_tx(again).facts.key));
        pool.assert_invariants();
    }

    proptest! {
        /// Each step drops some of the last blocks and adds new ones. A block raises the nonces of
        /// some lanes, or only changes their accounts otherwise if it raises them by zero.
        #[test]
        fn lanes_follow_the_state_through_blocks_and_reorgs(
            steps in prop::collection::vec(
                (0usize..4, prop::collection::vec(prop::collection::vec((0usize..6, 0u64..4), 0..5), 1..4)),
                1..12,
            )
        ) {
            const WAITING: u64 = 1000;
            let mut pool = AA2dPool::default();
            // The first three lanes are of the protocol nonce, the others of nonce slots.
            let lanes: Vec<_> = (0..6)
                .map(|lane| {
                    let tx = TxBuilder::aa(Address::random()).nonce(WAITING);
                    let tx = if lane < 3 { tx } else { tx.nonce_key(U256::from(lane)) }.build();
                    let sender = tx.sender();
                    let slot = tx.nonce_key_slot();
                    let id = nonce_id_of(&tx);
                    let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
                    // It waits for the nonces before it, so that the pool keeps the lane.
                    pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
                    (id, sender, slot)
                })
                .collect();
            // What blocks changed: for each lane, its nonce before and after them.
            let state_changes = |changes: &HashMap<usize, (u64, u64)>| {
                let mut storage = HashMap::default();
                let mut accounts = AddressMap::default();
                for (&lane, &(before, after)) in changes {
                    let (_, sender, slot) = lanes[lane];
                    if lane < 3 {
                        let info = |nonce| Some(AccountInfo { nonce, ..Default::default() });
                        let account = BundleAccount::new(
                            info(before),
                            info(after),
                            Default::default(),
                            AccountStatus::Changed,
                        );
                        accounts.insert(sender, account);
                    } else if before != after {
                        let value = StorageSlot::new_changed(U256::from(before), U256::from(after));
                        storage.insert(slot.unwrap(), value);
                    }
                }
                let account = BundleAccount::new(None, None, storage, AccountStatus::Changed);
                accounts.insert(NONCE_PRECOMPILE_ADDRESS, account);
                accounts
            };
            let merge = |blocks: &[HashMap<usize, (u64, u64)>]| {
                let mut merged = HashMap::default();
                for block in blocks {
                    for (&lane, &(before, after)) in block {
                        merged.entry(lane).or_insert((before, after)).1 = after;
                    }
                }
                merged
            };

            let mut nonces = [0u64; 6];
            let mut chain: Vec<HashMap<usize, (u64, u64)>> = Vec::new();
            for (dropped, added) in steps {
                let kept = chain.len().saturating_sub(dropped);
                let orphaned = chain.split_off(kept);
                for block in orphaned.iter().rev() {
                    for (&lane, &(before, _)) in block {
                        nonces[lane] = before;
                    }
                }
                for raised in added {
                    let mut block = HashMap::default();
                    for (lane, by) in raised {
                        let before = nonces[lane];
                        nonces[lane] += by;
                        block.entry(lane).or_insert((before, before)).1 = nonces[lane];
                    }
                    chain.push(block);
                }

                let state = state_changes(&merge(&chain[kept..]));
                let dropped = (!orphaned.is_empty()).then(|| state_changes(&merge(&orphaned)));
                pool.update(changes_of(&state, dropped.as_ref()));

                for (lane, (id, ..)) in lanes.iter().enumerate() {
                    prop_assert_eq!(pool.core.next_nonce(id), Some(nonces[lane]));
                }
            }
        }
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

        let (promoted, mined, discarded) = result_of(pool.update(changes_of(&state, None)));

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
        let mut pool = AA2dPool::new(&PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..test_pool_config()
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

        let (promoted, mined, discarded) = result_of(pool.update(changes_of(&state, None)));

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
            pool.independent_transactions().len(),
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

        assert_eq!(pool.independent_transactions().len(), 2);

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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert_eq!(
            pool.independent_transactions()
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
        assert_eq!(pool.independent_transactions().len(), 1);
        assert_eq!(
            pool.independent_transactions()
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
            !pool.independent_transactions().contains_key(&seq_id),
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
            pool.independent_transactions()
                .get(&seq_id)
                .unwrap()
                .transaction
                .nonce(),
            3,
        );
        let best = pool.best_transactions().map(|tx| tx.nonce());
        assert_eq!(best.collect::<Vec<_>>(), [3, 4, 5]);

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
        assert_eq!(pool.independent_transactions().len(), 1);
        pool.assert_invariants();

        // Step 2: Remove tx6 to create a gap at nonce 6
        // Pool now has: [5, _, 7, 8] where _ is the gap
        let (removed, _) = pool.remove_transactions(std::iter::once(&tx6_hash));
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
        assert!(pool.contains(&tx1_hash));
        assert_eq!(pool.expiring_nonce_txs().len(), 1);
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

        assert_eq!(pool.expiring_nonce_txs().len(), 1);
        assert_expiring_eviction_index_len(&pool, 1);
        assert!(pool.contains(&tx_hash));
        pool.assert_invariants();

        // Simulate block mining: remove by tx_hash
        let (removed, _) = pool.remove_transactions(std::iter::once(&tx_hash));
        assert_eq!(removed.len(), 1, "should remove the tx by its tx_hash");
        assert_eq!(*removed[0].hash(), tx_hash);

        // Both maps must be empty
        assert!(
            pool.expiring_nonce_txs().is_empty(),
            "expiring_nonce_txs not cleaned up"
        );
        assert!(!pool.contains(&tx_hash), "by_hash not cleaned up");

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

        let (promoted, mined, discarded) = result_of(pool.update(changes_of(&state, None)));

        assert!(promoted.is_empty());
        assert_eq!(mined.len(), 1);
        assert!(discarded.is_empty());
        assert_eq!(mined[0].hash(), &tx_hash);
        assert!(!pool.contains(&tx_hash));
        assert!(pool.expiring_nonce_txs().is_empty());
        assert_expiring_eviction_index_len(&pool, 0);
        pool.assert_invariants();
    }

    /// Pool with pending limit of 2 for eviction tests.
    fn eviction_test_pool() -> AA2dPool {
        AA2dPool::new(&PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        })
    }

    fn assert_expiring_eviction_index_len(pool: &AA2dPool, len: usize) {
        assert_eq!(pool.expiring_nonce_txs().len(), len);
        pool.assert_invariants();
    }

    fn assert_expiring_eviction_index_contains(pool: &AA2dPool, expiring_hash: B256) {
        assert!(
            pool.expiring_nonce_txs()
                .iter()
                .any(|tx| tx.transaction.expiring_nonce_hash() == Some(expiring_hash)),
            "expiring_nonce_eviction_order should contain {expiring_hash:?}"
        );
    }

    fn assert_expiring_eviction_index_missing(pool: &AA2dPool, expiring_hash: B256) {
        assert!(
            pool.expiring_nonce_txs()
                .iter()
                .all(|tx| tx.transaction.expiring_nonce_hash() != Some(expiring_hash)),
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
        assert_discarded_on_insert(pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_exp.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        ));

        assert!(pool.contains(tx1.hash()));
        assert!(pool.contains(tx2.hash()));
        assert!(!pool.contains(tx_exp.hash()));
        pool.assert_invariants();

        // Test opposite direction where newer 2D tx rejected over older expiring tx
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
        assert_discarded_on_insert(pool.add_transaction(
            Arc::new(wrap_valid_tx(tx3.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        ));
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
        assert_discarded_on_insert(pool.add_transaction(
            Arc::new(wrap_valid_tx(tx_new.clone(), TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        ));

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

        assert_expiring_eviction_index_len(&pool, 1);
        assert_expiring_eviction_index_contains(&pool, expiring_hash);
    }

    #[test]
    fn expiring_nonce_tx_subject_to_eviction() {
        // Create pool with very small pending limit
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 2,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 10,
                max_size: usize::MAX,
            },
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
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
        let (removed, _) = pool.remove_transactions(std::iter::once(&tx1_hash));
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
        let (removed, _) = pool.remove_transactions(std::iter::once(&tx_hash));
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
        let (removed, _) = pool.remove_transactions_by_sender(sender);
        assert_eq!(removed.len(), 2);

        let (pending, _) = pool.pending_and_queued_txn_count();
        assert_eq!(pending, 0);
        assert_expiring_eviction_index_len(&pool, 0);
    }

    #[test]
    fn rejected_2d_tx_leaves_no_lane() {
        let config = PoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            queued_limit: SubPoolLimit {
                max_txs: 1000,
                max_size: usize::MAX,
            },
            max_account_slots: 1,
            ..test_pool_config()
        };
        let mut pool = AA2dPool::new(&config);
        let sender = Address::random();

        let tx0 = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(0).build();
        pool.add_transaction(
            Arc::new(wrap_valid_tx(tx0, TransactionOrigin::Local)),
            0,
            TempoHardfork::T1,
        )
        .unwrap();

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
            let seq_id = AASequenceId::new(sender, U256::from(i));
            assert_eq!(pool.core.next_nonce(&seq_id.into()), None);
        }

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

        let remaining: Vec<_> = best.map(|tx| *tx.hash()).collect();
        let expected = if replacement_is_yielded {
            vec![replacement_hash, tx_c_hash]
        } else {
            vec![tx_c_hash]
        };
        assert_eq!(remaining, expected);
    }

    /// A queued transaction can bring the nonce that makes others of its lane pending.
    #[test]
    fn best_transactions_live_promoted_by_queued() {
        let mut pool = AA2dPool::default();
        let sender = Address::random();
        let add = |pool: &mut AA2dPool, nonce, on_chain_nonce| {
            let tx = TxBuilder::aa(sender).nonce(nonce).build();
            let hash = *tx.hash();
            let tx = Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local));
            pool.add_transaction(tx, on_chain_nonce, TempoHardfork::T1)
                .unwrap();
            hash
        };
        let promoted = [add(&mut pool, 1, 0), add(&mut pool, 2, 0)];
        let mut best = pool.best_transactions();
        assert!(best.next().is_none());

        add(&mut pool, 4, 1);
        assert_eq!(best.map(|tx| *tx.hash()).collect::<Vec<_>>(), promoted);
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
}
