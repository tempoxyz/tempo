//! Transactions waiting behind a nonce gap in their lane.
//!
//! They can't execute until the missing nonces arrive, so they stay out of the 2D pool, its limits
//! and its invalidation work, and are dropped after [`GAPPED_TRANSACTION_LIFETIME`].

use crate::{
    authority_counts::AuthorityCounts,
    transaction::TempoPooledTransaction,
    tt_2d_pool::{AA2dTransactionId, AASequenceId},
};
use alloy_primitives::{Address, TxHash, map::B256Map};
use reth_primitives_traits::InMemorySize;
use reth_transaction_pool::{ValidPoolTransaction, pool::size::SizeTracker};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

/// How long a transaction waits for the missing nonces before it is dropped.
pub(crate) const GAPPED_TRANSACTION_LIFETIME: Duration = Duration::from_secs(4);

type Transaction = Arc<ValidPoolTransaction<TempoPooledTransaction>>;

/// Transactions whose lane has no transaction at the previous nonce.
#[derive(Debug, Default)]
pub(crate) struct GappedTransactions {
    /// Transactions by lane and nonce, with the time they started waiting.
    by_id: BTreeMap<AA2dTransactionId, (Transaction, Instant)>,
    /// Lane and nonce of each transaction.
    by_hash: B256Map<AA2dTransactionId>,
    /// Transactions in the order they started waiting, oldest first.
    by_age: BTreeSet<(Instant, AA2dTransactionId)>,
    /// Total reported size of the transactions.
    size: SizeTracker,
    /// Number of transactions per authority.
    txs_by_authority: AuthorityCounts,
}

impl GappedTransactions {
    /// Returns the number of transactions.
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns the total reported size of the transactions in bytes.
    pub(crate) fn size(&self) -> usize {
        self.size.into()
    }

    /// Returns the transaction at `id`.
    pub(crate) fn get(&self, id: &AA2dTransactionId) -> Option<&Transaction> {
        self.by_id.get(id).map(|(tx, _)| tx)
    }

    /// Returns the transaction with `hash`.
    pub(crate) fn get_by_hash(&self, hash: &TxHash) -> Option<&Transaction> {
        self.by_hash.get(hash).and_then(|id| self.get(id))
    }

    /// Returns whether the lane has a transaction.
    pub(crate) fn contains_lane(&self, seq_id: AASequenceId) -> bool {
        self.by_id.range(seq_id.range()).next().is_some()
    }

    /// Returns all transactions in lane and nonce order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Transaction> {
        self.by_id.values().map(|(tx, _)| tx)
    }

    /// Returns the lane's transactions with a nonce of at least `nonce`, in nonce order.
    pub(crate) fn lane_from(
        &self,
        seq_id: AASequenceId,
        nonce: u64,
    ) -> impl DoubleEndedIterator<Item = (&AA2dTransactionId, &Transaction)> {
        self.by_id
            .range(AA2dTransactionId::new(seq_id, nonce)..=*seq_id.range().end())
            .map(|(id, (tx, _))| (id, tx))
    }

    /// Returns an authority of `transaction` that already has `max` transactions, not counting
    /// the transaction it would replace.
    pub(crate) fn at_capacity(&self, max: usize, transaction: &Transaction) -> Option<Address> {
        let replaced = self.get(&transaction.transaction.lane_transaction_id());
        transaction
            .transaction
            .authorities()
            .into_iter()
            .flatten()
            .find(|authority| {
                let replaced_counts = replaced.is_some_and(|replaced| {
                    replaced
                        .transaction
                        .authorities()
                        .contains(&Some(*authority))
                });
                self.txs_by_authority.get(authority) - usize::from(replaced_counts) >= max
            })
    }

    /// Adds a transaction that started waiting `now`, returning the one it replaced.
    pub(crate) fn insert(&mut self, transaction: Transaction, now: Instant) -> Option<Transaction> {
        let id = transaction.transaction.lane_transaction_id();
        let replaced = self.remove(&id);
        self.size += transaction.transaction.size();
        self.txs_by_authority.add(&transaction.transaction);
        self.by_hash.insert(*transaction.hash(), id);
        self.by_age.insert((now, id));
        self.by_id.insert(id, (transaction, now));
        replaced
    }

    /// Removes the transaction at `id`.
    pub(crate) fn remove(&mut self, id: &AA2dTransactionId) -> Option<Transaction> {
        let (transaction, added_at) = self.by_id.remove(id)?;
        self.size -= transaction.transaction.size();
        self.txs_by_authority.remove(&transaction.transaction);
        self.by_hash.remove(transaction.hash());
        self.by_age.remove(&(added_at, *id));
        Some(transaction)
    }

    /// Removes the transaction with `hash`.
    pub(crate) fn remove_by_hash(&mut self, hash: &TxHash) -> Option<Transaction> {
        let id = *self.by_hash.get(hash)?;
        self.remove(&id)
    }

    /// Removes the lane's transactions with nonces `nonce`, `nonce + 1`, … up to the next gap.
    pub(crate) fn take_run(&mut self, seq_id: AASequenceId, nonce: u64) -> Vec<Transaction> {
        let mut run = Vec::new();
        let mut id = AA2dTransactionId::new(seq_id, nonce);
        while let Some(transaction) = self.remove(&id) {
            run.push(transaction);
            id = id.unlocks();
        }
        run
    }

    /// Removes the lane's transactions in `nonces`.
    pub(crate) fn remove_lane_range(
        &mut self,
        seq_id: AASequenceId,
        nonces: impl std::ops::RangeBounds<u64>,
    ) -> Vec<Transaction> {
        let ids: Vec<_> = self
            .by_id
            .range(seq_id.range())
            .map(|(id, _)| *id)
            .filter(|id| nonces.contains(&id.nonce))
            .collect();
        ids.iter().filter_map(|id| self.remove(id)).collect()
    }

    /// Removes the transaction that has waited longest.
    pub(crate) fn pop_oldest(&mut self) -> Option<Transaction> {
        let (_, id) = *self.by_age.first()?;
        self.remove(&id)
    }

    /// Removes the transactions that started waiting before `cutoff`.
    pub(crate) fn remove_older_than(&mut self, cutoff: Instant) -> Vec<Transaction> {
        let mut removed = Vec::new();
        while let Some(&(added_at, id)) = self.by_age.first()
            && added_at < cutoff
        {
            removed.extend(self.remove(&id));
        }
        removed
    }
}
