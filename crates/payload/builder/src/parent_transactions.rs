//! Skips pool transactions the parent block already included.

use alloy_primitives::{B256, map::B256Set};
use reth_transaction_pool::{BestTransactions, error::InvalidPoolTransactionError};
use std::sync::Arc;
use tempo_transaction_pool::best::BestTransaction;

/// Hashes of the pool transactions in a block this node built.
#[derive(Debug)]
pub(crate) struct BuiltBlockTransactions {
    /// Hash of the built block.
    pub(crate) block_hash: B256,
    /// Hashes of the pool transactions the block included.
    pub(crate) transaction_hashes: B256Set,
}

/// A [`BestTransactions`] wrapper that skips transactions the parent block included.
///
/// Pool maintenance removes a block's transactions only after the block becomes canonical, so a
/// build that starts on it right away can still be offered them, and each fails execution as
/// already included. A transaction with the same hash as one in the parent can never be valid
/// in its child. Skipped transactions are not marked invalid, which would also skip the
/// sender's later transactions.
pub(crate) struct SkipParentTransactions<I> {
    inner: I,
    /// The parent's transactions, or `None` when this node did not build the parent.
    parent: Option<Arc<BuiltBlockTransactions>>,
    skipped: u64,
}

impl<I> SkipParentTransactions<I> {
    /// Wraps `inner`, skipping the transactions in `parent`, if any.
    pub(crate) fn new(inner: I, parent: Option<Arc<BuiltBlockTransactions>>) -> Self {
        Self {
            inner,
            parent,
            skipped: 0,
        }
    }
}

impl<I> Drop for SkipParentTransactions<I> {
    fn drop(&mut self) {
        if self.skipped > 0 {
            metrics::counter!("tempo_payload_builder_pool_transactions_skipped_total", "reason" => "included_in_parent")
                .increment(self.skipped);
        }
    }
}

impl<I: Iterator<Item = BestTransaction>> Iterator for SkipParentTransactions<I> {
    type Item = BestTransaction;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let tx = self.inner.next()?;
            if self
                .parent
                .as_ref()
                .is_some_and(|parent| parent.transaction_hashes.contains(tx.hash()))
            {
                self.skipped += 1;
                continue;
            }
            return Some(tx);
        }
    }
}

impl<I: BestTransactions<Item = BestTransaction>> BestTransactions for SkipParentTransactions<I> {
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        self.inner.mark_invalid(transaction, kind)
    }

    fn no_updates(&mut self) {
        self.inner.no_updates()
    }

    fn allow_updates_out_of_order(&mut self) {
        self.inner.allow_updates_out_of_order()
    }

    fn set_skip_blobs(&mut self, skip_blobs: bool) {
        self.inner.set_skip_blobs(skip_blobs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxLegacy};
    use alloy_primitives::{Address, Bytes, Signature, TxKind, U256};
    use reth_primitives_traits::Recovered;
    use reth_transaction_pool::{
        TransactionOrigin, ValidPoolTransaction, identifier::TransactionId,
    };
    use std::{collections::VecDeque, time::Instant};
    use tempo_primitives::TempoTxEnvelope;
    use tempo_transaction_pool::transaction::TempoPooledTransaction;

    /// Yields its transactions in order, and like the pool, drops a sender's later
    /// transactions once one of them is marked invalid.
    #[derive(Default)]
    struct TestBestTransactions {
        txs: VecDeque<BestTransaction>,
        invalid: Vec<B256>,
    }

    impl Iterator for TestBestTransactions {
        type Item = BestTransaction;

        fn next(&mut self) -> Option<Self::Item> {
            self.txs.pop_front()
        }
    }

    impl BestTransactions for TestBestTransactions {
        fn mark_invalid(&mut self, transaction: &Self::Item, _kind: InvalidPoolTransactionError) {
            self.invalid.push(*transaction.hash());
            let sender = transaction.sender();
            self.txs.retain(|tx| tx.sender() != sender);
        }

        fn no_updates(&mut self) {}

        fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
    }

    fn test_tx(sender: Address, nonce: u64) -> BestTransaction {
        let tx = TxLegacy {
            chain_id: Some(42431),
            nonce,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let envelope = TempoTxEnvelope::Legacy(tx.into_signed(Signature::test_signature()));
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));
        Arc::new(ValidPoolTransaction {
            transaction_id: TransactionId::new(0u64.into(), nonce),
            transaction: pooled,
            propagate: true,
            timestamp: Instant::now(),
            origin: TransactionOrigin::External,
            authority_ids: None,
        })
    }

    fn hashes(txs: impl IntoIterator<Item = BestTransaction>) -> Vec<B256> {
        txs.into_iter().map(|tx| *tx.hash()).collect()
    }

    #[test]
    fn skips_parent_transactions_without_marking_them_invalid() {
        let (alice, bob) = (Address::with_last_byte(1), Address::with_last_byte(2));
        // Distinct nonces: the sender is not part of a transaction's hash.
        let txs = vec![test_tx(alice, 0), test_tx(bob, 7), test_tx(alice, 1)];
        let parent = Arc::new(BuiltBlockTransactions {
            block_hash: B256::ZERO,
            transaction_hashes: hashes([txs[0].clone()]).into_iter().collect(),
        });

        let mut best = SkipParentTransactions::new(
            TestBestTransactions {
                txs: txs.clone().into(),
                ..Default::default()
            },
            Some(parent),
        );

        // Alice's next nonce still follows the skipped transaction.
        assert_eq!(
            hashes(best.by_ref()),
            hashes([txs[1].clone(), txs[2].clone()])
        );
        assert_eq!(best.skipped, 1);
        assert!(best.inner.invalid.is_empty());
    }

    #[test]
    fn yields_everything_without_parent() {
        let txs = vec![test_tx(Address::with_last_byte(1), 0)];
        let best = SkipParentTransactions::new(
            TestBestTransactions {
                txs: txs.clone().into(),
                ..Default::default()
            },
            None,
        );

        assert_eq!(hashes(best), hashes(txs));
    }
}
