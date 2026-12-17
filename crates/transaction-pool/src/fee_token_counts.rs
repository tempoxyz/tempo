//! Per-token transactions for the 2D pool's untrusted fee token limits.

use crate::{transaction::TempoPooledTransaction, tt_2d_pool::AA2dInternalTransaction};
use alloy_primitives::{
    Address, TxHash,
    map::{AddressMap, B256Set, hash_map},
};
use reth_transaction_pool::PoolTransaction;

/// Maximum number of transactions paying with the same untrusted fee token, one that is neither a
/// fallback fee token nor an active validator token.
///
/// Bounds how many pooled transactions the token's admin can invalidate with a single state change,
/// such as a pause or a transfer policy change.
pub(crate) const MAX_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 256;

/// Maximum number of queued transactions among the [`MAX_TXS_PER_UNTRUSTED_FEE_TOKEN`] paying with
/// the same untrusted fee token, so transactions behind a nonce gap can't take every slot.
pub(crate) const MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 64;

/// Pooled transactions and number of queued ones per untrusted fee token; see
/// [`TempoPooledTransaction::untrusted_fee_token`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UntrustedFeeTokenCounts(AddressMap<Count>);

#[derive(Debug, Default, PartialEq, Eq)]
struct Count {
    txs: B256Set,
    queued: usize,
}

impl UntrustedFeeTokenCounts {
    /// Returns the untrusted fee token of `transaction` if adding it would exceed a limit, with the
    /// slot of the transaction it replaces released.
    pub(crate) fn at_capacity(
        &self,
        transaction: &TempoPooledTransaction,
        queued: bool,
        replaced: Option<&AA2dInternalTransaction>,
    ) -> Option<Address> {
        let fee_token = transaction.untrusted_fee_token()?;
        let (mut total, mut queued_count) = self
            .0
            .get(&fee_token)
            .map_or((0, 0), |count| (count.txs.len(), count.queued));
        if let Some(replaced) = replaced
            && replaced.transaction().untrusted_fee_token() == Some(fee_token)
        {
            total -= 1;
            queued_count -= usize::from(!replaced.is_pending());
        }
        (total >= MAX_TXS_PER_UNTRUSTED_FEE_TOKEN
            || queued && queued_count >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN)
            .then_some(fee_token)
    }

    /// Returns the hashes of the transactions paying with `fee_token`.
    pub(crate) fn txs(&self, fee_token: &Address) -> impl Iterator<Item = &TxHash> {
        self.0
            .get(fee_token)
            .into_iter()
            .flat_map(|count| &count.txs)
    }

    /// Counts `transaction` against its untrusted fee token, if any.
    pub(crate) fn add(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        if let Some(fee_token) = transaction.untrusted_fee_token() {
            let count = self.0.entry(fee_token).or_default();
            count.txs.insert(*transaction.hash());
            count.queued += usize::from(!pending);
        }
    }

    /// Reverts [`Self::add`].
    pub(crate) fn remove(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        if let Some(fee_token) = transaction.untrusted_fee_token()
            && let hash_map::Entry::Occupied(mut entry) = self.0.entry(fee_token)
        {
            let count = entry.get_mut();
            count.txs.remove(transaction.hash());
            count.queued -= usize::from(!pending);
            if count.txs.is_empty() {
                entry.remove();
            }
        }
    }

    /// Moves a queued `transaction` to pending.
    pub(crate) fn promote(&mut self, transaction: &TempoPooledTransaction) {
        if let Some(fee_token) = transaction.untrusted_fee_token()
            && let Some(count) = self.0.get_mut(&fee_token)
        {
            count.queued -= 1;
        }
    }

    /// Moves a pending `transaction` to queued, unless its token is at the queued limit.
    pub(crate) fn demote(&mut self, transaction: &TempoPooledTransaction) -> bool {
        let Some(fee_token) = transaction.untrusted_fee_token() else {
            return true;
        };
        let Some(count) = self.0.get_mut(&fee_token) else {
            return true;
        };
        if count.queued >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN {
            return false;
        }
        count.queued += 1;
        true
    }
}
