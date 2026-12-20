//! Per-token transaction counts for the 2D pool's untrusted fee token limits.

use crate::{transaction::TempoPooledTransaction, tt_2d_pool::AA2dInternalTransaction};
use alloy_primitives::{
    Address,
    map::{AddressMap, hash_map},
};
use reth_transaction_pool::SubPool;

/// Maximum number of transactions paying with the same untrusted fee token, one that is neither a
/// fallback fee token nor an active validator token.
///
/// Bounds how many pooled transactions the token's admin can invalidate with a single state change,
/// such as a pause or a transfer policy change.
pub(crate) const MAX_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 256;

/// Maximum number of transactions that are not pending among the
/// [`MAX_TXS_PER_UNTRUSTED_FEE_TOKEN`] paying with the same untrusted fee token, so transactions
/// waiting for the base fee or behind a nonce gap can't take every slot.
///
/// A base fee rise that would exceed it removes the transactions it would move out of pending,
/// along with the rest of their lanes.
pub(crate) const MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 64;

/// Number of transactions per untrusted fee token; see
/// [`TempoPooledTransaction::untrusted_fee_token`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UntrustedFeeTokenCounts(AddressMap<Count>);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Count {
    total: usize,
    /// Transactions waiting for the base fee or queued.
    non_pending: usize,
}

impl UntrustedFeeTokenCounts {
    /// Returns the untrusted fee token of `transaction` if adding it would exceed a limit, with the
    /// slot of the transaction it replaces released.
    pub(crate) fn at_capacity(
        &self,
        transaction: &TempoPooledTransaction,
        pending: bool,
        replaced: Option<&AA2dInternalTransaction>,
    ) -> Option<Address> {
        let fee_token = transaction.untrusted_fee_token()?;
        let mut count = self.0.get(&fee_token).copied().unwrap_or_default();
        if let Some(replaced) = replaced
            && replaced.transaction().untrusted_fee_token() == Some(fee_token)
        {
            count.total -= 1;
            count.non_pending -= usize::from(replaced.subpool() != SubPool::Pending);
        }
        (count.total >= MAX_TXS_PER_UNTRUSTED_FEE_TOKEN
            || !pending && count.non_pending >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN)
            .then_some(fee_token)
    }

    /// Returns `true` if the untrusted fee token of `transaction` has no non-pending slot left.
    pub(crate) fn non_pending_full(&self, transaction: &TempoPooledTransaction) -> bool {
        transaction
            .untrusted_fee_token()
            .and_then(|fee_token| self.0.get(&fee_token))
            .is_some_and(|count| count.non_pending >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN)
    }

    /// Counts `transaction` in `subpool` against its untrusted fee token, if any.
    pub(crate) fn add(&mut self, transaction: &TempoPooledTransaction, subpool: SubPool) {
        if let Some(fee_token) = transaction.untrusted_fee_token() {
            let count = self.0.entry(fee_token).or_default();
            count.total += 1;
            count.non_pending += usize::from(subpool != SubPool::Pending);
        }
    }

    /// Reverts [`Self::add`].
    pub(crate) fn remove(&mut self, transaction: &TempoPooledTransaction, subpool: SubPool) {
        if let Some(fee_token) = transaction.untrusted_fee_token()
            && let hash_map::Entry::Occupied(mut entry) = self.0.entry(fee_token)
        {
            let count = entry.get_mut();
            count.total -= 1;
            count.non_pending -= usize::from(subpool != SubPool::Pending);
            if count.total == 0 {
                entry.remove();
            }
        }
    }

    /// Moves `transaction` from the `from` sub-pool to `to`.
    ///
    /// Returns `false` if it became queued with its token over the non-pending limit, so the caller
    /// must remove it. Moves to the base fee sub-pool are checked with [`Self::non_pending_full`].
    pub(crate) fn moved(
        &mut self,
        transaction: &TempoPooledTransaction,
        from: SubPool,
        to: SubPool,
    ) -> bool {
        let Some(count) = transaction
            .untrusted_fee_token()
            .and_then(|fee_token| self.0.get_mut(&fee_token))
        else {
            return true;
        };
        count.non_pending += usize::from(to != SubPool::Pending);
        count.non_pending -= usize::from(from != SubPool::Pending);
        to != SubPool::Queued || count.non_pending <= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN
    }
}
