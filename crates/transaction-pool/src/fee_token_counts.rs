//! Per-token transaction counts for the 2D pool's untrusted fee token limits.

use crate::{transaction::TempoPooledTransaction, tt_2d_pool::AA2dInternalTransaction};
use alloy_consensus::Transaction;
use alloy_primitives::{
    Address,
    map::{AddressMap, hash_map},
};

/// Maximum number of transactions paying with the same untrusted fee token, one that is neither a
/// fallback fee token nor an active validator token.
///
/// Bounds how many pooled transactions the token's admin can invalidate with a single state change,
/// such as a pause or a transfer policy change.
pub(crate) const MAX_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 256;

/// Maximum number of queued transactions among the [`MAX_TXS_PER_UNTRUSTED_FEE_TOKEN`] paying with
/// the same untrusted fee token, so transactions that can't be included can't take every slot.
///
/// Pending transactions below the base fee count as queued.
pub(crate) const MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 64;

/// Number of pooled and queued transactions per untrusted fee token; see
/// [`TempoPooledTransaction::untrusted_fee_token`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UntrustedFeeTokenCounts {
    counts: AddressMap<Count>,
    /// Base fee below which a pending transaction counts as queued.
    base_fee: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Count {
    total: usize,
    queued: usize,
}

impl UntrustedFeeTokenCounts {
    /// Creates empty counts for `base_fee`.
    #[cfg(test)]
    pub(crate) fn new(base_fee: u64) -> Self {
        Self {
            counts: Default::default(),
            base_fee,
        }
    }

    /// Updates the base fee, recounting the `pending` transactions that cross it.
    pub(crate) fn set_base_fee<'a>(
        &mut self,
        base_fee: u64,
        pending: impl Iterator<Item = &'a TempoPooledTransaction>,
    ) {
        let (low, high) = (self.base_fee.min(base_fee), self.base_fee.max(base_fee));
        let rose = base_fee > self.base_fee;
        self.base_fee = base_fee;
        for transaction in pending {
            let max_fee = transaction.max_fee_per_gas();
            if max_fee >= u128::from(low)
                && max_fee < u128::from(high)
                && let Some(fee_token) = transaction.untrusted_fee_token()
                && let Some(count) = self.counts.get_mut(&fee_token)
            {
                if rose {
                    count.queued += 1;
                } else {
                    count.queued -= 1;
                }
            }
        }
    }

    /// Returns whether `transaction` is below the base fee.
    fn below_base_fee(&self, transaction: &TempoPooledTransaction) -> bool {
        transaction.max_fee_per_gas() < u128::from(self.base_fee)
    }

    /// Returns the untrusted fee token of `transaction` if adding it would exceed a limit, with the
    /// slot of the transaction it replaces released.
    pub(crate) fn at_capacity(
        &self,
        transaction: &TempoPooledTransaction,
        queued: bool,
        replaced: Option<&AA2dInternalTransaction>,
    ) -> Option<Address> {
        let fee_token = transaction.untrusted_fee_token()?;
        let mut count = self.counts.get(&fee_token).copied().unwrap_or_default();
        if let Some(replaced) = replaced
            && replaced.transaction().untrusted_fee_token() == Some(fee_token)
        {
            count.total -= 1;
            count.queued -=
                usize::from(!replaced.is_pending() || self.below_base_fee(replaced.transaction()));
        }
        let queued = queued || self.below_base_fee(transaction);
        (count.total >= MAX_TXS_PER_UNTRUSTED_FEE_TOKEN
            || queued && count.queued >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN)
            .then_some(fee_token)
    }

    /// Counts `transaction` against its untrusted fee token, if any.
    pub(crate) fn add(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        if let Some(fee_token) = transaction.untrusted_fee_token() {
            let queued = !pending || self.below_base_fee(transaction);
            let count = self.counts.entry(fee_token).or_default();
            count.total += 1;
            count.queued += usize::from(queued);
        }
    }

    /// Reverts [`Self::add`].
    pub(crate) fn remove(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        let queued = !pending || self.below_base_fee(transaction);
        if let Some(fee_token) = transaction.untrusted_fee_token()
            && let hash_map::Entry::Occupied(mut entry) = self.counts.entry(fee_token)
        {
            let count = entry.get_mut();
            count.total -= 1;
            count.queued -= usize::from(queued);
            if count.total == 0 {
                entry.remove();
            }
        }
    }

    /// Moves a queued `transaction` to pending.
    pub(crate) fn promote(&mut self, transaction: &TempoPooledTransaction) {
        if !self.below_base_fee(transaction)
            && let Some(fee_token) = transaction.untrusted_fee_token()
            && let Some(count) = self.counts.get_mut(&fee_token)
        {
            count.queued -= 1;
        }
    }

    /// Moves a pending `transaction` to queued, unless its token is at the queued limit.
    pub(crate) fn demote(&mut self, transaction: &TempoPooledTransaction) -> bool {
        // A pending transaction below the base fee is already counted as queued.
        let counted = usize::from(self.below_base_fee(transaction));
        let Some(fee_token) = transaction.untrusted_fee_token() else {
            return true;
        };
        let Some(count) = self.counts.get_mut(&fee_token) else {
            return true;
        };
        if count.queued >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN + counted {
            return false;
        }
        count.queued += 1 - counted;
        true
    }
}
