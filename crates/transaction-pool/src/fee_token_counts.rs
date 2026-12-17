//! Per-token transaction counts for the 2D pool's untrusted fee token limits.

use crate::transaction::TempoPooledTransaction;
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
/// the same untrusted fee token, so transactions behind a nonce gap can't take every slot.
pub(crate) const MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN: usize = 64;

/// Number of pooled and queued transactions per untrusted fee token; see
/// [`TempoPooledTransaction::untrusted_fee_token`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UntrustedFeeTokenCounts(AddressMap<Count>);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Count {
    total: usize,
    queued: usize,
}

impl UntrustedFeeTokenCounts {
    /// Returns the untrusted fee token of `transaction` if adding it would exceed a limit, with the
    /// slot of the transaction it replaces, and whether that one is pending, released.
    pub(crate) fn at_capacity(
        &self,
        transaction: &TempoPooledTransaction,
        replaced: Option<(&TempoPooledTransaction, bool)>,
        is_queued: impl FnOnce() -> bool,
    ) -> Option<Address> {
        let fee_token = transaction.untrusted_fee_token()?;
        let mut count = self.0.get(&fee_token).copied().unwrap_or_default();
        if let Some((replaced, pending)) = replaced
            && replaced.untrusted_fee_token() == Some(fee_token)
        {
            count.total -= 1;
            count.queued -= usize::from(!pending);
        }
        (count.total >= MAX_TXS_PER_UNTRUSTED_FEE_TOKEN
            || count.queued >= MAX_QUEUED_TXS_PER_UNTRUSTED_FEE_TOKEN && is_queued())
        .then_some(fee_token)
    }

    /// Counts `transaction` against its untrusted fee token, if any.
    pub(crate) fn add(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        if let Some(fee_token) = transaction.untrusted_fee_token() {
            let count = self.0.entry(fee_token).or_default();
            count.total += 1;
            count.queued += usize::from(!pending);
        }
    }

    /// Reverts [`Self::add`].
    pub(crate) fn remove(&mut self, transaction: &TempoPooledTransaction, pending: bool) {
        if let Some(fee_token) = transaction.untrusted_fee_token()
            && let hash_map::Entry::Occupied(mut entry) = self.0.entry(fee_token)
        {
            let count = entry.get_mut();
            count.total -= 1;
            count.queued -= usize::from(!pending);
            if count.total == 0 {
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
