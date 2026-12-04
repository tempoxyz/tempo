//! Per-authority transaction counts for the 2D pool's per-authority limit.

use crate::transaction::TempoPooledTransaction;
use alloy_primitives::{
    Address,
    map::{AddressMap, hash_map},
};
use reth_transaction_pool::PoolTransaction;

/// Number of pooled transactions per authority; see [`TempoPooledTransaction::authorities`].
///
/// A transaction counts once against each distinct account it names. Entries are removed when
/// their count reaches zero, so the map is bounded by the pool's transaction count.
#[derive(Debug, Default)]
pub(crate) struct AuthorityCounts(AddressMap<usize>);

impl AuthorityCounts {
    /// Returns the number of counted transactions that name `authority`.
    #[inline]
    pub(crate) fn get(&self, authority: &Address) -> usize {
        self.0.get(authority).copied().unwrap_or_default()
    }

    /// Returns an authority of `transaction` that already has `max` counted transactions.
    #[inline]
    pub(crate) fn at_capacity(
        &self,
        max: usize,
        transaction: &TempoPooledTransaction,
    ) -> Option<Address> {
        let authorities = authorities_of(transaction);
        if is_single_authority(&authorities) {
            let auth = authorities[0]?;
            return (self.get(&auth) >= max).then_some(auth);
        }
        let (distinct, len) = collect_distinct(authorities);
        distinct[..len]
            .iter()
            .copied()
            .find(|authority| self.get(authority) >= max)
    }

    /// Counts `transaction` against each of its authorities.
    #[inline]
    pub(crate) fn add(&mut self, transaction: &TempoPooledTransaction) {
        let authorities = authorities_of(transaction);
        if is_single_authority(&authorities) {
            if let Some(auth) = authorities[0] {
                *self.0.entry(auth).or_default() += 1;
            }
            return;
        }
        let (distinct, len) = collect_distinct(authorities);
        for &auth in &distinct[..len] {
            *self.0.entry(auth).or_default() += 1;
        }
    }

    /// Reverts [`Self::add`].
    #[inline]
    pub(crate) fn remove(&mut self, transaction: &TempoPooledTransaction) {
        let authorities = authorities_of(transaction);
        if is_single_authority(&authorities) {
            if let Some(auth) = authorities[0] {
                self.dec_one(auth);
            }
            return;
        }
        let (distinct, len) = collect_distinct(authorities);
        for &auth in &distinct[..len] {
            self.dec_one(auth);
        }
    }

    #[inline]
    fn dec_one(&mut self, authority: Address) {
        if let hash_map::Entry::Occupied(mut entry) = self.0.entry(authority) {
            let count = entry.get_mut();
            *count -= 1;
            if *count == 0 {
                entry.remove();
            }
        }
    }
}

/// Fast check that `transaction` has no extra authorities beyond its sender.
#[inline(always)]
pub(crate) fn is_simple_single_authority(transaction: &TempoPooledTransaction) -> bool {
    let Some(aa) = transaction.inner().as_aa() else {
        return true;
    };
    aa.tx().key_authorization.is_none()
        && aa.tx().fee_payer_signature.is_none()
        && aa.signature().as_keychain().is_none()
}

/// [`TempoPooledTransaction::authorities`] with a fast path for the common transaction that names
/// only its sender: it skips the key-authorization, fee-payer and keychain lookups and lets the
/// callers' single-authority branch fold to a constant.
#[inline(always)]
fn authorities_of(transaction: &TempoPooledTransaction) -> [Option<Address>; 4] {
    if is_simple_single_authority(transaction) {
        [Some(*transaction.sender_ref()), None, None, None]
    } else {
        transaction.authorities()
    }
}

#[inline]
fn is_single_authority(authorities: &[Option<Address>; 4]) -> bool {
    authorities[1].is_none() && authorities[2].is_none() && authorities[3].is_none()
}

/// Collects each distinct authority into a stack buffer with its length.
#[inline]
fn collect_distinct(authorities: [Option<Address>; 4]) -> ([Address; 4], usize) {
    let mut out = [Address::ZERO; 4];
    let mut len = 0usize;
    for auth in authorities.into_iter().flatten() {
        if !out[..len].contains(&auth) {
            out[len] = auth;
            len += 1;
        }
    }
    (out, len)
}
