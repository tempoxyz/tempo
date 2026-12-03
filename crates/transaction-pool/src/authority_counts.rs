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

    /// Checks per-authority capacity and counts `transaction` in a single `authorities()` pass.
    #[inline]
    pub(crate) fn try_add(
        &mut self,
        max: usize,
        transaction: &TempoPooledTransaction,
    ) -> Result<(), Address> {
        let authorities = authorities_of(transaction);
        if is_single_authority(&authorities) {
            let Some(auth) = authorities[0] else {
                return Ok(());
            };
            match self.0.entry(auth) {
                hash_map::Entry::Occupied(mut entry) => {
                    if *entry.get() >= max {
                        return Err(auth);
                    }
                    *entry.get_mut() += 1;
                }
                hash_map::Entry::Vacant(entry) => {
                    if max == 0 {
                        return Err(auth);
                    }
                    entry.insert(1);
                }
            }
            return Ok(());
        }
        let (distinct, len) = collect_distinct(authorities);
        for &auth in &distinct[..len] {
            if self.get(&auth) >= max {
                return Err(auth);
            }
        }
        for &auth in &distinct[..len] {
            *self.0.entry(auth).or_default() += 1;
        }
        Ok(())
    }

    /// Replaces `old` with `new` if `new` stays within `max` after releasing `old`'s slots.
    #[inline]
    pub(crate) fn try_replace(
        &mut self,
        max: usize,
        old: &TempoPooledTransaction,
        new: &TempoPooledTransaction,
    ) -> Result<(), Address> {
        let old_auths = authorities_of(old);
        let new_auths = authorities_of(new);
        if is_single_authority(&old_auths)
            && is_single_authority(&new_auths)
            && old_auths[0] == new_auths[0]
        {
            if let Some(auth) = new_auths[0]
                && self.get(&auth).saturating_sub(1) >= max
            {
                return Err(auth);
            }
            return Ok(());
        }

        let (old_distinct, old_len) = collect_distinct(old_auths);
        let (new_distinct, new_len) = collect_distinct(new_auths);
        for &auth in &old_distinct[..old_len] {
            self.dec_one(auth);
        }
        for &auth in &new_distinct[..new_len] {
            if self.get(&auth) >= max {
                for &a in &old_distinct[..old_len] {
                    *self.0.entry(a).or_default() += 1;
                }
                return Err(auth);
            }
        }
        for &auth in &new_distinct[..new_len] {
            *self.0.entry(auth).or_default() += 1;
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{TxBuilder, sponsor};
    use alloy_primitives::U256;
    use alloy_signer_local::PrivateKeySigner;

    fn tx(sender: Address, nonce: u64) -> TempoPooledTransaction {
        TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(nonce)
            .build()
    }

    fn sponsored(
        sender: Address,
        nonce: u64,
        fee_payer: &PrivateKeySigner,
    ) -> TempoPooledTransaction {
        sponsor(tx(sender, nonce), fee_payer)
    }

    #[test]
    fn try_add_single_authority_stops_at_max() {
        let mut counts = AuthorityCounts::default();
        let sender = Address::random();

        assert_eq!(counts.try_add(2, &tx(sender, 0)), Ok(()));
        assert_eq!(counts.try_add(2, &tx(sender, 1)), Ok(()));
        assert_eq!(counts.try_add(2, &tx(sender, 2)), Err(sender));
        assert_eq!(counts.get(&sender), 2);

        let other = Address::random();
        assert_eq!(counts.try_add(0, &tx(other, 0)), Err(other));
        assert_eq!(counts.get(&other), 0);
        assert!(!counts.0.contains_key(&other));
    }

    #[test]
    fn try_add_multi_authority_counts_nothing_when_one_is_at_max() {
        let mut counts = AuthorityCounts::default();
        let fee_payer = PrivateKeySigner::random();
        let payer = fee_payer.address();
        for _ in 0..2 {
            counts.add(&sponsored(Address::random(), 0, &fee_payer));
        }
        assert_eq!(counts.get(&payer), 2);

        let sender = Address::random();
        let transaction = sponsored(sender, 0, &fee_payer);
        assert_eq!(counts.at_capacity(2, &transaction), Some(payer));
        assert_eq!(counts.try_add(2, &transaction), Err(payer));
        assert_eq!(counts.get(&sender), 0);
        assert_eq!(counts.get(&payer), 2);

        assert_eq!(counts.try_add(3, &transaction), Ok(()));
        assert_eq!(counts.get(&sender), 1);
        assert_eq!(counts.get(&payer), 3);
    }

    #[test]
    fn try_add_counts_a_repeated_authority_once() {
        let mut counts = AuthorityCounts::default();
        let signer = PrivateKeySigner::random();
        let sender = signer.address();
        let transaction = sponsored(sender, 0, &signer);
        assert_eq!(transaction.authorities()[2], Some(sender));

        assert_eq!(counts.try_add(1, &transaction), Ok(()));
        assert_eq!(counts.get(&sender), 1);
        counts.remove(&transaction);
        assert!(counts.0.is_empty());
    }

    #[test]
    fn try_replace_same_single_authority_at_max() {
        let mut counts = AuthorityCounts::default();
        let sender = Address::random();
        let old = tx(sender, 0);
        counts.add(&old);

        assert_eq!(counts.try_replace(1, &old, &tx(sender, 0)), Ok(()));
        assert_eq!(counts.get(&sender), 1);

        counts.add(&tx(sender, 1));
        assert_eq!(counts.try_replace(1, &old, &tx(sender, 0)), Err(sender));
        assert_eq!(counts.get(&sender), 2);
    }

    #[test]
    fn try_replace_moves_counts_between_authorities() {
        let mut counts = AuthorityCounts::default();
        let sender = Address::random();
        let (payer_a, payer_b) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let old = sponsored(sender, 0, &payer_a);
        counts.add(&old);

        let new = sponsored(sender, 0, &payer_b);
        assert_eq!(counts.try_replace(1, &old, &new), Ok(()));
        assert_eq!(counts.get(&sender), 1);
        assert_eq!(counts.get(&payer_a.address()), 0);
        assert_eq!(counts.get(&payer_b.address()), 1);
        assert!(!counts.0.contains_key(&payer_a.address()));
    }

    #[test]
    fn try_replace_rolls_back_released_slots_on_failure() {
        let mut counts = AuthorityCounts::default();
        let sender = Address::random();
        let fee_payer = PrivateKeySigner::random();
        let payer = fee_payer.address();
        for _ in 0..2 {
            counts.add(&sponsored(Address::random(), 0, &fee_payer));
        }

        // Releasing the old transaction removes the sender's entry, and the payer is at the limit.
        let old = tx(sender, 0);
        counts.add(&old);
        let new = sponsored(sender, 0, &fee_payer);
        assert_eq!(counts.try_replace(2, &old, &new), Err(payer));
        assert_eq!(counts.get(&sender), 1);
        assert_eq!(counts.get(&payer), 2);

        // The old transaction's slots are released before the check, so a replacement naming the
        // same authorities at the limit fits.
        let old = sponsored(sender, 1, &fee_payer);
        counts.add(&old);
        assert_eq!(
            counts.try_replace(3, &old, &sponsored(sender, 1, &fee_payer)),
            Ok(())
        );
        assert_eq!(counts.get(&sender), 2);
        assert_eq!(counts.get(&payer), 3);
    }
}
