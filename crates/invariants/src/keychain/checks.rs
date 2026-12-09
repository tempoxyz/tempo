//! The account keychain invariants.

use alloy_primitives::U256;
use invariants_core::{check, ensure};
use tempo_primitives::transaction::calc_gas_balance_spending;

use super::{AccessKeyTx, remaining};
use crate::{Check, TempoHardfork, Verdict};

pub const REVOKED: &str = "TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS";
pub const EXPIRED: &str = "TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS";
pub const SPEND_LIMIT: &str = "TEMPO-KEYCHAIN-SPEND-LIMIT";
pub const FEE_REFUND: &str = "TEMPO-KEYCHAIN-FEE-REFUND";

pub const CHECKS: &[Check<AccessKeyTx>] = &[
    check! {
        id: REVOKED,
        doc: "No committed transaction is signed by an access key revoked before it.",
        covers: ["K7"],
        judge: |k: &AccessKeyTx| ensure!(!k.key.before.is_revoked, "the key was revoked before the transaction"),
    },
    check! {
        id: EXPIRED,
        doc: "No committed transaction is signed by an access key that is unregistered or at or past its expiry at the block's timestamp. A key the transaction's own authorization registers is judged by the expiry it registered; at T1 and T1A that registration's gas can run out and roll it back, leaving nothing to judge.",
        covers: ["K8"],
        judge: |k: &AccessKeyTx| {
            let spec = k.tx.block.spec;
            if k.authorizes_itself && spec.is_t1() && !spec.is_t1b() && k.key.after.expiry == 0 {
                return None;
            }
            let expiry = k.spending_key().expiry;
            ensure!(
                k.tx.block.timestamp < expiry,
                "block timestamp {} is at or past the key's expiry {expiry}",
                k.tx.block.timestamp
            )
        },
    },
    check! {
        id: SPEND_LIMIT,
        doc: "An access key with enforced limits spends, in each token, only what its limit has left, and each spend the keychain logs leaves exactly the limit's previous remainder less its amount. What is left starts at the limit the transaction's own authorization set, else at the full limit once a periodic limit's period has ended, else at the remainder before the transaction; a key with no limit in a token can spend none of it. Limits the transaction also sets are not judged. Before T3 the keychain logs no spends.",
        covers: ["K9", "K12"],
        since: TempoHardfork::T3,
        over: |k: &AccessKeyTx| k.tokens.iter().filter(|_| k.spending_key().enforce_limits).filter(|token| !token.limit_updated),
        judge: |k, token| {
            let (before, is_t7) = (&token.limit.before, k.tx.block.spec.is_t7());
            let mut left = if k.authorizes_itself {
                U256::from(token.limit.after.max)
            } else if before.period != 0 && k.tx.block.timestamp >= before.period_end {
                U256::from(before.max)
            } else {
                remaining(before, is_t7)
            };
            for spend in &token.spends {
                if left.checked_sub(spend.amount) != Some(spend.remainingLimit) {
                    return ensure!(false, "spend of {} with {left} left logged remainder {}", spend.amount, spend.remainingLimit);
                }
                left = spend.remainingLimit;
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: FEE_REFUND,
        doc: "An access key's limit in each token it spent ends at the remainder its last spend logged, plus, in the fee token, the unused fee refunded to it: the fee charged for the transaction's gas limit less the fee for the gas it used, capped at the limit's max (unless 0). The refund applies only when the sender pays its own fee and the key is still live and limited after the transaction, so a key the transaction revokes keeps the remainder it spent down to. The fee charge is the transaction's first logged spend. Limits the transaction also sets are not judged. Before T3 the keychain logs no spends.",
        covers: ["K-REFUND1", "K-REFUND2"],
        since: TempoHardfork::T3,
        over: |k: &AccessKeyTx| k.tokens.iter().filter(|_| k.spending_key().enforce_limits).filter(|token| !token.limit_updated),
        judge: |k, token| {
            let tx = &k.tx;
            let logged = token.spends.last().map(|spend| spend.remainingLimit)?;
            let fee_limit = tx.fee_limit();
            let pays_fee = tx.fee_payer == tx.signer()
                && k.tokens.first().is_some_and(|first| first.token == token.token && first.spends[0].amount == fee_limit);
            let refund = fee_limit.saturating_sub(calc_gas_balance_spending(tx.gas.used(), tx.effective_gas_price()));
            let after = &token.limit.after;
            let live = !k.key.after.is_revoked && tx.block.timestamp < k.key.after.expiry && k.key.after.enforce_limits;
            let expected = if pays_fee && live {
                let refunded = logged.saturating_add(refund);
                if after.max == 0 { refunded } else { refunded.min(U256::from(after.max)) }
            } else {
                logged
            };
            let left = remaining(after, tx.block.spec.is_t7());
            ensure!(left == expected, "limit left at {left} after spends down to {logged} and a refund of {refund}, expected {expected}")
        },
    },
];

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_consensus::TxLegacy;
    use alloy_primitives::{Address, TxKind, address};
    use tempo_contracts::precompiles::IAccountKeychain::AccessKeySpend;
    use tempo_precompiles::account_keychain::{AuthorizedKey, SpendingLimitState};
    use tempo_primitives::transaction::TEMPO_GAS_PRICE_SCALING_FACTOR;

    use super::*;
    use crate::{
        Change,
        keychain::TokenSpends,
        tests::fired,
        tx::tests::{legacy_tx, tx},
    };

    const ACCOUNT: Address = address!("1111111111111111111111111111111111111111");
    const KEY: Address = address!("00000000000000000000000000000000000000c1");
    const TOKEN: Address = address!("20c0000000000000000000000000000000000000");
    const NOW: u64 = 1_000;

    fn active() -> AuthorizedKey {
        AuthorizedKey {
            expiry: NOW + 1,
            enforce_limits: true,
            ..Default::default()
        }
    }

    fn spend(amount: u64, remaining: u64) -> AccessKeySpend {
        AccessKeySpend {
            account: ACCOUNT,
            publicKey: KEY,
            token: TOKEN,
            amount: U256::from(amount),
            remainingLimit: U256::from(remaining),
        }
    }

    /// A transaction at T7 signed by [`KEY`], [`active`] around it, that spent `spends` of
    /// [`TOKEN`] from a non-periodic limit of 100 with `before` left.
    fn access_key_tx(before: u64, spends: Vec<AccessKeySpend>) -> AccessKeyTx {
        let mut tx = (*tx(21_000, 21_000)).clone();
        tx.block.spec = TempoHardfork::T7;
        tx.block.timestamp = NOW;
        let limit = |remaining: u64| SpendingLimitState {
            remaining: U256::from(remaining),
            max: 100,
            ..Default::default()
        };
        let after = spends.last().map_or(before, |s| s.remainingLimit.to());
        AccessKeyTx {
            tx: Arc::new(tx),
            key_id: KEY,
            key: Change {
                before: active(),
                after: active(),
            },
            authorizes_itself: false,
            tokens: vec![TokenSpends {
                token: TOKEN,
                limit: Change {
                    before: limit(before),
                    after: limit(after),
                },
                spends,
                limit_updated: false,
            }],
        }
    }

    fn fired_on(k: &AccessKeyTx) -> Vec<String> {
        fired(CHECKS, k, k.tx.block.spec)
    }

    #[test]
    fn revoked_and_expired_keys_fire() {
        let ok = access_key_tx(100, vec![spend(10, 90)]);
        assert_eq!(fired_on(&ok), [] as [&str; 0]);

        let mut revoked = ok.clone();
        revoked.key.before.is_revoked = true;
        assert_eq!(fired_on(&revoked), [REVOKED]);

        let mut expired = ok.clone();
        expired.key.before.expiry = NOW;
        assert_eq!(fired_on(&expired), [EXPIRED]);

        let mut unregistered = ok;
        unregistered.key.before = AuthorizedKey::default();
        assert_eq!(fired_on(&unregistered), [EXPIRED]);

        // A key the transaction registers is judged by the row it registered.
        let mut registered = unregistered;
        registered.authorizes_itself = true;
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
        registered.key.after.expiry = NOW;
        assert_eq!(fired_on(&registered), [EXPIRED]);
        // ...unless T1's metered registration ran out of gas and left no row.
        registered.key.after = AuthorizedKey::default();
        registered.tokens.clear();
        let mut t1 = (*registered.tx).clone();
        t1.block.spec = TempoHardfork::T1;
        registered.tx = Arc::new(t1);
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
    }

    #[test]
    fn overspends_and_misreported_remainders_fire() {
        assert_eq!(
            fired_on(&access_key_tx(100, vec![spend(10, 90), spend(90, 0)])),
            [] as [&str; 0]
        );
        assert_eq!(
            fired_on(&access_key_tx(5, vec![spend(10, 0)])),
            [SPEND_LIMIT]
        );
        assert_eq!(
            fired_on(&access_key_tx(100, vec![spend(10, 91)])),
            [SPEND_LIMIT]
        );
        // A key with no limit in the token can spend none of it.
        assert_eq!(
            fired_on(&access_key_tx(0, vec![spend(1, 0)])),
            [SPEND_LIMIT]
        );

        // An ended period refills the limit to its max; T7 stores a spent-down period as MAX.
        let mut periodic = access_key_tx(0, vec![spend(100, 0)]);
        periodic.tokens[0].limit.before.period = 10;
        periodic.tokens[0].limit.before.period_end = NOW;
        assert_eq!(fired_on(&periodic), [] as [&str; 0]);
        periodic.tokens[0].limit.before.period_end = NOW + 1;
        periodic.tokens[0].limit.before.remaining = U256::MAX;
        assert_eq!(fired_on(&periodic), [SPEND_LIMIT]);

        // Limits the transaction sets, or a key without enforced limits, are not judged.
        let mut updated = access_key_tx(0, vec![spend(1, 0)]);
        updated.tokens[0].limit_updated = true;
        assert_eq!(fired_on(&updated), [] as [&str; 0]);
        let mut unlimited = access_key_tx(0, vec![spend(1, 0)]);
        unlimited.key.before.enforce_limits = false;
        assert_eq!(fired_on(&unlimited), [] as [&str; 0]);

        // A key the transaction registers starts at the limit it set.
        let mut registered = access_key_tx(0, vec![spend(100, 0)]);
        registered.authorizes_itself = true;
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
    }

    /// An [`access_key_tx`] whose sender paid up to 100,000 of [`TOKEN`] for its gas from a
    /// limit of 1,000,000, used 21,000 of it, and left its limit at `after`.
    fn fee_paying_tx(after: u64) -> AccessKeyTx {
        let mut k = access_key_tx(1_000_000, vec![spend(100_000, 900_000)]);
        let legacy = TxLegacy {
            gas_limit: 100_000,
            gas_price: TEMPO_GAS_PRICE_SCALING_FACTOR.to(),
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        k.tx = Arc::new(legacy_tx(k.tx.block, legacy, 21_000));
        let limit = &mut k.tokens[0].limit;
        limit.before.max = 1_000_000;
        limit.after = SpendingLimitState {
            remaining: U256::from(after),
            max: 1_000_000,
            ..Default::default()
        };
        k
    }

    #[test]
    fn misapplied_fee_refunds_fire() {
        // The 79,000 of the fee left unused is refunded to the key.
        assert_eq!(fired_on(&fee_paying_tx(979_000)), [] as [&str; 0]);
        assert_eq!(fired_on(&fee_paying_tx(900_000)), [FEE_REFUND]);
        assert_eq!(fired_on(&fee_paying_tx(1_000_000)), [FEE_REFUND]);

        // ...capped at the limit's max.
        let mut capped = fee_paying_tx(950_000);
        capped.tokens[0].limit.after.max = 950_000;
        assert_eq!(fired_on(&capped), [] as [&str; 0]);
        capped.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&capped), [FEE_REFUND]);

        // A key revoked by the transaction, or a sponsored fee, gets no refund.
        let mut revoked = fee_paying_tx(900_000);
        revoked.key.after.is_revoked = true;
        assert_eq!(fired_on(&revoked), [] as [&str; 0]);
        revoked.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&revoked), [FEE_REFUND]);
        let mut sponsored = fee_paying_tx(900_000);
        let mut tx = (*sponsored.tx).clone();
        tx.fee_payer = KEY;
        sponsored.tx = Arc::new(tx);
        assert_eq!(fired_on(&sponsored), [] as [&str; 0]);

        // A limit the spends leave elsewhere than their last logged remainder fires.
        let mut drifted = access_key_tx(100, vec![spend(10, 90)]);
        drifted.tokens[0].limit.after.remaining = U256::from(91);
        assert_eq!(fired_on(&drifted), [FEE_REFUND]);
    }
}
