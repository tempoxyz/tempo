//! The account keychain invariants.

use alloy_primitives::U256;
use invariants_core::{check, ensure};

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
        doc: "No committed transaction is signed by an access key that is unregistered or at or past its expiry at the block's timestamp. A key the transaction's own authorization registers is judged by the expiry it registered, and not at all if T1 and T1A's metered registration ran out of gas and rolled back.",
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
        doc: "Each spend the keychain logs for an access key with enforced limits is within what its limit in the token has left and logs exactly that less its amount as the remainder, and the last remainder logged is what the limit holds before the fee is settled. What is left starts at the limit the transaction's own authorization set, else the full limit once a periodic limit's period has ended, else the prior remainder (none without a limit). Limits the transaction also sets are not judged. Judged from T3, the first fork that logs spends.",
        covers: ["K9", "K12"],
        since: TempoHardfork::T3,
        over: |k: &AccessKeyTx| k.limited_tokens().filter(|token| !token.spends.is_empty()),
        judge: |k, token| {
            let mut left = token.start(k)?;
            for spend in &token.spends {
                if left.checked_sub(spend.amount) != Some(spend.remainingLimit) {
                    return ensure!(false, "spend of {} with {left} left logged remainder {}", spend.amount, spend.remainingLimit);
                }
                left = spend.remainingLimit;
            }
            // A spend that leaves the remainder as it was writes nothing.
            let Some(&stored) = token.written.as_ref().and_then(|written| written.last()) else {
                return Some(Verdict::Holds);
            };
            let held = remaining(stored, token.limit.after.period, k.tx.block.spec);
            ensure!(held == left, "limit holds {held} after spends down to {left}")
        },
    },
    check! {
        id: FEE_REFUND,
        doc: "When the sender pays its own fee, the fee for the gas limit is charged first against the access key's limit in the fee token; the limit then ends where the transaction's calls left it (untouched if it failed) plus, from T1C, the unused fee, capped from T3 at a nonzero max. A sponsored fee, or a key revoked, expired or unlimited after the transaction, gets no charge or refund respectively. Limits the transaction also sets are not judged, nor before T3 one its own authorization set.",
        covers: ["K-REFUND1", "K-REFUND2"],
        over: |k: &AccessKeyTx| k.limited_tokens(),
        judge: |k, token| {
            let tx = &k.tx;
            let spec = tx.block.spec;
            let (before, after) = (&token.limit.before, &token.limit.after);
            let stored = |stored: U256| remaining(stored, after.period, spec);
            let fee = tx.fee_limit();
            let pays_fee = tx.fee_payer == tx.signer() && k.fee_token? == Some(token.token);
            if token.written.is_none() && tx.success() {
                return None;
            }
            let unwritten = remaining(before.remaining, before.period, spec);
            let ran = if pays_fee {
                let left = token.start(k)?;
                let Some(charged) = left.checked_sub(fee) else {
                    return ensure!(false, "fee of {fee} charged with {left} left");
                };
                if let Some(written) = &token.written {
                    // A transaction's own authorization writes the limit before the fee is charged,
                    // and a charge that leaves the remainder as it was writes nothing.
                    let first = written.first().map(|&first| stored(first));
                    if !k.authorizes_itself && charged != unwritten && first != Some(charged) {
                        return ensure!(false, "fee of {fee} charged with {left} left first wrote {first:?}");
                    }
                }
                token.written.as_ref().and_then(|written| written.last()).map_or(charged, |&last| stored(last))
            } else {
                token.written.as_ref().and_then(|written| written.last()).map_or(unwritten, |&last| stored(last))
            };
            let refund = fee.saturating_sub(tx.fee());
            let live = !k.key.after.is_revoked && tx.block.timestamp < k.key.after.expiry && k.key.after.enforce_limits;
            let expected = if pays_fee && spec.is_t1c() && !refund.is_zero() && live {
                let refunded = ran.saturating_add(refund);
                if spec.is_t3() && after.max != 0 { refunded.min(U256::from(after.max)) } else { refunded }
            } else {
                ran
            };
            let held = stored(after.remaining);
            ensure!(held == expected, "limit left at {held} once run at {ran} with a refund of {refund}, expected {expected}")
        },
    },
];

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_consensus::TxLegacy;
    use alloy_primitives::{Address, TxKind, address};
    use tempo_contracts::precompiles::{IAccountKeychain::AccessKeySpend, PATH_USD_ADDRESS};
    use tempo_precompiles::account_keychain::{AuthorizedKey, SpendingLimitState};
    use tempo_primitives::transaction::TEMPO_GAS_PRICE_SCALING_FACTOR;

    use super::*;
    use crate::{
        BlockEnv, Change, TxOutcome,
        keychain::TokenSpends,
        tests::fired,
        tx::tests::{SENDER, legacy_tx, tx},
    };

    const KEY: Address = address!("00000000000000000000000000000000000000c1");
    const TOKEN: Address = PATH_USD_ADDRESS;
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
            account: SENDER,
            publicKey: KEY,
            token: TOKEN,
            amount: U256::from(amount),
            remainingLimit: U256::from(remaining),
        }
    }

    /// A T7 tx at [`NOW`] by [`KEY`] spending `spends` from a limit of 100 with `before` left.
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
            fee_token: Some(None),
            tokens: vec![TokenSpends {
                token: TOKEN,
                limit: Change {
                    before: limit(before),
                    after: limit(after),
                },
                written: Some(spends.iter().map(|s| s.remainingLimit).collect()),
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

        // A key the transaction registers is judged by the row it registered.
        let mut registered = ok;
        registered.key.before = AuthorizedKey::default();
        registered.authorizes_itself = true;
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
        registered.key.after.expiry = NOW;
        assert_eq!(fired_on(&registered), [EXPIRED]);
        // ...unless T1's metered registration ran out of gas and left no row.
        registered.key.after = AuthorizedKey::default();
        let mut t1 = (*registered.tx).clone();
        t1.block.spec = TempoHardfork::T1;
        registered.tx = Arc::new(t1);
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
    }

    #[test]
    fn overspends_and_misreported_remainders_fire() {
        for (before, spends, expected) in [
            (100, vec![spend(10, 90), spend(90, 0)], &[] as &[&str]),
            (100, vec![spend(10, 91)], &[SPEND_LIMIT]),
            // A key with no limit in the token can spend none of it.
            (0, vec![spend(1, 0)], &[SPEND_LIMIT]),
        ] {
            assert_eq!(
                fired_on(&access_key_tx(before, spends)),
                expected,
                "{before}"
            );
        }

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

        // The limit holds the last remainder logged once the calls have run.
        let mut unwritten = access_key_tx(100, vec![spend(10, 90)]);
        unwritten.tokens[0].written = Some(vec![U256::from(100)]);
        unwritten.tokens[0].limit.after.remaining = U256::from(100);
        assert_eq!(fired_on(&unwritten), [SPEND_LIMIT]);
    }

    fn fee_paying_tx(spec: TempoHardfork, after: u64) -> AccessKeyTx {
        let mut k = access_key_tx(1_000_000, vec![spend(100_000, 900_000)]);
        k.fee_token = Some(Some(TOKEN));
        let legacy = TxLegacy {
            gas_limit: 100_000,
            gas_price: TEMPO_GAS_PRICE_SCALING_FACTOR.to(),
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        let block = BlockEnv { spec, ..k.tx.block };
        k.tx = Arc::new(legacy_tx(block, legacy, 21_000));
        let limit = &mut k.tokens[0].limit;
        limit.before.max = 1_000_000;
        limit.after = SpendingLimitState {
            remaining: U256::from(after),
            max: 1_000_000,
            ..Default::default()
        };
        k
    }

    fn failed_fee_paying_tx(after: u64) -> AccessKeyTx {
        let mut k = fee_paying_tx(TempoHardfork::T7, after);
        let mut tx = (*k.tx).clone();
        tx.outcome = TxOutcome::Revert;
        k.tx = Arc::new(tx);
        k.tokens[0].spends.clear();
        k.tokens[0].written = None;
        k
    }

    #[test]
    fn misapplied_fee_refunds_fire() {
        // The 79,000 of the fee left unused is refunded to the key.
        assert_eq!(
            fired_on(&fee_paying_tx(TempoHardfork::T7, 979_000)),
            [] as [&str; 0]
        );
        assert_eq!(
            fired_on(&fee_paying_tx(TempoHardfork::T7, 900_000)),
            [FEE_REFUND]
        );

        // ...capped at the limit's max.
        let mut capped = fee_paying_tx(TempoHardfork::T7, 950_000);
        capped.tokens[0].limit.after.max = 950_000;
        assert_eq!(fired_on(&capped), [] as [&str; 0]);

        // A key revoked by the transaction, or a sponsored fee, gets no refund.
        let mut revoked = fee_paying_tx(TempoHardfork::T7, 900_000);
        revoked.key.after.is_revoked = true;
        assert_eq!(fired_on(&revoked), [] as [&str; 0]);
        revoked.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&revoked), [FEE_REFUND]);
        let mut sponsored = fee_paying_tx(TempoHardfork::T7, 900_000);
        let mut tx = (*sponsored.tx).clone();
        tx.fee_payer = KEY;
        sponsored.tx = Arc::new(tx);
        assert_eq!(fired_on(&sponsored), [] as [&str; 0]);
        sponsored.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&sponsored), [FEE_REFUND]);

        // A fee token that cannot be told is not judged.
        let mut untraced = fee_paying_tx(TempoHardfork::T7, 0);
        untraced.fee_token = None;
        assert_eq!(fired_on(&untraced), [] as [&str; 0]);

        // Before T1C no fee is refunded, and before T3 the refund is not capped.
        assert_eq!(
            fired_on(&fee_paying_tx(TempoHardfork::T1, 900_000)),
            [] as [&str; 0]
        );
        assert_eq!(
            fired_on(&fee_paying_tx(TempoHardfork::T1, 979_000)),
            [FEE_REFUND]
        );
        for spec in [TempoHardfork::T1C, TempoHardfork::T2] {
            let mut uncapped = fee_paying_tx(spec, 979_000);
            uncapped.tokens[0].limit.after.max = 950_000;
            assert_eq!(fired_on(&uncapped), [] as [&str; 0], "{spec:?}");
            uncapped.tokens[0].limit.after.remaining = U256::from(950_000);
            assert_eq!(fired_on(&uncapped), [FEE_REFUND], "{spec:?}");
        }
    }

    #[test]
    fn misapplied_fee_charges_fire() {
        // A failed transaction is charged the fee and refunded what it did not use.
        assert_eq!(fired_on(&failed_fee_paying_tx(979_000)), [] as [&str; 0]);
        assert_eq!(fired_on(&failed_fee_paying_tx(1_000_000)), [FEE_REFUND]);

        // ...but a failed sponsored transaction leaves the limit as it was.
        let mut sponsored = failed_fee_paying_tx(1_000_000);
        let mut tx = (*sponsored.tx).clone();
        tx.fee_payer = KEY;
        sponsored.tx = Arc::new(tx);
        assert_eq!(fired_on(&sponsored), [] as [&str; 0]);
        sponsored.tokens[0].limit.after.remaining = U256::from(900_000);
        assert_eq!(fired_on(&sponsored), [FEE_REFUND]);

        // A successful transaction's first write to the limit charges the fee...
        let mut miswritten = fee_paying_tx(TempoHardfork::T7, 979_000);
        miswritten.tokens[0].written = Some(vec![U256::from(950_000), U256::from(900_000)]);
        assert_eq!(fired_on(&miswritten), [FEE_REFUND]);
        // ...unless it left the remainder as it was, refilling an ended period to it.
        let mut refilled = miswritten.clone();
        refilled.tokens[0].limit.before = SpendingLimitState {
            remaining: U256::from(900_000),
            max: 1_000_000,
            period: 10,
            period_end: NOW,
        };
        refilled.tokens[0].spends = vec![spend(100_000, 900_000), spend(50_000, 850_000)];
        refilled.tokens[0].written = Some(vec![U256::from(850_000)]);
        refilled.tokens[0].limit.after.remaining = U256::from(929_000);
        refilled.tokens[0].limit.after.period = 10;
        assert_eq!(fired_on(&refilled), [] as [&str; 0]);

        // A fee beyond what the key has left fires.
        let mut overdrawn = failed_fee_paying_tx(0);
        overdrawn.tokens[0].limit.before.remaining = U256::from(99_999);
        assert_eq!(fired_on(&overdrawn), [FEE_REFUND]);

        // A successful transaction whose writes were not recorded, or one a key authorized
        // itself before T3, is not judged.
        let mut unrecorded = fee_paying_tx(TempoHardfork::T7, 0);
        unrecorded.tokens[0].written = None;
        assert_eq!(fired_on(&unrecorded), [] as [&str; 0]);
        let mut registered = failed_fee_paying_tx(0);
        registered.authorizes_itself = true;
        let mut tx = (*registered.tx).clone();
        tx.block.spec = TempoHardfork::T2;
        registered.tx = Arc::new(tx);
        assert_eq!(fired_on(&registered), [] as [&str; 0]);
    }
}
