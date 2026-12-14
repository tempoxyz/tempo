//! The account keychain invariants.

use std::fmt;

use alloy_primitives::U256;
use invariants_core::{check, ensure};
use tempo_precompiles::account_keychain::StoredSignatureType;

use super::{
    AccessKeyTx, Flows, KeyFlow, LimitFlow, StoredKey, WitnessFlow, calls, remaining,
    signature_type_allowed,
};
use crate::{Check, Checked, TempoHardfork, Verdict};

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
        doc: "No committed transaction is signed by an access key that is unregistered or at or past its expiry at the block's timestamp. A key the transaction's own authorization registers is judged by the expiry it registered.",
        covers: ["K8"],
        judge: |k: &AccessKeyTx| {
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
        doc: "Each spend the keychain logs for an access key with enforced limits is within what its limit in the token has left and logs exactly that less its amount as the remainder, and the last remainder logged is what the limit holds before the fee is settled. What is left starts at the limit the transaction's own authorization set, else the full limit once a periodic limit's period has ended, else the prior remainder (none without a limit). Limits the transaction also sets are not judged.",
        covers: ["K9", "K12"],
        over: |k: &AccessKeyTx| k.limited_tokens().filter(|token| !token.spends.is_empty()),
        judge: |k, token| {
            let mut left = token.start(k);
            for spend in &token.spends {
                if left.checked_sub(spend.amount) != Some(spend.remainingLimit) {
                    return ensure!(false, "spend of {} with {left} left logged remainder {}", spend.amount, spend.remainingLimit);
                }
                left = spend.remainingLimit;
            }
            // An empty trace means the slot kept its prior value. A missing trace proves nothing.
            let Some(written) = &token.written else {
                return Some(Verdict::Holds);
            };
            let held = match written.last() {
                Some(&stored) => remaining(stored, token.limit.after.period),
                None => remaining(token.limit.before.remaining, token.limit.before.period),
            };
            ensure!(held == left, "limit holds {held} after spends down to {left}")
        },
    },
    check! {
        id: FEE_REFUND,
        doc: "When the sender pays its own fee, the fee for the gas limit is charged first against the access key's limit in the fee token; the limit then ends where the transaction's calls left it (untouched if it failed) plus the unused fee, capped at a nonzero max. A sponsored fee, or a key revoked, expired or unlimited after the transaction, gets no charge or refund respectively. Limits the transaction also sets are not judged.",
        covers: ["K-REFUND1", "K-REFUND2"],
        over: |k: &AccessKeyTx| k.limited_tokens(),
        judge: |k, token| {
            let tx = &k.tx;
            let (before, after) = (&token.limit.before, &token.limit.after);
            let remaining_after = |stored: U256| remaining(stored, after.period);
            let fee_limit = tx.fee_limit();
            let pays_fee = tx.fee_payer == tx.signer() && k.fee_token? == Some(token.token);
            if token.written.is_none() && tx.success() {
                return None;
            }
            let unwritten = remaining(before.remaining, before.period);
            let charged = if pays_fee {
                let left = token.start(k);
                let Some(charged) = left.checked_sub(fee_limit) else {
                    return ensure!(false, "fee of {fee_limit} charged with {left} left");
                };
                if let Some(written) = &token.written {
                    // A transaction's own authorization writes the limit before the fee is charged,
                    // and a charge that leaves the remainder as it was writes nothing.
                    let first = written.first().map(|&first| remaining_after(first));
                    if k.registered.is_none() && charged != unwritten && first != Some(charged) {
                        return ensure!(false, "fee of {fee_limit} charged with {left} left first wrote {first:?}");
                    }
                }
                charged
            } else {
                unwritten
            };
            let ran = token.written.as_ref().and_then(|written| written.last()).map_or(charged, |&last| remaining_after(last));
            let refund = fee_limit.saturating_sub(tx.fee());
            let live = !k.key.after.is_revoked && tx.block.timestamp < k.key.after.expiry && k.key.after.enforce_limits;
            let expected = if pays_fee && !refund.is_zero() && live {
                let refunded = ran.saturating_add(refund);
                if after.max != 0 { refunded.min(U256::from(after.max)) } else { refunded }
            } else {
                ran
            };
            let held = remaining_after(after.remaining);
            ensure!(held == expected, "limit left at {held} once run at {ran} with a refund of {refund}, expected {expected}")
        },
    },
];

pub const KEY_LIFECYCLE: &str = "TEMPO-KEYCHAIN-KEY-LIFECYCLE";
pub const KEY_EVENTS: &str = "TEMPO-KEYCHAIN-KEY-EVENTS";
pub const LIMITS: &str = "TEMPO-KEYCHAIN-LIMITS";
pub const WITNESS: &str = "TEMPO-KEYCHAIN-WITNESS";
pub const CALL: &str = "TEMPO-KEYCHAIN-CALL";

/// Checks over a step's storage writes, events, and committed calls on the account keychain.
pub const FLOW_CHECKS: &[Check<Flows>] = &[
    check! {
        id: KEY_LIFECYCLE,
        doc: "A zero key ID is never stored, revocation permanently clears an existing key and can never be undone, active keys keep immutable `signature_type`, `expiry`, and `is_admin` with `enforce_limits` only ever turning on, and stored signature types match the active fork.",
        covers: [
            "TEMPO-KEY1",
            "TEMPO-KEY3",
            "TEMPO-KEY4",
            "TEMPO-KEY6",
            "TEMPO-KEY7",
            "TEMPO-KEY8",
            "TEMPO-KEY15",
            "TEMPO-KEY17",
            "TEMPO-KEY19",
        ],
        over: |f: &Flows| f.keys.iter(),
        judge: |f, k| {
            let (before, after) = (k.before.as_ref()?, k.after.as_ref()?);
            if !k.written && before == after {
                return None;
            }
            if k.key_id.is_zero() {
                return Some(Verdict::Broken(
                    "zero keyId was written to AccountKeychain.keys".to_string(),
                ));
            }
            let StoredKey::Valid(after) = after else {
                return Some(Verdict::Broken(format!(
                    "corrupt AuthorizedKey word after step: {after:?}"
                )));
            };
            let StoredKey::Valid(before) = before else {
                return Some(Verdict::Broken(format!(
                    "corrupt AuthorizedKey word before step: {before:?}"
                )));
            };
            if !signature_type_allowed(f.spec, after.signature_type) && after.expiry > 0 {
                return Some(Verdict::Broken(format!(
                    "signature type {:?} is not active at {:?}",
                    after.signature_type, f.spec
                )));
            }
            // Once revoked, a key can never be un-revoked or mutated.
            if before.is_revoked {
                return ensure!(
                    after.is_revoked
                        && after.expiry == 0
                        && !after.enforce_limits
                        && !after.is_admin
                        && after.signature_type == StoredSignatureType::Secp256k1,
                    "revoked key mutated: {before:?} -> {after:?}"
                );
            }
            // Newly revoked in this step.
            if after.is_revoked {
                if before.expiry == 0 && k.authorized.is_empty() && f.is_tx {
                    return Some(Verdict::Broken(
                        "non-existent key was marked revoked without being authorized".to_string(),
                    ));
                }
                return ensure!(
                    after.expiry == 0
                        && !after.enforce_limits
                        && !after.is_admin
                        && after.signature_type == StoredSignatureType::Secp256k1,
                    "revoked key left stale fields: {after:?}"
                );
            }
            // Fresh authorization (was absent, now active).
            if before.expiry == 0 && after.expiry > 0 {
                if after.expiry <= f.timestamp {
                    return Some(Verdict::Broken(format!(
                        "authorized key with past/current expiry {} at timestamp {}",
                        after.expiry, f.timestamp
                    )));
                }
                if f.spec.is_t14() && after.is_admin {
                    return Some(Verdict::Broken(
                        "admin key authorized on T14+ (TIP-1137)".to_string(),
                    ));
                }
                if after.is_admin && (after.enforce_limits || after.expiry != u64::MAX) {
                    return Some(Verdict::Broken(format!(
                        "admin key must be unrestricted with max expiry, got {after:?}"
                    )));
                }
                return Some(Verdict::Holds);
            }
            // Existing active key remained unrevoked: only enforce_limits false -> true is valid
            // (on T14+, updateSpendingLimit on a legacy admin key also clears is_admin).
            if before.expiry > 0 {
                let t14_admin_demotion = f.spec.is_t14()
                    && before.is_admin
                    && !after.is_admin
                    && !before.enforce_limits
                    && after.enforce_limits;
                if after.expiry != before.expiry
                    || after.signature_type != before.signature_type
                    || (after.is_admin != before.is_admin && !t14_admin_demotion)
                {
                    return Some(Verdict::Broken(format!(
                        "active key immutable fields changed: {before:?} -> {after:?}"
                    )));
                }
                if before.enforce_limits && !after.enforce_limits {
                    return Some(Verdict::Broken(
                        "enforce_limits disabled on an active key".to_string(),
                    ));
                }
                if !before.enforce_limits && after.enforce_limits {
                    if after.is_admin || (!f.spec.is_t14() && before.is_admin) {
                        return Some(Verdict::Broken(
                            "admin key had enforce_limits enabled".to_string(),
                        ));
                    }
                    if f.timestamp >= before.expiry {
                        return Some(Verdict::Broken(format!(
                            "expired key (expiry {}) had enforce_limits enabled at timestamp {}",
                            before.expiry, f.timestamp
                        )));
                    }
                    if f.is_tx && f.tx_success && !k.limit_updated {
                        return Some(Verdict::Broken(
                            "enforce_limits enabled without SpendingLimitUpdated".to_string(),
                        ));
                    }
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: KEY_EVENTS,
        doc: "Every key authorization and revocation matches its `KeyAuthorized`, `AdminKeyAuthorized`, and `KeyRevoked` events, with no cross-account writes and no duplicate authorizations.",
        covers: [
            "TEMPO-KEY1",
            "TEMPO-KEY3",
            "TEMPO-KEY7",
            "TEMPO-KEY8",
            "TEMPO-KEY9",
            "TEMPO-KEY10",
        ],
        when: |f: &Flows| f.is_tx,
        over: |f: &Flows| f.keys.iter(),
        judge: |f, k| {
            let (Some(StoredKey::Valid(before)), Some(StoredKey::Valid(after))) =
                (&k.before, &k.after)
            else {
                return None;
            };
            let newly_authorized = !before.is_revoked && before.expiry == 0 && after.expiry > 0 && !after.is_revoked;
            let newly_revoked = !before.is_revoked && after.is_revoked;
            let has_events = !k.authorized.is_empty() || k.admin_authorized > 0 || !k.revoked.is_empty();
            if !newly_authorized && !newly_revoked && !has_events {
                return None;
            }
            // A reverted transaction can persist an inline key authorization while dropping logs.
            if !f.tx_success && !has_events && newly_authorized {
                return Some(Verdict::Holds);
            }
            if k.authorized.len() > 1 {
                return Some(Verdict::Broken(format!(
                    "key emitted {} KeyAuthorized events in one step",
                    k.authorized.len()
                )));
            }
            if k.revoked.len() > 1 {
                return Some(Verdict::Broken(format!(
                    "key emitted {} KeyRevoked events in one step",
                    k.revoked.len()
                )));
            }
            if let Some(auth) = k.authorized.last() {
                if k.key_id.is_zero() {
                    return Some(Verdict::Broken(
                        "KeyAuthorized emitted for zero keyId".to_string(),
                    ));
                }
                if before.expiry > 0 || before.is_revoked {
                    return Some(Verdict::Broken(format!(
                        "KeyAuthorized emitted for existing/revoked key: {before:?}"
                    )));
                }
                if k.revoked.is_empty() {
                    if after.is_revoked
                        || after.expiry != auth.expiry
                        || after.signature_type as u8 != auth.signature_type
                    {
                        return Some(Verdict::Broken(format!(
                            "KeyAuthorized(sig={}, expiry={}) disagrees with stored {after:?}",
                            auth.signature_type, auth.expiry
                        )));
                    }
                } else if k.revoked[0] < auth.order {
                    return Some(Verdict::Broken(
                        "KeyRevoked preceded KeyAuthorized in the same step".to_string(),
                    ));
                }
            }
            if k.admin_authorized > 0 {
                if k.admin_authorized > 1 || k.authorized.is_empty() {
                    return Some(Verdict::Broken(format!(
                        "AdminKeyAuthorized ({}) requires a matching KeyAuthorized ({})",
                        k.admin_authorized,
                        k.authorized.len()
                    )));
                }
                if k.revoked.is_empty() && !after.is_admin {
                    return Some(Verdict::Broken(
                        "AdminKeyAuthorized emitted but stored key is not admin".to_string(),
                    ));
                }
            }
            if newly_authorized {
                if k.authorized.is_empty() {
                    return Some(Verdict::Broken(
                        "key was authorized without emitting KeyAuthorized".to_string(),
                    ));
                }
                if after.is_admin && k.admin_authorized == 0 {
                    return Some(Verdict::Broken(
                        "admin key was authorized without emitting AdminKeyAuthorized".to_string(),
                    ));
                }
            }
            if newly_revoked && k.revoked.is_empty() {
                return Some(Verdict::Broken(
                    "key was revoked without emitting KeyRevoked".to_string(),
                ));
            }
            if !k.revoked.is_empty() {
                if before.is_revoked || (before.expiry == 0 && k.authorized.is_empty()) {
                    return Some(Verdict::Broken(format!(
                        "KeyRevoked emitted for non-existent/already-revoked key: {before:?}"
                    )));
                }
                if !after.is_revoked {
                    return Some(Verdict::Broken(
                        "KeyRevoked emitted but stored key is not revoked".to_string(),
                    ));
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: LIMITS,
        doc: "Every `SpendingLimitUpdated` event targets an active non-revoked key, leaves `enforce_limits` enabled, and matches the stored spending limit (with `max` capped to `u128::MAX` and periodic remaining bounded by `max`).",
        covers: [
            "TEMPO-KEY2",
            "TEMPO-KEY5",
            "TEMPO-KEY6",
            "TEMPO-KEY10",
            "TEMPO-KEY14",
            "TEMPO-KEY17",
            "TEMPO-KEY18",
        ],
        when: |f: &Flows| f.is_tx,
        over: |f: &Flows| f.limits.iter(),
        judge: |f, l| {
            let after = l.after.as_ref()?;
            let has_updates = !l.updates.is_empty();
            let changed = l.before.as_ref() != Some(after);
            if !has_updates && !changed {
                return None;
            }
            if after.period != 0 {
                let eff = remaining(after.remaining, after.period);
                if eff > U256::from(after.max) {
                    return Some(Verdict::Broken(format!(
                        "periodic remaining {eff} exceeds configured max {}",
                        after.max
                    )));
                }
            }
            if let Some(&(last_update_order, new_limit)) = l.updates.last() {
                let before_key = l.key_before.as_ref().and_then(StoredKey::as_valid);
                let after_key = l.key_after.as_ref().and_then(StoredKey::as_valid);
                if let Some(bk) = before_key {
                    if bk.is_revoked {
                        return Some(Verdict::Broken(
                            "SpendingLimitUpdated emitted for a revoked key".to_string(),
                        ));
                    }
                    let expiry = if bk.expiry > 0 {
                        Some(bk.expiry)
                    } else {
                        l.authorized_expiry
                    };
                    let Some(expiry) = expiry else {
                        return Some(Verdict::Broken(
                            "SpendingLimitUpdated emitted for a non-existent key".to_string(),
                        ));
                    };
                    if f.timestamp >= expiry {
                        return Some(Verdict::Broken(format!(
                            "SpendingLimitUpdated emitted for expired key (expiry {expiry}, now {})",
                            f.timestamp
                        )));
                    }
                    if !f.spec.is_t14() && bk.is_admin {
                        return Some(Verdict::Broken(
                            "SpendingLimitUpdated emitted for an admin key".to_string(),
                        ));
                    }
                }
                if !l.revoked_in_step
                    && let Some(ak) = after_key
                    && !ak.enforce_limits
                {
                    return Some(Verdict::Broken(
                        "SpendingLimitUpdated left enforce_limits false".to_string(),
                    ));
                }
                if new_limit > U256::from(u128::MAX) {
                    return Some(Verdict::Broken(format!(
                        "SpendingLimitUpdated newLimit {new_limit} exceeds u128::MAX"
                    )));
                }
                if U256::from(after.max) != new_limit {
                    return Some(Verdict::Broken(format!(
                        "stored limit max {} != SpendingLimitUpdated newLimit {new_limit}",
                        after.max
                    )));
                }
                let spent_after_update = l
                    .last_spend_order
                    .is_some_and(|spend_order| spend_order > last_update_order);
                if !spent_after_update && l.spends == 0 {
                    let eff = remaining(after.remaining, after.period);
                    if eff != new_limit {
                        return Some(Verdict::Broken(format!(
                            "stored remaining {eff} != SpendingLimitUpdated newLimit {new_limit}"
                        )));
                    }
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: WITNESS,
        doc: "Key-authorization witnesses only transition from unburned to burned and match `KeyAuthorizationWitnessBurned` events.",
        over: |f: &Flows| f.witnesses.iter(),
        judge: |f, w| {
            let burned = w.burned?;
            if burned.before == burned.after && !w.event_emitted {
                return None;
            }
            if burned.before && !burned.after {
                return Some(Verdict::Broken(
                    "burned key-authorization witness reverted to false".to_string(),
                ));
            }
            if !f.is_tx {
                return Some(Verdict::Holds);
            }
            ensure!(
                (!burned.before && burned.after) == w.event_emitted,
                "witness burned {} -> {} disagrees with KeyAuthorizationWitnessBurned (emitted={})",
                burned.before,
                burned.after,
                w.event_emitted
            )
        },
    },
    check! {
        id: CALL,
        doc: "Each committed `AccountKeychain` mutating call is made by the transaction's sender in a transaction its root key signed (or, before T14, an admin access key), satisfies valid key/expiry/signature-type preconditions, and emits its matching events and initial spending limits.",
        covers: [
            "TEMPO-KEY1",
            "TEMPO-KEY2",
            "TEMPO-KEY3",
            "TEMPO-KEY4",
            "TEMPO-KEY5",
            "TEMPO-KEY6",
            "TEMPO-KEY7",
            "TEMPO-KEY8",
            "TEMPO-KEY9",
            "TEMPO-KEY10",
            "TEMPO-KEY17",
            "TEMPO-KEY18",
            "TEMPO-KEY19",
            "TEMPO-KEY20",
        ],
        over: |f: &Flows| f.calls.iter(),
        judge: |f, call| calls::judge(call, f.spec, f.timestamp),
    },
];

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account keychain")
    }
}

impl fmt::Display for KeyFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key[{}, {}]", self.account, self.key_id)
    }
}

impl fmt::Display for LimitFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "limit[{}, {}, {}]",
            self.account, self.key_id, self.token
        )
    }
}

impl fmt::Display for WitnessFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "witness[{}, {}]", self.account, self.witness)
    }
}

impl Checked<TempoHardfork> for Flows {
    const CHECKS: &'static [Check<Self>] = FLOW_CHECKS;
}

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
        Change, TxOutcome,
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

    /// A tx at [`NOW`] by [`KEY`] spending `spends` from a limit of 100 with `before` left.
    fn access_key_tx(before: u64, spends: Vec<AccessKeySpend>) -> AccessKeyTx {
        let mut tx = (*tx(21_000, 21_000)).clone();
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
            registered: None,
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

        // A key the transaction registers is judged by the row it registered, even once its calls
        // revoke it.
        let mut authorized = ok;
        authorized.key.before = AuthorizedKey::default();
        authorized.registered = Some(active());
        authorized.key.after = AuthorizedKey {
            is_revoked: true,
            ..Default::default()
        };
        assert_eq!(fired_on(&authorized), [] as [&str; 0]);
        authorized.registered = Some(AuthorizedKey {
            expiry: NOW,
            ..active()
        });
        assert_eq!(fired_on(&authorized), [EXPIRED]);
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

        // An ended period refills the limit to its max; a spent-down period is stored as MAX.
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
        let mut authorized = access_key_tx(0, vec![spend(100, 0)]);
        authorized.registered = Some(active());
        assert_eq!(fired_on(&authorized), [] as [&str; 0]);

        // The limit holds the last remainder logged once the calls have run.
        let mut unwritten = access_key_tx(100, vec![spend(10, 90)]);
        unwritten.tokens[0].written = Some(vec![U256::from(100)]);
        unwritten.tokens[0].limit.after.remaining = U256::from(100);
        assert_eq!(fired_on(&unwritten), [SPEND_LIMIT]);
        unwritten.tokens[0].written = Some(vec![]);
        assert_eq!(fired_on(&unwritten), [SPEND_LIMIT]);
    }

    fn fee_paying_tx(after: u64) -> AccessKeyTx {
        let mut k = access_key_tx(1_000_000, vec![spend(100_000, 900_000)]);
        k.fee_token = Some(Some(TOKEN));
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

    fn failed_fee_paying_tx(after: u64) -> AccessKeyTx {
        let mut k = fee_paying_tx(after);
        Arc::make_mut(&mut k.tx).outcome = TxOutcome::Revert;
        k.tokens[0].spends.clear();
        k.tokens[0].written = None;
        k
    }

    #[test]
    fn misapplied_fee_refunds_fire() {
        // The 79,000 of the fee left unused is refunded to the key.
        assert_eq!(fired_on(&fee_paying_tx(979_000)), [] as [&str; 0]);
        assert_eq!(fired_on(&fee_paying_tx(900_000)), [FEE_REFUND]);

        // ...capped at the limit's max.
        let mut capped = fee_paying_tx(950_000);
        capped.tokens[0].limit.after.max = 950_000;
        assert_eq!(fired_on(&capped), [] as [&str; 0]);

        // A key revoked by the transaction, or a sponsored fee, gets no refund.
        let mut revoked = fee_paying_tx(900_000);
        revoked.key.after.is_revoked = true;
        assert_eq!(fired_on(&revoked), [] as [&str; 0]);
        revoked.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&revoked), [FEE_REFUND]);
        let mut sponsored = fee_paying_tx(900_000);
        Arc::make_mut(&mut sponsored.tx).fee_payer = KEY;
        assert_eq!(fired_on(&sponsored), [] as [&str; 0]);
        sponsored.tokens[0].limit.after.remaining = U256::from(979_000);
        assert_eq!(fired_on(&sponsored), [FEE_REFUND]);

        // A fee token that cannot be told is not judged.
        let mut untraced = fee_paying_tx(0);
        untraced.fee_token = None;
        assert_eq!(fired_on(&untraced), [] as [&str; 0]);
    }

    #[test]
    fn misapplied_fee_charges_fire() {
        // A failed transaction is charged the fee and refunded what it did not use.
        assert_eq!(fired_on(&failed_fee_paying_tx(979_000)), [] as [&str; 0]);
        assert_eq!(fired_on(&failed_fee_paying_tx(1_000_000)), [FEE_REFUND]);

        // ...but a failed sponsored transaction leaves the limit as it was.
        let mut sponsored = failed_fee_paying_tx(1_000_000);
        Arc::make_mut(&mut sponsored.tx).fee_payer = KEY;
        assert_eq!(fired_on(&sponsored), [] as [&str; 0]);
        sponsored.tokens[0].limit.after.remaining = U256::from(900_000);
        assert_eq!(fired_on(&sponsored), [FEE_REFUND]);

        // A successful transaction's first write to the limit charges the fee...
        let mut miswritten = fee_paying_tx(979_000);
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

        // A successful transaction whose writes were not recorded is not judged.
        let mut unrecorded = fee_paying_tx(0);
        unrecorded.tokens[0].written = None;
        assert_eq!(fired_on(&unrecorded), [] as [&str; 0]);
    }
}
