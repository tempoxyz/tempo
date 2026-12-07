//! Account keychain checks: access-key spend enforcement, key lifecycle, events, spending
//! limits, witness burning, and committed call invariants.

use std::fmt;

use alloy_primitives::U256;
use invariants_core::{check, ensure};
use tempo_precompiles::account_keychain::StoredSignatureType;

use super::{
    Flows, KeyFlow, LimitFlow, Spend, StoredKey, WitnessFlow, calls, effective_stored_remaining,
    signature_type_allowed,
};
use crate::{Check, Checked, TempoHardfork, Verdict};

pub const REVOKED: &str = "TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS";
pub const EXPIRED: &str = "TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS";
pub const SPEND_LIMIT: &str = "TEMPO-KEYCHAIN-SPEND-LIMIT";
pub const KEY_LIFECYCLE: &str = "TEMPO-KEYCHAIN-KEY-LIFECYCLE";
pub const KEY_EVENTS: &str = "TEMPO-KEYCHAIN-KEY-EVENTS";
pub const LIMITS: &str = "TEMPO-KEYCHAIN-LIMITS";
pub const WITNESS: &str = "TEMPO-KEYCHAIN-WITNESS";
pub const CALL: &str = "TEMPO-KEYCHAIN-CALL";

/// Every check over a [`Spend`] subject.
pub const CHECKS: &[Check<Spend>] = &[
    check! {
        id: REVOKED,
        doc: "A revoked access key never spends.",
        judge: |s: &Spend| ensure!(!s.key.info.isRevoked, "the key was revoked at the parent state"),
    },
    check! {
        id: EXPIRED,
        doc: "An access key never spends at or past its expiry.",
        judge: |s: &Spend| {
            let info = &s.key.info;
            if info.keyId.is_zero() || info.isRevoked {
                return None;
            }
            ensure!(
                s.timestamp < info.expiry,
                "timestamp {} >= expiry {}",
                s.timestamp,
                info.expiry
            )
        },
    },
    check! {
        id: SPEND_LIMIT,
        doc: "An access key with enforced limits never spends more than its remaining limit.",
        judge: |s: &Spend| {
            let info = &s.key.info;
            let limit = &s.key.limit;
            let refilled = limit.periodEnd != 0 && s.timestamp >= limit.periodEnd;
            if info.keyId.is_zero() || !info.enforceLimits || s.limit_updated || refilled {
                return None;
            }
            ensure!(
                s.amount <= limit.remaining,
                "spent {} against remaining limit {}",
                s.amount,
                limit.remaining
            )
        },
    },
];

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
                if f.spec.is_t0() && after.expiry <= f.timestamp {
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
            // Before T0, authorizeKey accepts expiry == 0 and treats stored expiry == 0 as absent,
            // so the same key can be authorized again in one step while prior authorizations set expiry == 0.
            let repeated_zero_expiry_ok = !f.spec.is_t0()
                && k.authorized[..k.authorized.len().saturating_sub(1)]
                    .iter()
                    .all(|a| a.expiry == 0);
            if k.authorized.len() > 1 && !repeated_zero_expiry_ok {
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
        doc: "Every `SpendingLimitUpdated` event targets an active non-revoked key, leaves `enforce_limits` enabled, and matches the stored spending limit (with `max` capped to `u128::MAX` on T3+ and periodic remaining bounded by `max`).",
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
            if f.spec.is_t3() && after.period != 0 {
                let eff = effective_stored_remaining(f.spec, after.remaining, after.period);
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
                if f.spec.is_t3() {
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
                }
                let spent_after_update = l
                    .last_spend_order
                    .is_some_and(|spend_order| spend_order > last_update_order);
                if !spent_after_update && l.spends == 0 {
                    let eff = effective_stored_remaining(f.spec, after.remaining, after.period);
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
        since: TempoHardfork::T5,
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
        doc: "Each committed `AccountKeychain` mutating call satisfies T2+ caller-origin rules, valid key/expiry/signature-type preconditions, and emits its matching events and initial spending limits.",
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
        ],
        over: |f: &Flows| f.calls.iter(),
        judge: |_, call| calls::judge(call),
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

impl Checked<TempoHardfork> for Spend {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

impl Checked<TempoHardfork> for Flows {
    const CHECKS: &'static [Check<Self>] = FLOW_CHECKS;
}
