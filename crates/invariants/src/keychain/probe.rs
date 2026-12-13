//! Read-only view probes against the account keychain precompile on the state after a step.

use std::fmt;

use alloy_primitives::Address;
use invariants_core::{Outcome, Probe, Simulate, check, ensure, ensure_eq};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{
        KeyInfo, SignatureType, getAllowedCallsCall, getKeyCall, getRemainingLimitWithPeriodCall,
        getTransactionKeyCall,
    },
};
use tempo_precompiles::account_keychain::{AuthorizedKey, SpendingLimitState};

use super::expected_effective_limit;
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const TX_KEY: &str = "TEMPO-KEYCHAIN-TX-KEY";
pub const GET_KEY: &str = "TEMPO-KEYCHAIN-GET-KEY";
pub const GET_LIMIT: &str = "TEMPO-KEYCHAIN-GET-LIMIT";
pub const ALLOWED_CALLS: &str = "TEMPO-KEYCHAIN-ALLOWED-CALLS";

pub(super) const PROBE_ACCOUNT: Address = Address::repeat_byte(0x5d);
pub(super) const PROBE_MISSING_KEY: Address = Address::repeat_byte(0x5e);

/// Probe inputs: sampled keys and key-token limits along with their stored state.
#[derive(Debug, Clone)]
pub struct At {
    pub(super) timestamp: u64,
    pub(super) zero_key_account: Address,
    pub(super) keys: Vec<TargetKey>,
    pub(super) limits: Vec<TargetLimit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TargetKey {
    pub(super) account: Address,
    pub(super) key_id: Address,
    pub(super) stored: Option<AuthorizedKey>,
    pub(super) is_scoped: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TargetLimit {
    pub(super) account: Address,
    pub(super) key_id: Address,
    pub(super) token: Address,
    pub(super) stored_key: Option<AuthorizedKey>,
    pub(super) stored_limit: Option<SpendingLimitState>,
}

/// Observations from read-only view calls against the account keychain precompile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainProbe {
    timestamp: u64,
    tx_key: Option<Outcome>,
    keys: Vec<ProbedKey>,
    limits: Vec<ProbedLimit>,
    scopes: Vec<ProbedScope>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedKey {
    target: TargetKey,
    view: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedLimit {
    target: TargetLimit,
    view: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedScope {
    target: TargetKey,
    view: Option<Outcome>,
}

impl Probe for KeychainProbe {
    type At<'a> = &'a At;

    fn probe<V: Simulate>(views: &mut V, at: &At) -> Result<Self, ObserveError<V::Error>> {
        let mut batch = Batch::default();
        let h_tx_key = batch.push(None, ACCOUNT_KEYCHAIN_ADDRESS, &getTransactionKeyCall {});

        let mut key_handles = Vec::with_capacity(at.keys.len());
        let mut scope_handles = Vec::new();
        let h_zero = batch.push(
            None,
            ACCOUNT_KEYCHAIN_ADDRESS,
            &getAllowedCallsCall {
                account: at.zero_key_account,
                keyId: Address::ZERO,
            },
        );
        let zero_key = TargetKey {
            account: at.zero_key_account,
            key_id: Address::ZERO,
            stored: None,
            is_scoped: None,
        };
        scope_handles.push((&zero_key, h_zero));
        for target in &at.keys {
            let h_key = batch.push(
                None,
                ACCOUNT_KEYCHAIN_ADDRESS,
                &getKeyCall {
                    account: target.account,
                    keyId: target.key_id,
                },
            );
            key_handles.push((target, h_key));
            if !target.key_id.is_zero() {
                let h_scope = batch.push(
                    None,
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    &getAllowedCallsCall {
                        account: target.account,
                        keyId: target.key_id,
                    },
                );
                scope_handles.push((target, h_scope));
            }
        }

        let limit_handles: Vec<_> = at
            .limits
            .iter()
            .map(|target| {
                let h = batch.push(
                    None,
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    &getRemainingLimitWithPeriodCall {
                        account: target.account,
                        keyId: target.key_id,
                        token: target.token,
                    },
                );
                (target, h)
            })
            .collect();

        let answers = batch.run(views)?;
        let keys = key_handles
            .into_iter()
            .map(|(target, h)| ProbedKey {
                target: target.clone(),
                view: answers.outcome(&h).cloned(),
            })
            .collect();
        let limits = limit_handles
            .into_iter()
            .map(|(target, h)| ProbedLimit {
                target: target.clone(),
                view: answers.outcome(&h).cloned(),
            })
            .collect();
        let scopes = scope_handles
            .into_iter()
            .map(|(target, h)| ProbedScope {
                target: target.clone(),
                view: answers.outcome(&h).cloned(),
            })
            .collect();

        Ok(Self {
            timestamp: at.timestamp,
            tx_key: answers.outcome(&h_tx_key).cloned(),
            keys,
            limits,
            scopes,
        })
    }
}

/// Checks over the account keychain's read-only view responses.
pub const CHECKS: &[Check<KeychainProbe>] = &[
    check! {
        id: TX_KEY,
        doc: "`getTransactionKey()` returns `Address::ZERO` outside an access-key transaction context.",
        covers: ["TEMPO-KEY11"],
        judge: |p: &KeychainProbe| {
            let outcome = p.tx_key.as_ref()?;
            let Some(got) = outcome.returns::<getTransactionKeyCall>() else {
                return Some(Verdict::Broken(format!(
                    "getTransactionKey reverted unexpectedly: {outcome:?}"
                )));
            };
            ensure_eq!(got, Address::ZERO, "getTransactionKey returned non-zero outside tx")
        },
    },
    check! {
        id: GET_KEY,
        doc: "`getKey(account, keyId)` matches stored key metadata for active keys and returns zeroed defaults (preserving `isRevoked`) for missing or revoked keys.",
        covers: [
            "TEMPO-KEY1",
            "TEMPO-KEY3",
            "TEMPO-KEY10",
            "TEMPO-KEY12",
            "TEMPO-KEY13",
            "TEMPO-KEY15",
            "TEMPO-KEY16",
        ],
        over: |p: &KeychainProbe| p.keys.iter(),
        judge: |_, k| {
            let (stored, outcome) = (k.target.stored.as_ref()?, k.view.as_ref()?);
            let Some(got) = outcome.returns::<getKeyCall>() else {
                return Some(Verdict::Broken(format!(
                    "getKey reverted unexpectedly: {outcome:?}"
                )));
            };
            let expected = if stored.expiry == 0 || stored.is_revoked {
                KeyInfo {
                    signatureType: SignatureType::Secp256k1,
                    keyId: Address::ZERO,
                    expiry: 0,
                    enforceLimits: false,
                    isRevoked: stored.is_revoked,
                }
            } else {
                KeyInfo {
                    signatureType: stored.signature_type.into(),
                    keyId: k.target.key_id,
                    expiry: stored.expiry,
                    enforceLimits: stored.enforce_limits,
                    isRevoked: false,
                }
            };
            ensure!(
                got.signatureType == expected.signatureType
                    && got.keyId == expected.keyId
                    && got.expiry == expected.expiry
                    && got.enforceLimits == expected.enforceLimits
                    && got.isRevoked == expected.isRevoked,
                "getKey returned {got:?}, expected {expected:?}"
            )
        },
    },
    check! {
        id: GET_LIMIT,
        doc: "`getRemainingLimitWithPeriod` agrees with stored spending-limit state, returning zero for missing, revoked, or expired/zero keys and rolling over expired periods.",
        covers: ["TEMPO-KEY2", "TEMPO-KEY5", "TEMPO-KEY10", "TEMPO-KEY14"],
        over: |p: &KeychainProbe| p.limits.iter(),
        judge: |p, l| {
            let (stored_key, stored_limit, outcome) = (
                l.target.stored_key.as_ref()?,
                l.target.stored_limit.as_ref()?,
                l.view.as_ref()?,
            );
            let (exp_rem, exp_end) =
                expected_effective_limit(l.target.key_id, stored_key, stored_limit, p.timestamp);
            let Some(got) = outcome.returns::<getRemainingLimitWithPeriodCall>() else {
                return Some(Verdict::Broken(format!(
                    "getRemainingLimitWithPeriod reverted unexpectedly: {outcome:?}"
                )));
            };
            ensure!(
                got.remaining == exp_rem && got.periodEnd == exp_end,
                "getRemainingLimitWithPeriod returned ({}, {}), expected ({exp_rem}, {exp_end})",
                got.remaining,
                got.periodEnd
            )
        },
    },
    check! {
        id: ALLOWED_CALLS,
        doc: "`getAllowedCalls(account, keyId)` returns unrestricted for `keyId == 0`, scoped deny-all for missing, revoked, or expired keys, and matches stored `is_scoped` for active keys.",
        over: |p: &KeychainProbe| p.scopes.iter(),
        judge: |p, s| {
            let outcome = s.view.as_ref()?;
            let Some(got) = outcome.returns::<getAllowedCallsCall>() else {
                return Some(Verdict::Broken(format!(
                    "getAllowedCalls reverted unexpectedly: {outcome:?}"
                )));
            };
            if s.target.key_id.is_zero() {
                return ensure!(
                    !got.isScoped && got.scopes.is_empty(),
                    "getAllowedCalls(keyId=0) returned {got:?}, expected unrestricted empty"
                );
            }
            let stored_key = s.target.stored.as_ref()?;
            if stored_key.expiry == 0 || stored_key.is_revoked || p.timestamp >= stored_key.expiry {
                return ensure!(
                    got.isScoped && got.scopes.is_empty(),
                    "getAllowedCalls for missing/revoked/expired key returned {got:?}, expected scoped empty"
                );
            }
            let is_scoped = s.target.is_scoped?;
            if !is_scoped {
                return ensure!(
                    !got.isScoped && got.scopes.is_empty(),
                    "getAllowedCalls for unscoped active key returned {got:?}, expected unrestricted empty"
                );
            }
            ensure!(
                got.isScoped,
                "getAllowedCalls for scoped active key returned isScoped=false"
            )
        },
    },
];

impl fmt::Display for KeychainProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account keychain")
    }
}

impl fmt::Display for ProbedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key[{}, {}]", self.target.account, self.target.key_id)
    }
}

impl fmt::Display for ProbedLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "limit[{}, {}, {}]",
            self.target.account, self.target.key_id, self.target.token
        )
    }
}

impl fmt::Display for ProbedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scope[{}, {}]", self.target.account, self.target.key_id)
    }
}

impl Checked<TempoHardfork> for KeychainProbe {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
