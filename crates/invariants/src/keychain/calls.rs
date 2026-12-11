//! Committed mutating calls into the account keychain precompile, paired with their events
//! and resulting storage.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use invariants_core::Frame;
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{
        IAccountKeychainEvents, SignatureType, authorizeAdminKeyCall, authorizeKey_0Call,
        authorizeKey_1Call, authorizeKey_2Call, burnKeyAuthorizationWitnessCall,
        removeAllowedCallsCall, revokeKeyCall, setAllowedCallsCall, updateSpendingLimitCall,
    },
};
use tempo_precompiles::account_keychain::{
    AccountKeychain, SpendingLimitState, StoredSignatureType,
};

use super::{effective_stored_remaining, keychain_events, read_limit_now, signature_type_allowed};
use crate::{TempoHardfork, Verdict, model::Reader, storage::Diff};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeychainCall {
    caller: Address,
    tx_sender: Option<Address>,
    spec: TempoHardfork,
    timestamp: u64,
    called: Called,
    events: Vec<IAccountKeychainEvents>,
}

impl KeychainCall {
    pub(super) fn key_pair(&self) -> Option<(Address, Address)> {
        let key_id = match &self.called {
            Called::AuthorizeKey { key_id, .. }
            | Called::AuthorizeAdminKey { key_id, .. }
            | Called::RevokeKey { key_id }
            | Called::UpdateSpendingLimit { key_id, .. }
            | Called::SetAllowedCalls { key_id, .. }
            | Called::RemoveAllowedCalls { key_id, .. } => *key_id,
            Called::BurnWitness { .. } => return None,
        };
        Some((self.caller, key_id))
    }
}

impl fmt::Display for KeychainCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let function = match self.called {
            Called::AuthorizeKey { .. } => "authorizeKey",
            Called::AuthorizeAdminKey { .. } => "authorizeAdminKey",
            Called::RevokeKey { .. } => "revokeKey",
            Called::UpdateSpendingLimit { .. } => "updateSpendingLimit",
            Called::BurnWitness { .. } => "burnKeyAuthorizationWitness",
            Called::SetAllowedCalls { .. } => "setAllowedCalls",
            Called::RemoveAllowedCalls { .. } => "removeAllowedCalls",
        };
        write!(f, "{} called {function}", self.caller)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InitialLimitCheck {
    token: Address,
    amount: U256,
    period: u64,
    stored_after: Option<SpendingLimitState>,
    mutated_later: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Called {
    AuthorizeKey {
        key_id: Address,
        signature_type: SignatureType,
        expiry: u64,
        enforce_limits: bool,
        witness: Option<B256>,
        legacy: bool,
        has_duplicate_token: bool,
        limits: Vec<InitialLimitCheck>,
    },
    AuthorizeAdminKey {
        key_id: Address,
        signature_type: SignatureType,
        witness: B256,
    },
    RevokeKey {
        key_id: Address,
    },
    UpdateSpendingLimit {
        key_id: Address,
        token: Address,
        new_limit: U256,
    },
    BurnWitness {
        witness: B256,
    },
    SetAllowedCalls {
        key_id: Address,
        empty: bool,
        has_zero_target: bool,
    },
    RemoveAllowedCalls {
        key_id: Address,
        target: Address,
    },
}

pub(super) fn is_keychain_call(frame: &Frame) -> bool {
    matches!(
        frame.input.first_chunk::<4>().copied(),
        Some(
            authorizeKey_0Call::SELECTOR
                | authorizeKey_1Call::SELECTOR
                | authorizeKey_2Call::SELECTOR
                | authorizeAdminKeyCall::SELECTOR
                | revokeKeyCall::SELECTOR
                | updateSpendingLimitCall::SELECTOR
                | burnKeyAuthorizationWitnessCall::SELECTOR
                | setAllowedCallsCall::SELECTOR
                | removeAllowedCallsCall::SELECTOR
        )
    )
}

pub(super) fn read<R: Reader>(reader: &mut R, diff: &Diff, timestamp: u64) -> Vec<KeychainCall> {
    if diff.calls.is_none() {
        return Vec::new();
    }
    let kc = AccountKeychain::new();
    let spec = reader.spec();
    let tx_sender = diff.ran.tx().map(|t| t.sender);

    diff.calls_to(ACCOUNT_KEYCHAIN_ADDRESS)
        .filter(|frame| frame.committed)
        .filter_map(|frame| keychain_call(reader, diff, &kc, spec, timestamp, tx_sender, frame))
        .collect()
}

fn keychain_call<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    kc: &AccountKeychain,
    spec: TempoHardfork,
    timestamp: u64,
    tx_sender: Option<Address>,
    frame: &Frame,
) -> Option<KeychainCall> {
    let selector = *frame.input.first_chunk::<4>()?;
    let caller = frame.caller;
    let events: Vec<IAccountKeychainEvents> = keychain_events(
        diff.logs[frame.logs.clone()]
            .iter()
            .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS),
    )
    .collect();

    let later_logs = &diff.logs[frame.logs.end..];
    let later_events: Vec<IAccountKeychainEvents> = keychain_events(
        later_logs
            .iter()
            .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS),
    )
    .collect();

    let called = match selector {
        authorizeKey_0Call::SELECTOR => {
            let c = authorizeKey_0Call::abi_decode(&frame.input).ok()?;
            let (limits, has_duplicate_token) = build_initial_limits(
                reader,
                kc,
                caller,
                c.keyId,
                c.enforceLimits,
                c.limits.into_iter().map(|l| (l.token, l.amount, 0)),
                &later_events,
            );
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.expiry,
                enforce_limits: c.enforceLimits,
                witness: None,
                legacy: true,
                has_duplicate_token,
                limits,
            }
        }
        authorizeKey_1Call::SELECTOR => {
            let c = authorizeKey_1Call::abi_decode(&frame.input).ok()?;
            let (limits, has_duplicate_token) = build_initial_limits(
                reader,
                kc,
                caller,
                c.keyId,
                c.config.enforceLimits,
                c.config
                    .limits
                    .iter()
                    .map(|l| (l.token, l.amount, l.period)),
                &later_events,
            );
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.config.expiry,
                enforce_limits: c.config.enforceLimits,
                witness: None,
                legacy: false,
                has_duplicate_token,
                limits,
            }
        }
        authorizeKey_2Call::SELECTOR => {
            let c = authorizeKey_2Call::abi_decode(&frame.input).ok()?;
            let (limits, has_duplicate_token) = build_initial_limits(
                reader,
                kc,
                caller,
                c.keyId,
                c.config.enforceLimits,
                c.config
                    .limits
                    .iter()
                    .map(|l| (l.token, l.amount, l.period)),
                &later_events,
            );
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.config.expiry,
                enforce_limits: c.config.enforceLimits,
                witness: Some(c.witness),
                legacy: false,
                has_duplicate_token,
                limits,
            }
        }
        authorizeAdminKeyCall::SELECTOR => {
            let c = authorizeAdminKeyCall::abi_decode(&frame.input).ok()?;
            Called::AuthorizeAdminKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                witness: c.witness,
            }
        }
        revokeKeyCall::SELECTOR => {
            let c = revokeKeyCall::abi_decode(&frame.input).ok()?;
            Called::RevokeKey { key_id: c.keyId }
        }
        updateSpendingLimitCall::SELECTOR => {
            let c = updateSpendingLimitCall::abi_decode(&frame.input).ok()?;
            Called::UpdateSpendingLimit {
                key_id: c.keyId,
                token: c.token,
                new_limit: c.newLimit,
            }
        }
        burnKeyAuthorizationWitnessCall::SELECTOR => {
            let c = burnKeyAuthorizationWitnessCall::abi_decode(&frame.input).ok()?;
            Called::BurnWitness { witness: c.witness }
        }
        setAllowedCallsCall::SELECTOR => {
            let c = setAllowedCallsCall::abi_decode(&frame.input).ok()?;
            Called::SetAllowedCalls {
                key_id: c.keyId,
                empty: c.scopes.is_empty(),
                has_zero_target: c.scopes.iter().any(|s| s.target.is_zero()),
            }
        }
        removeAllowedCallsCall::SELECTOR => {
            let c = removeAllowedCallsCall::abi_decode(&frame.input).ok()?;
            Called::RemoveAllowedCalls {
                key_id: c.keyId,
                target: c.target,
            }
        }
        _ => return None,
    };

    Some(KeychainCall {
        caller,
        tx_sender,
        spec,
        timestamp,
        called,
        events,
    })
}

/// Deduplicates initial token limits keeping the last entry per token (matching pre-T3 sequential
/// overwrites) and reports whether any token appeared more than once.
fn dedupe_initial_limits(
    limits: impl IntoIterator<Item = (Address, U256, u64)>,
) -> (BTreeMap<Address, (U256, u64)>, bool) {
    let mut by_token = BTreeMap::new();
    let mut has_duplicate_token = false;
    for (token, amount, period) in limits {
        if by_token.insert(token, (amount, period)).is_some() {
            has_duplicate_token = true;
        }
    }
    (by_token, has_duplicate_token)
}

fn build_initial_limits<R: Reader>(
    reader: &mut R,
    kc: &AccountKeychain,
    caller: Address,
    key_id: Address,
    enforce_limits: bool,
    limits: impl IntoIterator<Item = (Address, U256, u64)>,
    later_events: &[IAccountKeychainEvents],
) -> (Vec<InitialLimitCheck>, bool) {
    if !enforce_limits {
        return (Vec::new(), false);
    }
    let (by_token, has_duplicate_token) = dedupe_initial_limits(limits);
    let checks = by_token
        .into_iter()
        .map(|(token, (amount, period))| {
            let mutated_later = later_events.iter().any(|ev| match ev {
                IAccountKeychainEvents::SpendingLimitUpdated(e) => {
                    e.account == caller && e.publicKey == key_id && e.token == token
                }
                IAccountKeychainEvents::AccessKeySpend(e) => {
                    e.account == caller && e.publicKey == key_id && e.token == token
                }
                IAccountKeychainEvents::KeyAuthorized(e) => {
                    e.account == caller && e.publicKey == key_id
                }
                _ => false,
            });
            InitialLimitCheck {
                token,
                amount,
                period,
                stored_after: read_limit_now(reader, kc, caller, key_id, token),
                mutated_later,
            }
        })
        .collect();
    (checks, has_duplicate_token)
}

pub(super) fn judge(call: &KeychainCall) -> Option<Verdict> {
    if call.spec.is_t2()
        && let Some(sender) = call.tx_sender
        && call.caller != sender
    {
        return Some(Verdict::Broken(format!(
            "T2+ mutating keychain call committed with caller {} != tx.origin {sender}",
            call.caller
        )));
    }

    match &call.called {
        Called::AuthorizeKey {
            key_id,
            signature_type,
            expiry,
            enforce_limits,
            witness,
            legacy,
            has_duplicate_token,
            limits,
        } => {
            if *legacy && call.spec.is_t3() {
                return Some(Verdict::Broken(
                    "legacy authorizeKey committed on T3+".to_string(),
                ));
            }
            if !*legacy && !call.spec.is_t3() {
                return Some(Verdict::Broken(
                    "T3+ authorizeKey committed before T3".to_string(),
                ));
            }
            if witness.is_some() && !call.spec.is_t5() {
                return Some(Verdict::Broken(
                    "authorizeKey with witness committed before T5".to_string(),
                ));
            }
            if key_id.is_zero() {
                return Some(Verdict::Broken(
                    "authorizeKey committed with zero keyId".to_string(),
                ));
            }
            let Ok(stored_ty) = StoredSignatureType::try_from(*signature_type) else {
                return Some(Verdict::Broken(format!(
                    "authorizeKey committed with invalid signatureType {signature_type:?}"
                )));
            };
            if !signature_type_allowed(call.spec, stored_ty) {
                return Some(Verdict::Broken(format!(
                    "authorizeKey committed with inactive signatureType {stored_ty:?} at {:?}",
                    call.spec
                )));
            }
            if call.spec.is_t0() && *expiry <= call.timestamp {
                return Some(Verdict::Broken(format!(
                    "authorizeKey committed with expiry {expiry} <= timestamp {}",
                    call.timestamp
                )));
            }
            let expected_ok = match (witness, call.events.as_slice()) {
                (None, [IAccountKeychainEvents::KeyAuthorized(e)]) => {
                    e.account == call.caller
                        && e.publicKey == *key_id
                        && e.signatureType == stored_ty as u8
                        && e.expiry == *expiry
                }
                (
                    Some(w),
                    [
                        IAccountKeychainEvents::KeyAuthorizationWitness(we),
                        IAccountKeychainEvents::KeyAuthorized(e),
                    ],
                ) => {
                    we.account == call.caller
                        && we.witness == *w
                        && e.account == call.caller
                        && e.publicKey == *key_id
                        && e.signatureType == stored_ty as u8
                        && e.expiry == *expiry
                }
                _ => false,
            };
            if !expected_ok {
                return Some(Verdict::Broken(format!(
                    "authorizeKey emitted unexpected events: {:?}",
                    call.events
                )));
            }
            if *enforce_limits {
                if call.spec.is_t3() && *has_duplicate_token {
                    return Some(Verdict::Broken(
                        "T3+ authorizeKey committed with duplicate token limits".to_string(),
                    ));
                }
                for lim in limits {
                    if lim.mutated_later {
                        continue;
                    }
                    let Some(after) = &lim.stored_after else {
                        continue;
                    };
                    let eff = effective_stored_remaining(call.spec, after.remaining, after.period);
                    if eff != lim.amount {
                        return Some(Verdict::Broken(format!(
                            "initial spending limit for {} stored {eff}, expected {}",
                            lim.token, lim.amount
                        )));
                    }
                    if call.spec.is_t3() {
                        let expected_period_end = if lim.period == 0 {
                            0
                        } else {
                            call.timestamp.saturating_add(lim.period)
                        };
                        if U256::from(after.max) != lim.amount
                            || after.period != lim.period
                            || after.period_end != expected_period_end
                        {
                            return Some(Verdict::Broken(format!(
                                "initial T3 limit metadata for {} stored {after:?}, expected max={} period={} period_end={expected_period_end}",
                                lim.token, lim.amount, lim.period
                            )));
                        }
                    }
                }
            }
            Some(Verdict::Holds)
        }
        Called::AuthorizeAdminKey {
            key_id,
            signature_type,
            witness,
        } => {
            if !call.spec.is_t6() || call.spec.is_t14() {
                return Some(Verdict::Broken(format!(
                    "authorizeAdminKey committed outside [T6, T14) at {:?}",
                    call.spec
                )));
            }
            if key_id.is_zero() || *key_id == call.caller {
                return Some(Verdict::Broken(format!(
                    "authorizeAdminKey committed with invalid keyId {key_id}"
                )));
            }
            let Ok(stored_ty) = StoredSignatureType::try_from(*signature_type) else {
                return Some(Verdict::Broken(format!(
                    "authorizeAdminKey committed with invalid signatureType {signature_type:?}"
                )));
            };
            if !signature_type_allowed(call.spec, stored_ty) {
                return Some(Verdict::Broken(format!(
                    "authorizeAdminKey committed with inactive signatureType {stored_ty:?}"
                )));
            }
            let ok = matches!(
                call.events.as_slice(),
                [
                    IAccountKeychainEvents::KeyAuthorizationWitness(we),
                    IAccountKeychainEvents::KeyAuthorized(ke),
                    IAccountKeychainEvents::AdminKeyAuthorized(ae),
                ] if we.account == call.caller
                    && we.witness == *witness
                    && ke.account == call.caller
                    && ke.publicKey == *key_id
                    && ke.signatureType == stored_ty as u8
                    && ke.expiry == u64::MAX
                    && ae.account == call.caller
                    && ae.publicKey == *key_id
            );
            if ok {
                Some(Verdict::Holds)
            } else {
                Some(Verdict::Broken(format!(
                    "authorizeAdminKey emitted unexpected events: {:?}",
                    call.events
                )))
            }
        }
        Called::RevokeKey { key_id } => {
            let ok = matches!(
                call.events.as_slice(),
                [IAccountKeychainEvents::KeyRevoked(e)]
                    if e.account == call.caller && e.publicKey == *key_id
            );
            if ok {
                Some(Verdict::Holds)
            } else {
                Some(Verdict::Broken(format!(
                    "revokeKey emitted unexpected events: {:?}",
                    call.events
                )))
            }
        }
        Called::UpdateSpendingLimit {
            key_id,
            token,
            new_limit,
        } => {
            let ok = matches!(
                call.events.as_slice(),
                [IAccountKeychainEvents::SpendingLimitUpdated(e)]
                    if e.account == call.caller
                        && e.publicKey == *key_id
                        && e.token == *token
                        && e.newLimit == *new_limit
            );
            if ok {
                Some(Verdict::Holds)
            } else {
                Some(Verdict::Broken(format!(
                    "updateSpendingLimit emitted unexpected events: {:?}",
                    call.events
                )))
            }
        }
        Called::BurnWitness { witness } => {
            if !call.spec.is_t5() {
                return Some(Verdict::Broken(
                    "burnKeyAuthorizationWitness committed before T5".to_string(),
                ));
            }
            let ok = matches!(
                call.events.as_slice(),
                [IAccountKeychainEvents::KeyAuthorizationWitnessBurned(e)]
                    if e.account == call.caller && e.witness == *witness
            );
            if ok {
                Some(Verdict::Holds)
            } else {
                Some(Verdict::Broken(format!(
                    "burnKeyAuthorizationWitness emitted unexpected events: {:?}",
                    call.events
                )))
            }
        }
        Called::SetAllowedCalls {
            empty,
            has_zero_target,
            ..
        } => {
            if !call.spec.is_t3() {
                return Some(Verdict::Broken(
                    "setAllowedCalls committed before T3".to_string(),
                ));
            }
            if *empty || *has_zero_target {
                return Some(Verdict::Broken(format!(
                    "setAllowedCalls committed with empty={empty} has_zero_target={has_zero_target}"
                )));
            }
            Some(Verdict::Holds)
        }
        Called::RemoveAllowedCalls { .. } => {
            if !call.spec.is_t3() {
                return Some(Verdict::Broken(
                    "removeAllowedCalls committed before T3".to_string(),
                ));
            }
            Some(Verdict::Holds)
        }
    }
}

#[cfg(test)]
mod tests {
    use tempo_contracts::precompiles::IAccountKeychain::KeyAuthorized;
    use test_case::test_case;

    use super::*;

    #[test_case(TempoHardfork::T2, true, 20, true ; "pre_t3_duplicate_token_last_entry_wins")]
    #[test_case(TempoHardfork::T2, true, 10, false ; "pre_t3_duplicate_token_first_entry_mismatch")]
    #[test_case(TempoHardfork::T3, false, 20, false ; "t3_rejects_duplicate_tokens")]
    fn authorize_key_duplicate_token_limits(
        spec: TempoHardfork,
        legacy: bool,
        stored_remaining: u64,
        expect_holds: bool,
    ) {
        let caller = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let token = Address::repeat_byte(0x33);

        let (by_token, has_duplicate_token) =
            dedupe_initial_limits([(token, U256::from(10), 0), (token, U256::from(20), 0)]);
        assert!(has_duplicate_token);
        assert_eq!(by_token.len(), 1);
        assert_eq!(by_token[&token], (U256::from(20), 0));

        let limits = by_token
            .into_iter()
            .map(|(tok, (amount, period))| InitialLimitCheck {
                token: tok,
                amount,
                period,
                stored_after: Some(SpendingLimitState {
                    remaining: U256::from(stored_remaining),
                    max: u128::from(stored_remaining),
                    period: 0,
                    period_end: 0,
                }),
                mutated_later: false,
            })
            .collect();

        let call = KeychainCall {
            caller,
            tx_sender: Some(caller),
            spec,
            timestamp: 1_000,
            called: Called::AuthorizeKey {
                key_id,
                signature_type: SignatureType::P256,
                expiry: 2_000,
                enforce_limits: true,
                witness: None,
                legacy,
                has_duplicate_token,
                limits,
            },
            events: vec![IAccountKeychainEvents::KeyAuthorized(KeyAuthorized {
                account: caller,
                publicKey: key_id,
                signatureType: StoredSignatureType::P256 as u8,
                expiry: 2_000,
            })],
        };

        assert_eq!(matches!(judge(&call), Some(Verdict::Holds)), expect_holds);
    }
}
