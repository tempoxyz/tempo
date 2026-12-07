//! Committed mutating calls into the account keychain precompile, paired with their events
//! and resulting storage.

use std::fmt;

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
            let limits = if c.enforceLimits {
                c.limits
                    .into_iter()
                    .map(|l| {
                        let mutated_later = later_events.iter().any(|ev| match ev {
                            IAccountKeychainEvents::SpendingLimitUpdated(e) => {
                                e.account == caller && e.publicKey == c.keyId && e.token == l.token
                            }
                            IAccountKeychainEvents::AccessKeySpend(e) => {
                                e.account == caller && e.publicKey == c.keyId && e.token == l.token
                            }
                            _ => false,
                        });
                        InitialLimitCheck {
                            token: l.token,
                            amount: l.amount,
                            period: 0,
                            stored_after: read_limit_now(reader, kc, caller, c.keyId, l.token),
                            mutated_later,
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.expiry,
                enforce_limits: c.enforceLimits,
                witness: None,
                legacy: true,
                limits,
            }
        }
        authorizeKey_1Call::SELECTOR => {
            let c = authorizeKey_1Call::abi_decode(&frame.input).ok()?;
            let limits = build_initial_limits(
                reader,
                kc,
                caller,
                c.keyId,
                c.config.enforceLimits,
                &c.config.limits,
                &later_events,
            );
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.config.expiry,
                enforce_limits: c.config.enforceLimits,
                witness: None,
                legacy: false,
                limits,
            }
        }
        authorizeKey_2Call::SELECTOR => {
            let c = authorizeKey_2Call::abi_decode(&frame.input).ok()?;
            let limits = build_initial_limits(
                reader,
                kc,
                caller,
                c.keyId,
                c.config.enforceLimits,
                &c.config.limits,
                &later_events,
            );
            Called::AuthorizeKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                expiry: c.config.expiry,
                enforce_limits: c.config.enforceLimits,
                witness: Some(c.witness),
                legacy: false,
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

fn build_initial_limits<R: Reader>(
    reader: &mut R,
    kc: &AccountKeychain,
    caller: Address,
    key_id: Address,
    enforce_limits: bool,
    limits: &[tempo_contracts::precompiles::IAccountKeychain::TokenLimit],
    later_events: &[IAccountKeychainEvents],
) -> Vec<InitialLimitCheck> {
    if !enforce_limits {
        return Vec::new();
    }
    limits
        .iter()
        .map(|l| {
            let mutated_later = later_events.iter().any(|ev| match ev {
                IAccountKeychainEvents::SpendingLimitUpdated(e) => {
                    e.account == caller && e.publicKey == key_id && e.token == l.token
                }
                IAccountKeychainEvents::AccessKeySpend(e) => {
                    e.account == caller && e.publicKey == key_id && e.token == l.token
                }
                _ => false,
            });
            InitialLimitCheck {
                token: l.token,
                amount: l.amount,
                period: l.period,
                stored_after: read_limit_now(reader, kc, caller, key_id, l.token),
                mutated_later,
            }
        })
        .collect()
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
