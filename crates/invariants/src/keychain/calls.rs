//! Committed mutating calls into the account keychain precompile, paired with their events
//! and resulting storage.

use std::{collections::BTreeSet, fmt};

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
use tempo_precompiles::account_keychain::{SpendingLimitState, StoredSignatureType};

use super::{
    key_around, keychain_events, read_limit_now, registered_by, remaining, signature_type_allowed,
    signing_access_key,
};
use crate::{TempoHardfork, Verdict, model::Reader, storage::Diff};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeychainCall {
    caller: Address,
    tx_sender: Option<Address>,
    /// The access key that signed the call's transaction, `None` when its root key did or the
    /// key's row is unreadable.
    access_key: Option<SigningAccessKey>,
    called: Called,
    events: Vec<IAccountKeychainEvents>,
}

impl KeychainCall {
    pub(super) fn key_pair(&self) -> Option<(Address, Address)> {
        let key_id = match &self.called {
            Called::LegacyAuthorizeKey { key_id }
            | Called::AuthorizeKey { key_id, .. }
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
            Called::LegacyAuthorizeKey { .. } | Called::AuthorizeKey { .. } => "authorizeKey",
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

/// An access key that signed a transaction, and whether its row, as the transaction's own key
/// authorization registers it or else as it stood before the transaction, is an admin key's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SigningAccessKey {
    key_id: Address,
    is_admin: bool,
}

/// An initial spending limit `authorizeKey` set that no later event in the step touched, with the
/// row stored after the step.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InitialLimitCheck {
    token: Address,
    amount: U256,
    period: u64,
    stored_after: SpendingLimitState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Called {
    LegacyAuthorizeKey {
        key_id: Address,
    },
    AuthorizeKey {
        key_id: Address,
        signature_type: SignatureType,
        expiry: u64,
        witness: Option<B256>,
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

pub(super) fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Vec<KeychainCall> {
    let frames: Vec<_> = diff
        .calls_to(ACCOUNT_KEYCHAIN_ADDRESS)
        .filter(|frame| frame.committed)
        .collect();
    if frames.is_empty() {
        return Vec::new();
    }
    let tx = diff.ran.tx();
    let tx_sender = tx.map(|t| t.signer());
    let access_key = tx.and_then(|tx| {
        let key_id = signing_access_key(tx)?;
        let key = match registered_by(tx, key_id) {
            Some(key) => key,
            None => key_around(reader, diff, tx.signer(), key_id)?.before,
        };
        Some(SigningAccessKey {
            key_id,
            is_admin: key.is_admin,
        })
    });
    frames
        .into_iter()
        .filter_map(|frame| keychain_call(reader, diff, tx_sender, access_key, frame))
        .collect()
}

fn keychain_call<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    tx_sender: Option<Address>,
    access_key: Option<SigningAccessKey>,
    frame: &Frame,
) -> Option<KeychainCall> {
    let caller = frame.caller;
    let called = match *frame.input.first_chunk::<4>()? {
        authorizeKey_0Call::SELECTOR => Called::LegacyAuthorizeKey {
            key_id: frame.decode::<authorizeKey_0Call>()?.keyId,
        },
        selector @ (authorizeKey_1Call::SELECTOR | authorizeKey_2Call::SELECTOR) => {
            let (key_id, signature_type, config, witness) =
                if selector == authorizeKey_1Call::SELECTOR {
                    let c: authorizeKey_1Call = frame.decode()?;
                    (c.keyId, c.signatureType, c.config, None)
                } else {
                    let c: authorizeKey_2Call = frame.decode()?;
                    (c.keyId, c.signatureType, c.config, Some(c.witness))
                };
            let (limits, has_duplicate_token) = if config.enforceLimits {
                let touched_later: BTreeSet<Address> = keychain_events(
                    diff.logs[frame.logs.end..]
                        .iter()
                        .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS),
                )
                .filter_map(|event| match event {
                    IAccountKeychainEvents::SpendingLimitUpdated(e)
                        if (e.account, e.publicKey) == (caller, key_id) =>
                    {
                        Some(e.token)
                    }
                    IAccountKeychainEvents::AccessKeySpend(e)
                        if (e.account, e.publicKey) == (caller, key_id) =>
                    {
                        Some(e.token)
                    }
                    _ => None,
                })
                .collect();
                let tokens: BTreeSet<Address> = config.limits.iter().map(|l| l.token).collect();
                let limits = config
                    .limits
                    .iter()
                    .filter(|limit| !touched_later.contains(&limit.token))
                    .filter_map(|limit| {
                        Some(InitialLimitCheck {
                            token: limit.token,
                            amount: limit.amount,
                            period: limit.period,
                            stored_after: read_limit_now(reader, caller, key_id, limit.token)?,
                        })
                    })
                    .collect();
                (limits, tokens.len() != config.limits.len())
            } else {
                (Vec::new(), false)
            };
            Called::AuthorizeKey {
                key_id,
                signature_type,
                expiry: config.expiry,
                witness,
                has_duplicate_token,
                limits,
            }
        }
        authorizeAdminKeyCall::SELECTOR => {
            let c: authorizeAdminKeyCall = frame.decode()?;
            Called::AuthorizeAdminKey {
                key_id: c.keyId,
                signature_type: c.signatureType,
                witness: c.witness,
            }
        }
        revokeKeyCall::SELECTOR => Called::RevokeKey {
            key_id: frame.decode::<revokeKeyCall>()?.keyId,
        },
        updateSpendingLimitCall::SELECTOR => {
            let c: updateSpendingLimitCall = frame.decode()?;
            Called::UpdateSpendingLimit {
                key_id: c.keyId,
                token: c.token,
                new_limit: c.newLimit,
            }
        }
        burnKeyAuthorizationWitnessCall::SELECTOR => Called::BurnWitness {
            witness: frame.decode::<burnKeyAuthorizationWitnessCall>()?.witness,
        },
        setAllowedCallsCall::SELECTOR => {
            let c: setAllowedCallsCall = frame.decode()?;
            Called::SetAllowedCalls {
                key_id: c.keyId,
                empty: c.scopes.is_empty(),
                has_zero_target: c.scopes.iter().any(|s| s.target.is_zero()),
            }
        }
        removeAllowedCallsCall::SELECTOR => {
            let c: removeAllowedCallsCall = frame.decode()?;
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
        access_key,
        called,
        events: keychain_events(
            diff.logs_of(frame)
                .iter()
                .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS),
        )
        .collect(),
    })
}

pub(super) fn judge(call: &KeychainCall, spec: TempoHardfork, timestamp: u64) -> Option<Verdict> {
    if let Some(sender) = call.tx_sender
        && call.caller != sender
    {
        return Some(Verdict::Broken(format!(
            "mutating keychain call committed with caller {} != tx.origin {sender}",
            call.caller
        )));
    }
    // Only admin keys may manage the keychain, and from T14 (TIP-1137) they act as regular keys.
    // The keychain takes an access key named like its account for the account's root key.
    if let Some(access_key) = call.access_key
        && (spec.is_t14() || !access_key.is_admin)
        && call.tx_sender != Some(access_key.key_id)
    {
        return Some(Verdict::Broken(format!(
            "mutating keychain call committed in a transaction signed by access key {} (admin: {})",
            access_key.key_id, access_key.is_admin
        )));
    }

    match &call.called {
        Called::LegacyAuthorizeKey { .. } => {
            Some(Verdict::Broken("legacy authorizeKey committed".to_string()))
        }
        Called::AuthorizeKey {
            key_id,
            signature_type,
            expiry,
            witness,
            has_duplicate_token,
            limits,
        } => {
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
            if !signature_type_allowed(spec, stored_ty) {
                return Some(Verdict::Broken(format!(
                    "authorizeKey committed with inactive signatureType {stored_ty:?} at {spec:?}"
                )));
            }
            if *expiry <= timestamp {
                return Some(Verdict::Broken(format!(
                    "authorizeKey committed with expiry {expiry} <= timestamp {timestamp}"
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
            if *has_duplicate_token {
                return Some(Verdict::Broken(
                    "authorizeKey committed with duplicate token limits".to_string(),
                ));
            }
            for limit in limits {
                let stored = &limit.stored_after;
                let held = remaining(stored.remaining, stored.period);
                if held != limit.amount {
                    return Some(Verdict::Broken(format!(
                        "initial spending limit for {} stored {held}, expected {}",
                        limit.token, limit.amount
                    )));
                }
                let expected_period_end = if limit.period == 0 {
                    0
                } else {
                    timestamp.saturating_add(limit.period)
                };
                if U256::from(stored.max) != limit.amount
                    || stored.period != limit.period
                    || stored.period_end != expected_period_end
                {
                    return Some(Verdict::Broken(format!(
                        "initial limit metadata for {} stored {stored:?}, expected max={} period={} period_end={expected_period_end}",
                        limit.token, limit.amount, limit.period
                    )));
                }
            }
            Some(Verdict::Holds)
        }
        Called::AuthorizeAdminKey {
            key_id,
            signature_type,
            witness,
        } => {
            if spec.is_t14() {
                return Some(Verdict::Broken(format!(
                    "authorizeAdminKey committed at {spec:?}, after TIP-1137 removed it"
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
            if !signature_type_allowed(spec, stored_ty) {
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
            if *empty || *has_zero_target {
                return Some(Verdict::Broken(format!(
                    "setAllowedCalls committed with empty={empty} has_zero_target={has_zero_target}"
                )));
            }
            Some(Verdict::Holds)
        }
        Called::RemoveAllowedCalls { .. } => Some(Verdict::Holds),
    }
}

#[cfg(test)]
mod tests {
    use tempo_contracts::precompiles::IAccountKeychain::{KeyAuthorized, KeyRevoked};
    use tempo_primitives::test_utils::actors;
    use test_case::test_case;

    use super::*;
    use crate::MIN_INV_HARDFORK;

    #[test]
    fn authorize_key_duplicate_token_limits() {
        let caller = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let call = KeychainCall {
            caller,
            tx_sender: Some(caller),
            access_key: None,
            called: Called::AuthorizeKey {
                key_id,
                signature_type: SignatureType::P256,
                expiry: 2_000,
                witness: None,
                has_duplicate_token: true,
                limits: vec![],
            },
            events: vec![IAccountKeychainEvents::KeyAuthorized(KeyAuthorized {
                account: caller,
                publicKey: key_id,
                signatureType: StoredSignatureType::P256 as u8,
                expiry: 2_000,
            })],
        };

        assert_eq!(
            judge(&call, MIN_INV_HARDFORK, 1_000),
            Some(Verdict::Broken(
                "authorizeKey committed with duplicate token limits".to_string()
            ))
        );
    }

    #[test_case(MIN_INV_HARDFORK, false, true ; "regular key")]
    #[test_case(MIN_INV_HARDFORK, true, false ; "admin key before t14")]
    #[test_case(TempoHardfork::T14, true, true ; "admin key from t14")]
    fn access_key_signed_management(spec: TempoHardfork, is_admin: bool, broken: bool) {
        let [caller, key_id] = actors();
        let revoke = |access_key| KeychainCall {
            caller,
            tx_sender: Some(caller),
            access_key,
            called: Called::RevokeKey { key_id },
            events: vec![IAccountKeychainEvents::KeyRevoked(KeyRevoked {
                account: caller,
                publicKey: key_id,
            })],
        };

        let verdict = judge(
            &revoke(Some(SigningAccessKey { key_id, is_admin })),
            spec,
            1_000,
        );
        let expected = if broken {
            Verdict::Broken(format!(
                "mutating keychain call committed in a transaction signed by access key {key_id} (admin: {is_admin})"
            ))
        } else {
            Verdict::Holds
        };
        assert_eq!(verdict, Some(expected));
        assert_eq!(judge(&revoke(None), spec, 1_000), Some(Verdict::Holds));
        let named_like_account = SigningAccessKey {
            key_id: caller,
            is_admin: false,
        };
        assert_eq!(
            judge(&revoke(Some(named_like_account)), spec, 1_000),
            Some(Verdict::Holds)
        );
    }
}
