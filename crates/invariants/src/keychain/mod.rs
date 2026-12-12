//! The account keychain: each access key's spends in a step, judged against the key as the
//! keychain reports it at the state before the step.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolEvent;
use tempo_contracts::precompiles::ACCOUNT_KEYCHAIN_ADDRESS;

use crate::{
    Observe, ObserveError, Views,
    model::{Reader, Scope},
    view_many,
};

pub use tempo_contracts::precompiles::IAccountKeychain::{
    self, AccessKeySpend, KeyInfo, SpendingLimitUpdated, getKeyCall,
    getRemainingLimitWithPeriodCall, getRemainingLimitWithPeriodReturn, isAdminKeyCall,
};

mod checks;

pub use checks::{CHECKS, EXPIRED, REVOKED, SPEND_LIMIT, VIEW};

/// Checks the spends a transaction's access keys made, as the keychain's `AccessKeySpend` events
/// report them: the keychain emits one only for a key whose limits it enforces.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if scope.diff.and_then(|diff| diff.ran.tx()).is_none() {
        return;
    }
    let mut spent: Vec<Spent> = scope
        .logs()
        .iter()
        .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS)
        .filter_map(|log| AccessKeySpend::decode_log_data(&log.data).ok())
        .map(|event| Spent {
            account: event.account,
            key: event.publicKey,
            token: event.token,
        })
        .collect();
    if spent.is_empty() {
        return;
    }
    spent.sort_unstable();
    spent.dedup();
    let at = At {
        keychain: ACCOUNT_KEYCHAIN_ADDRESS,
        timestamp: scope.timestamp.saturating_to(),
        spent: &spent,
    };
    reader.check::<Keys>(at, ACCOUNT_KEYCHAIN_ADDRESS, VIEW);
}

/// An access key of an account, and a token it spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spent {
    pub account: Address,
    pub key: Address,
    pub token: Address,
}

/// An access key and its remaining limit for one token, as the keychain reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub info: KeyInfo,
    pub limit: getRemainingLimitWithPeriodReturn,
}

/// The keys that spent in a step and their limits for the tokens they spent, as the keychain
/// reports them; unanswered reads are left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub keychain: Address,
    /// The block's timestamp, which the keychain judges expiry and limit periods by.
    pub timestamp: u64,
    pub of: BTreeMap<Spent, Key>,
}

/// The keychain, the block's timestamp and the keys to read.
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    pub keychain: Address,
    pub timestamp: u64,
    pub spent: &'a [Spent],
}

impl Observe for Keys {
    type At<'a> = At<'a>;

    /// Reads each key and its remaining limit for the token, leaving out unanswered ones.
    fn observe<V: Views>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At {
            keychain,
            timestamp,
            spent,
        } = at;
        let keys: Vec<_> = spent
            .iter()
            .map(|s| {
                (
                    keychain,
                    getKeyCall {
                        account: s.account,
                        keyId: s.key,
                    },
                )
            })
            .collect();
        let limits: Vec<_> = spent
            .iter()
            .map(|s| {
                (
                    keychain,
                    getRemainingLimitWithPeriodCall {
                        account: s.account,
                        keyId: s.key,
                        token: s.token,
                    },
                )
            })
            .collect();
        let of = spent
            .iter()
            .zip(view_many(views, &keys)?)
            .zip(view_many(views, &limits)?)
            .filter_map(|((&spent, info), limit)| {
                Some((
                    spent,
                    Key {
                        info: info?,
                        limit: limit?,
                    },
                ))
            })
            .collect();
        Ok(Self {
            keychain,
            timestamp,
            of,
        })
    }
}

/// What a key spent of a token in a step (`amount`, the sum of its `AccessKeySpend` events),
/// judged against `key` as the state before the step held it. A key that state does not know
/// may have been authorized in the same step, so it is not judged. `getKey` zeroes a revoked
/// key's id, so revocation is judged first. The limit is not judged when the key has none, when a
/// new period began by `timestamp` (the limit refills), or when the step also updated this key's
/// limit for the token (`limit_updated`).
pub struct Spend {
    pub spent: Spent,
    pub key: Key,
    pub timestamp: u64,
    pub limit_updated: bool,
    pub amount: U256,
}

impl fmt::Display for Spend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "spend of {} {} by {}'s key {}",
            self.amount, self.spent.token, self.spent.account, self.spent.key
        )
    }
}
