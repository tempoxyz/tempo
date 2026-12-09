//! The key authorization a committed transaction carried: who signed it, the chain it is bound
//! to, and the key and limits it registered in the keychain.

use std::{fmt, sync::Arc};

use alloy_primitives::{Address, U256};
use invariants_core::{check, ensure};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{AccessKeySpend, KeyRevoked, SignatureType, SpendingLimitUpdated},
};
use tempo_precompiles::account_keychain::{AuthorizedKey, SpendingLimitState, StoredSignatureType};
use tempo_primitives::transaction::{SignedKeyAuthorization, TokenLimit};

use super::{key_around, limit_around};
use crate::{Change, Check, Tx, Verdict, model::Reader, storage::Diff};

pub const KEY_AUTHORIZATION_SIGNER: &str = "TEMPO-KEYCHAIN-KEY-AUTHORIZATION-SIGNER";
pub const KEY_AUTHORIZATION_CHAIN: &str = "TEMPO-KEYCHAIN-KEY-AUTHORIZATION-CHAIN";
pub const KEY_AUTHORIZATION_RECORDED: &str = "TEMPO-KEYCHAIN-KEY-AUTHORIZATION-RECORDED";
pub const KEY_AUTHORIZATION_LIMITS: &str = "TEMPO-KEYCHAIN-KEY-AUTHORIZATION-LIMITS";

/// A committed transaction carrying a key authorization for its sender.
#[derive(Debug, Clone)]
pub struct KeyAuthorizationTx {
    pub tx: Arc<Tx>,
    pub authorization: SignedKeyAuthorization,
    /// The account that signed the authorization, or `None` if its signature recovers none.
    pub signer: Option<Address>,
    /// The access key that signed the transaction and its row before it, if one did.
    pub access_key: Option<(Address, AuthorizedKey)>,
    /// The authorized key's row before and after the transaction.
    pub key: Change<AuthorizedKey>,
    /// The authorized key's limit in each token the authorization limits.
    pub limits: Vec<AuthorizedLimit>,
    /// Whether the transaction's calls also revoked the key or set one of its limits.
    pub rewritten: bool,
}

/// The limit a key authorization set in one token.
#[derive(Debug, Clone)]
pub struct AuthorizedLimit {
    /// The authorization's last limit in the token.
    pub limit: TokenLimit,
    /// The key's limit in the token before and after the transaction.
    pub state: Change<SpendingLimitState>,
    /// Whether the key spent from the limit in the transaction.
    pub spent: bool,
}

impl KeyAuthorizationTx {
    /// Reads the keychain rows `authorization` registers for `tx`'s sender around the step,
    /// with `access_key` the access key that signed `tx`, if one did. `None` if a row is
    /// unreadable.
    pub(super) fn new<R: Reader>(
        reader: &mut R,
        diff: &Diff,
        tx: &Arc<Tx>,
        authorization: &SignedKeyAuthorization,
        access_key: Option<Address>,
    ) -> Option<Self> {
        let account = tx.signer();
        let key_id = authorization.key_id;
        let names_key = |log_account: Address, public_key: Address| {
            log_account == account && public_key == key_id
        };
        let rewritten = diff
            .events::<KeyRevoked>(ACCOUNT_KEYCHAIN_ADDRESS)
            .iter()
            .any(|revoked| names_key(revoked.account, revoked.publicKey))
            || diff
                .events::<SpendingLimitUpdated>(ACCOUNT_KEYCHAIN_ADDRESS)
                .iter()
                .any(|updated| names_key(updated.account, updated.publicKey));
        let spends: Vec<_> = diff
            .events::<AccessKeySpend>(ACCOUNT_KEYCHAIN_ADDRESS)
            .into_iter()
            .filter(|spend| names_key(spend.account, spend.publicKey))
            .map(|spend| spend.token)
            .collect();
        let access_key = match access_key {
            Some(id) => Some((id, key_around(reader, diff, account, id)?.before)),
            None => None,
        };
        let mut limits: Vec<AuthorizedLimit> = Vec::new();
        for limit in authorization.limits.iter().flatten() {
            if let Some(seen) = limits
                .iter_mut()
                .find(|seen| seen.limit.token == limit.token)
            {
                seen.limit = limit.clone();
                continue;
            }
            limits.push(AuthorizedLimit {
                limit: limit.clone(),
                state: limit_around(reader, diff, account, key_id, limit.token)?,
                spent: spends.contains(&limit.token),
            });
        }
        Some(Self {
            tx: Arc::clone(tx),
            authorization: authorization.clone(),
            signer: authorization.authorizing_account().ok(),
            access_key,
            key: key_around(reader, diff, account, key_id)?,
            limits,
            rewritten,
        })
    }

    /// Whether the registration ran out of its metered gas, which only T1 and T1A meter, and
    /// rolled back.
    fn rolled_back(&self) -> bool {
        let spec = self.tx.block.spec;
        spec.is_t1() && !spec.is_t1b() && self.key.after == self.key.before
    }

    /// Whether the transaction's rows are judged: not rolled back or rewritten by its calls.
    fn recorded(&self) -> bool {
        !self.rewritten && !self.rolled_back()
    }
}

impl fmt::Display for KeyAuthorizationTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} authorizing key {}",
            self.tx, self.authorization.key_id
        )
    }
}

impl fmt::Display for AuthorizedLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token {}", self.limit.token)
    }
}

pub const CHECKS: &[Check<KeyAuthorizationTx>] = &[
    check! {
        id: KEY_AUTHORIZATION_SIGNER,
        doc: "A committed transaction's key authorization is signed by the transaction's sender, the account it authorizes a key for. From T6 until T14 it may instead be signed by an active admin key of the sender that also signs the transaction with the authorization's signature type, and then names the sender as its account; an authorization that names an account always names the sender.",
        covers: ["K1"],
        judge: |a: &KeyAuthorizationTx| {
            let account = a.tx.signer();
            let Some(signer) = a.signer else {
                return ensure!(false, "the authorization's signature recovers no signer");
            };
            if a.authorization.account.is_some_and(|named| named != account) {
                return ensure!(false, "the authorization names account {:?}", a.authorization.account);
            }
            if signer == account {
                return Some(Verdict::Holds);
            }
            let spec = a.tx.block.spec;
            let signature_type = u8::from(a.authorization.signature().signature_type());
            let by_admin = spec.is_t6()
                && !spec.is_t14()
                && a.authorization.account == Some(account)
                && a.access_key.as_ref().is_some_and(|(id, row)| {
                    *id == signer
                        && row.is_admin
                        && !row.is_revoked
                        && a.tx.block.timestamp < row.expiry
                        && row.signature_type as u8 == signature_type
                });
            ensure!(by_admin, "signed by {signer}, neither the sender nor its signing admin key")
        },
    },
    check! {
        id: KEY_AUTHORIZATION_CHAIN,
        doc: "A committed transaction's key authorization is bound to the block's chain ID. Before T1C an authorization for chain 0 is valid on every chain.",
        covers: ["K3"],
        judge: |a: &KeyAuthorizationTx| {
            let chain_id = a.tx.block.chain_id;
            ensure!(
                a.authorization.validate_chain_id(chain_id, a.tx.block.spec.is_t1c()).is_ok(),
                "authorization for chain {} committed on chain {chain_id}",
                a.authorization.chain_id
            )
        },
    },
    check! {
        id: KEY_AUTHORIZATION_RECORDED,
        doc: "A committed transaction's key authorization registers exactly the key it describes: a live row with its signature type, admin flag, expiry (none meaning never) and whether it limits spending; from T0 that expiry is after the block's timestamp. Not judged when the transaction's calls revoke the key or set its limits, or when T1 and T1A's metered registration ran out of gas and rolled back.",
        judge: |a: &KeyAuthorizationTx| {
            if !a.recorded() {
                return None;
            }
            let Ok(signature_type) = StoredSignatureType::try_from(SignatureType::from(a.authorization.key_type)) else {
                return ensure!(false, "a key of type {:?} was registered", a.authorization.key_type);
            };
            let expected = AuthorizedKey {
                signature_type,
                expiry: a.authorization.expiry.map_or(u64::MAX, |expiry| expiry.get()),
                enforce_limits: a.authorization.limits.is_some(),
                is_revoked: false,
                is_admin: a.authorization.is_admin(),
            };
            if a.key.after != expected {
                return ensure!(false, "registered {:?}, authorized {expected:?}", a.key.after);
            }
            let timestamp = a.tx.block.timestamp;
            ensure!(
                !a.tx.block.spec.is_t0() || timestamp < expected.expiry,
                "registered expiry {} is not after the block's timestamp {timestamp}",
                expected.expiry
            )
        },
    },
    check! {
        id: KEY_AUTHORIZATION_LIMITS,
        doc: "A committed transaction's key authorization sets, in each token it limits, the remaining amount to its last limit for the token, and from T3 the limit's max to it, its period, and the period's end to a period past the block's timestamp (0 for none). The remainder is not judged once the key spends from it in the transaction, nor before T3 when the key signs the transaction, as those spends are not logged. Not judged when the transaction's calls revoke the key or set its limits, or when the registration rolled back.",
        over: |a: &KeyAuthorizationTx| a.limits.iter().filter(|_| a.recorded()),
        judge: |a, l| {
            let (after, limit) = (&l.state.after, &l.limit);
            let is_t3 = a.tx.block.spec.is_t3();
            let signs_itself = a.access_key.as_ref().is_some_and(|(id, _)| *id == a.authorization.key_id);
            if !l.spent && (is_t3 || !signs_itself) && after.remaining != limit.limit {
                return ensure!(false, "remaining {} after authorizing a limit of {}", after.remaining, limit.limit);
            }
            if !is_t3 {
                return Some(Verdict::Holds);
            }
            let period_end = if limit.period == 0 { 0 } else { a.tx.block.timestamp.saturating_add(limit.period) };
            ensure!(
                U256::from(after.max) == limit.limit && after.period == limit.period && after.period_end == period_end,
                "limit set to max {} period {} ending {}, authorized {} per {} ending {period_end}",
                after.max, after.period, after.period_end, limit.limit, limit.period
            )
        },
    },
];

#[cfg(test)]
mod tests {
    use alloy_primitives::{Signature, address};
    use tempo_primitives::transaction::{
        KeyAuthorization, PrimitiveSignature, SignatureType as KeyType,
    };

    use super::*;
    use crate::{TempoHardfork, tests::fired, tx::tests::tx};

    const ACCOUNT: Address = address!("1111111111111111111111111111111111111111");
    const KEY: Address = address!("00000000000000000000000000000000000000c1");
    const ADMIN: Address = address!("00000000000000000000000000000000000000ad");
    const TOKEN: Address = address!("20c0000000000000000000000000000000000000");
    const NOW: u64 = 1_000;

    /// `authorization`, signed by [`ACCOUNT`] and committed at `spec`, with the rows it
    /// registers.
    fn registered(spec: TempoHardfork, authorization: KeyAuthorization) -> KeyAuthorizationTx {
        let mut tx = (*tx(21_000, 21_000)).clone();
        tx.block.spec = spec;
        tx.block.timestamp = NOW;
        tx.block.chain_id = 1;
        let limits = authorization
            .limits
            .iter()
            .flatten()
            .map(|limit| AuthorizedLimit {
                limit: limit.clone(),
                state: Change {
                    before: SpendingLimitState::default(),
                    after: SpendingLimitState {
                        remaining: limit.limit,
                        max: limit.limit.to(),
                        period: limit.period,
                        period_end: if limit.period == 0 {
                            0
                        } else {
                            NOW + limit.period
                        },
                    },
                },
                spent: false,
            })
            .collect();
        let after = AuthorizedKey {
            signature_type: StoredSignatureType::Secp256k1,
            expiry: authorization.expiry.map_or(u64::MAX, |expiry| expiry.get()),
            enforce_limits: authorization.limits.is_some(),
            is_revoked: false,
            is_admin: authorization.is_admin(),
        };
        KeyAuthorizationTx {
            tx: Arc::new(tx),
            authorization: authorization
                .into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature())),
            signer: Some(ACCOUNT),
            access_key: None,
            key: Change {
                before: AuthorizedKey::default(),
                after,
            },
            limits,
            rewritten: false,
        }
    }

    fn limited(chain_id: u64, period: u64) -> KeyAuthorization {
        KeyAuthorization {
            limits: Some(vec![TokenLimit {
                token: TOKEN,
                limit: U256::from(100),
                period,
            }]),
            ..KeyAuthorization::unrestricted(chain_id, KeyType::Secp256k1, KEY)
        }
    }

    fn fired_on(a: &KeyAuthorizationTx) -> Vec<String> {
        fired(CHECKS, a, a.tx.block.spec)
    }

    #[test]
    fn foreign_signers_fire() {
        let ok = registered(TempoHardfork::T7, limited(1, 0));
        assert_eq!(fired_on(&ok), [] as [&str; 0]);

        let mut forged = ok;
        forged.signer = Some(ADMIN);
        assert_eq!(fired_on(&forged), [KEY_AUTHORIZATION_SIGNER]);
        forged.signer = None;
        assert_eq!(fired_on(&forged), [KEY_AUTHORIZATION_SIGNER]);

        let other = registered(TempoHardfork::T7, limited(1, 0).with_account(ADMIN));
        assert_eq!(fired_on(&other), [KEY_AUTHORIZATION_SIGNER]);

        // From T6 until T14, an active admin key signing the transaction may sign it too.
        let admin = AuthorizedKey {
            expiry: u64::MAX,
            is_admin: true,
            ..Default::default()
        };
        let delegated = |spec, row: AuthorizedKey| {
            let mut a = registered(spec, limited(1, 0).with_account(ACCOUNT));
            a.signer = Some(ADMIN);
            a.access_key = Some((ADMIN, row));
            a
        };
        assert_eq!(
            fired_on(&delegated(TempoHardfork::T7, admin.clone())),
            [] as [&str; 0]
        );
        for (spec, row) in [
            (TempoHardfork::T5, admin.clone()),
            (TempoHardfork::T14, admin.clone()),
            (
                TempoHardfork::T7,
                AuthorizedKey {
                    is_admin: false,
                    ..admin
                },
            ),
            (
                TempoHardfork::T7,
                AuthorizedKey {
                    is_revoked: true,
                    ..admin
                },
            ),
            (
                TempoHardfork::T7,
                AuthorizedKey {
                    expiry: NOW,
                    ..admin
                },
            ),
            (
                TempoHardfork::T7,
                AuthorizedKey {
                    signature_type: StoredSignatureType::P256,
                    ..admin
                },
            ),
        ] {
            assert_eq!(
                fired_on(&delegated(spec, row)),
                [KEY_AUTHORIZATION_SIGNER],
                "{spec:?}"
            );
        }
        let mut unnamed = delegated(TempoHardfork::T7, admin);
        unnamed.authorization =
            limited(1, 0).into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        assert_eq!(fired_on(&unnamed), [KEY_AUTHORIZATION_SIGNER]);
    }

    #[test]
    fn foreign_chains_fire() {
        assert_eq!(
            fired_on(&registered(TempoHardfork::T7, limited(2, 0))),
            [KEY_AUTHORIZATION_CHAIN]
        );
        // Chain 0 is a wildcard only before T1C.
        assert_eq!(
            fired_on(&registered(TempoHardfork::T1B, limited(0, 0))),
            [] as [&str; 0]
        );
        assert_eq!(
            fired_on(&registered(TempoHardfork::T1C, limited(0, 0))),
            [KEY_AUTHORIZATION_CHAIN]
        );
    }

    #[test]
    fn rows_other_than_the_authorized_one_fire() {
        let ok = registered(TempoHardfork::T7, limited(1, 0));
        let edited = |edit: fn(&mut AuthorizedKey)| {
            let mut a = ok.clone();
            edit(&mut a.key.after);
            fired_on(&a)
        };
        assert_eq!(
            edited(|row| row.expiry = NOW + 1),
            [KEY_AUTHORIZATION_RECORDED]
        );
        assert_eq!(
            edited(|row| row.enforce_limits = false),
            [KEY_AUTHORIZATION_RECORDED]
        );
        assert_eq!(
            edited(|row| row.is_admin = true),
            [KEY_AUTHORIZATION_RECORDED]
        );
        assert_eq!(
            edited(|row| row.signature_type = StoredSignatureType::P256),
            [KEY_AUTHORIZATION_RECORDED]
        );
        assert_eq!(
            edited(|row| *row = AuthorizedKey::default()),
            [KEY_AUTHORIZATION_RECORDED]
        );

        // From T0 the registered expiry must be after the block's timestamp.
        let expired = KeyAuthorization {
            expiry: NOW.try_into().ok(),
            ..limited(1, 0)
        };
        assert_eq!(
            fired_on(&registered(TempoHardfork::T7, expired)),
            [KEY_AUTHORIZATION_RECORDED]
        );

        // Rows the transaction's calls rewrite, or T1's rolled-back registration, are not judged.
        let mut rewritten = ok.clone();
        rewritten.key.after.is_revoked = true;
        rewritten.rewritten = true;
        assert_eq!(fired_on(&rewritten), [] as [&str; 0]);
        let mut rolled_back = registered(TempoHardfork::T1, limited(1, 0));
        rolled_back.key.after = AuthorizedKey::default();
        rolled_back.limits[0].state.after = SpendingLimitState::default();
        assert_eq!(fired_on(&rolled_back), [] as [&str; 0]);
    }

    #[test]
    fn limits_other_than_the_authorized_ones_fire() {
        let edited = |spec, edit: fn(&mut AuthorizedLimit)| {
            let mut a = registered(spec, limited(1, 10));
            edit(&mut a.limits[0]);
            fired_on(&a)
        };
        assert_eq!(edited(TempoHardfork::T7, |_| ()), [] as [&str; 0]);
        assert_eq!(
            edited(TempoHardfork::T7, |l| l.state.after.remaining =
                U256::from(90)),
            [KEY_AUTHORIZATION_LIMITS]
        );
        assert_eq!(
            edited(TempoHardfork::T7, |l| l.state.after.max = 90),
            [KEY_AUTHORIZATION_LIMITS]
        );
        assert_eq!(
            edited(TempoHardfork::T7, |l| l.state.after.period = 0),
            [KEY_AUTHORIZATION_LIMITS]
        );
        assert_eq!(
            edited(TempoHardfork::T7, |l| l.state.after.period_end = NOW),
            [KEY_AUTHORIZATION_LIMITS]
        );
        // A spent remainder is judged by the spend checks instead.
        assert_eq!(
            edited(TempoHardfork::T7, |l| {
                l.state.after.remaining = U256::from(90);
                l.spent = true;
            }),
            [] as [&str; 0]
        );

        // Before T3 only the remainder is written, and unlogged spends by the key itself move it.
        let pre_t3 = |signs_itself: bool| {
            let mut a = registered(TempoHardfork::T2, limited(1, 0));
            a.limits[0].state.after = SpendingLimitState {
                remaining: U256::from(90),
                ..Default::default()
            };
            if signs_itself {
                a.access_key = Some((KEY, AuthorizedKey::default()));
            }
            fired_on(&a)
        };
        assert_eq!(pre_t3(false), [KEY_AUTHORIZATION_LIMITS]);
        assert_eq!(pre_t3(true), [] as [&str; 0]);
    }
}
