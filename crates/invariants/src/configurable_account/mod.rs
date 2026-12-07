//! Configurable accounts (TIP-1107, TIP-1111, TIP-1113).

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, Log};
use alloy_sol_types::SolEvent;
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS,
    IAccountKeychain::{KeyAuthorized, KeyInfo, getKeyCall, isAdminKeyCall},
};

use crate::{
    Checked as _, Observe, ObserveError, Tx, Views,
    model::{Reader, Scope},
    optional, view_many,
};

pub use tempo_contracts::precompiles::IConfigurableAccount::{
    self, AccountUpgraded, ConfigurableAccountConfig, ConfigurableAccountConfigUpdated,
    ConfigurableAccountOwner,
};

mod authority;
mod checks;
pub mod spec;

pub use authority::authority;
pub use checks::{
    DELEGATE_CHECKS, LEAF_CHECKS, SIGNATURE_CHECKS, SIGNATURE_VIEW, STEP_CHECKS, TX_CHECKS, VIEW,
};

/// Checks the commitments and leaves of the accounts a transaction changed or its signatures name.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(tx) = scope.diff.and_then(|diff| diff.ran.tx()) else {
        return;
    };
    let delegates = delegate_grants(ACCOUNT_KEYCHAIN_ADDRESS, scope.logs(), tx);
    let mut accounts: Vec<Address> = scope
        .changed
        .iter()
        .copied()
        .chain([tx.sender])
        .chain(tx.authority.accounts())
        .chain(delegates.iter().map(|g| g.delegate))
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    // The keychain reads are the signature checks', in [check_signatures].
    let at = At {
        precompile: CONFIGURABLE_ACCOUNT_ADDRESS,
        accounts: &accounts,
        keychain: ACCOUNT_KEYCHAIN_ADDRESS,
        admins: &[],
        keys: &[],
    };
    reader.check::<Commitments>(at, CONFIGURABLE_ACCOUNT_ADDRESS, VIEW);
    let leaves = Leaves {
        of: accounts
            .iter()
            .filter_map(|&account| Some((account, reader.leaf(account)?)))
            .collect(),
        tx: tx.clone(),
        delegates,
    };
    reader.run(Leaves::CHECKS, &leaves);
}

/// Checks a transaction's signatures against the keychain's grants and keys, the configurations
/// they carry, and the delegates its grants name: what holds of configurable accounts on a chain
/// that keeps no commitments of its own.
pub(crate) fn check_signatures<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(tx) = scope.diff.and_then(|diff| diff.ran.tx()) else {
        return;
    };
    let mut access_keys: Vec<Address> = tx.authority.access_keys().map(|(key, _)| key).collect();
    access_keys.sort_unstable();
    access_keys.dedup();
    let admins = tx.authority.admin_queries(tx.sender);
    let keys: Vec<_> = access_keys.iter().map(|&key| (tx.sender, key)).collect();
    let at = At {
        precompile: CONFIGURABLE_ACCOUNT_ADDRESS,
        accounts: &access_keys,
        keychain: ACCOUNT_KEYCHAIN_ADDRESS,
        admins: &admins,
        keys: &keys,
    };
    reader.check::<Signatures>(at, CONFIGURABLE_ACCOUNT_ADDRESS, SIGNATURE_VIEW);
    let delegates = delegate_grants(ACCOUNT_KEYCHAIN_ADDRESS, scope.logs(), tx);
    if delegates.is_empty() {
        return;
    }
    let leaves = Leaves {
        of: delegates
            .iter()
            .filter_map(|grant| Some((grant.delegate, reader.leaf(grant.delegate)?)))
            .collect(),
        tx: tx.clone(),
        delegates,
    };
    reader.run(DELEGATE_CHECKS, &leaves);
}

/// The configuration commitments of the observed accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitments {
    /// The precompile read.
    precompile: Address,
    /// Each observed account's commitment, zero for an account without a configuration.
    of: BTreeMap<Address, B256>,
    /// Whether each queried `(account, key)` is the account's root or an active admin key, as the
    /// keychain reports it; unanswered reads are left out.
    admins: BTreeMap<(Address, Address), bool>,
    /// Each queried `(account, access key)`'s stored grant, as the keychain reports it.
    keys: BTreeMap<(Address, Address), KeyInfo>,
}

impl Observe for Commitments {
    type At<'a> = At<'a>;

    /// Reads each account's commitment, leaving out unanswered ones.
    fn observe<V: Views>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let At {
            precompile,
            accounts,
            keychain,
            admins: queries,
            keys: key_queries,
        } = at;
        let of = read_commitments(views, precompile, accounts)?;
        let calls: Vec<_> = queries
            .iter()
            .map(|&(account, key_id)| {
                (
                    keychain,
                    isAdminKeyCall {
                        account,
                        keyId: key_id,
                    },
                )
            })
            .collect();
        let admins = queries
            .iter()
            .zip(view_many(views, &calls)?)
            .filter_map(|(&query, admin)| Some((query, admin?)))
            .collect();
        let calls: Vec<_> = key_queries
            .iter()
            .map(|&(account, key_id)| {
                (
                    keychain,
                    getKeyCall {
                        account,
                        keyId: key_id,
                    },
                )
            })
            .collect();
        let keys = key_queries
            .iter()
            .zip(view_many(views, &calls)?)
            .filter_map(|(&query, info)| Some((query, info?)))
            .collect();
        Ok(Self {
            precompile,
            of,
            admins,
            keys,
        })
    }
}

/// The keychain's grants and admin keys a transaction's signatures name, and its access keys'
/// commitments: [Commitments] read for [SIGNATURE_CHECKS].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signatures(Commitments);

impl std::ops::Deref for Signatures {
    type Target = Commitments;

    fn deref(&self) -> &Commitments {
        &self.0
    }
}

impl Observe for Signatures {
    type At<'a> = At<'a>;

    fn observe<V: Views>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        Commitments::observe(views, at).map(Self)
    }
}

/// Each of `accounts`' commitments as `precompile` reports them, leaving out unanswered ones.
pub(crate) fn read_commitments<V: Views>(
    views: &mut V,
    precompile: Address,
    accounts: &[Address],
) -> Result<BTreeMap<Address, B256>, ObserveError<V::Error>> {
    let calls: Vec<_> = accounts
        .iter()
        .map(|&account| {
            (
                precompile,
                IConfigurableAccount::getConfigCommitmentCall { account },
            )
        })
        .collect();
    let read = view_many(views, &calls)?;
    let mut of = BTreeMap::new();
    for (&account, commitment) in accounts.iter().zip(read) {
        let commitment = commitment.ok_or(ObserveError::NotAnswered {
            call: "getConfigCommitment(address)",
            to: precompile,
        });
        if let Some(commitment) = optional(views, commitment)? {
            of.insert(account, commitment);
        }
    }
    Ok(of)
}

/// The precompile and the accounts whose commitments to read, and the keychain and the
/// `(account, key)` pairs whose admin status to read.
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    pub precompile: Address,
    pub accounts: &'a [Address],
    pub keychain: Address,
    pub admins: &'a [(Address, Address)],
    pub keys: &'a [(Address, Address)],
}

/// Who a transaction's signatures authorize it for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authority {
    /// Each configurable-account signature: an owner quorum approving for its account.
    pub quorums: Vec<Quorum>,
    /// Each ordinary signature acting as account authority.
    pub keys: Vec<Key>,
    /// The inline key authorization's grant.
    pub grant: Option<Grant>,
    /// Whether the transaction carries a nonempty EIP-7702 or Tempo authorization list.
    pub authorization_list: bool,
    /// The key type of the keychain envelope's inner signature, when it has one.
    pub access_key_type: Option<u8>,
}

impl Authority {
    /// The quorums approving for `account`.
    fn quorums_of(&self, account: Address) -> impl Iterator<Item = &Quorum> {
        self.quorums.iter().filter(move |q| q.account == account)
    }

    /// The accounts the signatures act for, and the grant's key ID.
    pub fn accounts(&self) -> impl Iterator<Item = Address> + '_ {
        self.quorums
            .iter()
            .map(|q| q.account)
            .chain(self.keys.iter().map(|k| k.account))
            .chain(self.grant.iter().map(|g| g.key_id))
    }

    /// The accounts the inline key authorization's signatures act for.
    fn key_authorization_signers(&self) -> impl Iterator<Item = Address> + '_ {
        self.quorums
            .iter()
            .filter(|q| q.role == Role::KeyAuthorization)
            .map(|q| q.account)
            .chain(
                self.keys
                    .iter()
                    .filter(|k| k.role == Role::KeyAuthorization)
                    .map(|k| k.account),
            )
    }

    /// The access keys signing inside a keychain envelope, each with whether it signs as a
    /// configurable account.
    pub fn access_keys(&self) -> impl Iterator<Item = (Address, bool)> + '_ {
        self.quorums
            .iter()
            .filter(|q| q.role == Role::AccessKey)
            .map(|q| (q.account, true))
            .chain(
                self.keys
                    .iter()
                    .filter(|k| k.role == Role::AccessKey)
                    .map(|k| (k.account, false)),
            )
    }

    /// The `(sender, signer)` pairs whose admin status judges the inline key authorization: its
    /// ordinary signers other than the sender.
    pub fn admin_queries(&self, sender: Address) -> Vec<(Address, Address)> {
        self.keys
            .iter()
            .filter(|k| k.role == Role::KeyAuthorization && k.account != sender)
            .map(|k| (sender, k.account))
            .collect()
    }
}

/// What a signature authorizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The transaction's own signature, for its sender.
    Sender,
    /// An access key's signature inside a keychain envelope, for its key ID.
    AccessKey,
    /// The inline key authorization's signature, for the parent granting the key.
    KeyAuthorization,
    /// The fee payer's signature.
    FeePayer,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sender => "sender",
            Self::AccessKey => "access key",
            Self::KeyAuthorization => "key authorization signer",
            Self::FeePayer => "fee payer",
        })
    }
}

/// An ordinary signature acting as `account`'s authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub role: Role,
    pub account: Address,
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.role, self.account)
    }
}

/// A configurable-account signature: the configuration it carries and its approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quorum {
    pub role: Role,
    /// The account the signature names.
    pub account: Address,
    pub config: ConfigurableAccountConfig,
    pub approvals: Vec<Approval>,
}

impl fmt::Display for Quorum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} quorum of {} at version {}",
            self.role, self.account, self.config.version
        )
    }
}

/// One owner approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// The owner it recovers to, if any.
    pub owner: Option<Address>,
    /// Its encoded length in bytes.
    pub len: usize,
}

/// An inline key authorization's grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub key_type: u8,
    pub key_id: Address,
}

/// One account's leaf fields the configurable-account checks read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    /// Zero without a configuration.
    pub commitment: B256,
    /// `keccak256("")` for an account without code, or one that does not exist.
    pub code_hash: B256,
}

impl Leaf {
    /// The leaf of an account that does not exist.
    pub const EMPTY: Self = Self {
        commitment: B256::ZERO,
        code_hash: KECCAK256_EMPTY,
    };
}

/// One account's leaf before and after a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafChange {
    pub before: Leaf,
    pub after: Leaf,
}

/// Each changed or signing account's leaf before and after a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaves {
    pub of: BTreeMap<Address, LeafChange>,
    pub tx: Tx,
    /// The grants to configurable delegates the transaction made.
    pub delegates: Vec<DelegateGrant>,
}

/// A grant of key type 3: `parent` granting its configurable delegate `delegate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DelegateGrant {
    pub parent: Address,
    pub delegate: Address,
}

impl fmt::Display for DelegateGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "grant of {} to delegate {}", self.parent, self.delegate)
    }
}

/// The grants to configurable delegates the keychain at `keychain` made in `logs` (its
/// `KeyAuthorized` events of key type 3), and `tx`'s inline grant when it names one.
pub fn delegate_grants<'a>(
    keychain: Address,
    logs: impl IntoIterator<Item = &'a Log>,
    tx: &Tx,
) -> Vec<DelegateGrant> {
    let mut grants: Vec<DelegateGrant> = logs
        .into_iter()
        .filter(|log| log.address == keychain)
        .filter_map(|log| KeyAuthorized::decode_log_data(&log.data).ok())
        .filter(|e| e.signatureType == spec::CONFIGURABLE_KEY_TYPE)
        .map(|e| DelegateGrant {
            parent: e.account,
            delegate: e.publicKey,
        })
        .chain(
            tx.authority
                .grant
                .filter(|g| g.key_type == spec::CONFIGURABLE_KEY_TYPE)
                .map(|g| DelegateGrant {
                    parent: tx.sender,
                    delegate: g.key_id,
                }),
        )
        .collect();
    grants.sort_unstable();
    grants.dedup();
    grants
}
