use super::{tempo_transaction::MAX_WEBAUTHN_SIGNATURE_LENGTH, tt_signature::PrimitiveSignature};
use crate::gas::{SECP256K1_VERIFY_GAS, keccak_gas};
use alloc::vec::Vec;
use alloy_consensus::crypto::RecoveryError;
use alloy_eips::eip7623::{STANDARD_TOKEN_COST, tokens_in_calldata};
use alloy_primitives::{Address, B256, Keccak256, keccak256};
use alloy_rlp::{BufMut, Decodable, Encodable, Error as RlpError};

#[cfg(not(feature = "std"))]
use once_cell::race::OnceBox as OnceLock;
#[cfg(feature = "std")]
use std::sync::OnceLock;

/// Tempo signature type byte for configurable account signatures.
pub const SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT: u8 = 0x05;

/// Domain prefix for configurable account owner approvals.
pub const CONFIGURABLE_ACCOUNT_SIGNATURE_DOMAIN: &[u8] = b"tempo:configurable-account:signature";

/// Byte length of the owner approval digest preimage: domain, 32-byte inner digest, 20-byte
/// account and 8-byte config version.
const CONFIGURABLE_ACCOUNT_SIGNATURE_PREIMAGE_LEN: usize =
    CONFIGURABLE_ACCOUNT_SIGNATURE_DOMAIN.len() + 32 + 20 + 8;

/// Maximum number of owners allowed in an account config.
pub const MAX_CONFIGURABLE_ACCOUNT_OWNERS: usize = 48;

/// Maximum number of owner approvals allowed in one configurable account signature.
pub const MAX_CONFIGURABLE_ACCOUNT_SIGNATURES: usize = 8;

/// Maximum encoded length of a classical owner approval (TIP-1107), bounded by WebAuthn decoding.
pub const MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES: usize = 1 + MAX_WEBAUTHN_SIGNATURE_LENGTH;

/// Domain prefix for configurable account address derivation.
pub const CONFIGURABLE_ACCOUNT_DOMAIN: &[u8] = b"tempo:configurable-account:account";

/// Domain prefix for the salt of an account migrated in place (TIP-1113).
pub const CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN: &[u8] = b"tempo:configurable-account:upgrade";

/// Domain prefix for configurable account configuration commitments.
pub const CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN: &[u8] = b"tempo:configurable-account:config";

/// Configurable account owner entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash, alloy_rlp::RlpEncodable, alloy_rlp::RlpDecodable)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
#[cfg_attr(test, reth_codecs::add_arbitrary_tests(rlp))]
pub struct ConfigurableAccountOwner {
    /// Address recovered from a primitive signature.
    pub owner: Address,
    /// Nonzero owner weight.
    pub weight: u8,
}

/// Configuration of a configurable account, carried by its signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash, alloy_rlp::RlpEncodable, alloy_rlp::RlpDecodable)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
#[cfg_attr(test, reth_codecs::add_arbitrary_tests(rlp))]
pub struct ConfigurableAccountConfig {
    /// Caller-chosen salt that establishes the account identity.
    pub salt: B256,
    /// Configuration version. Zero identifies the initial configuration.
    pub version: u64,
    /// Minimum total owner weight required to authorize a transaction.
    pub threshold: u8,
    /// Sorted weighted owner list.
    pub owners: Vec<ConfigurableAccountOwner>,
}

impl ConfigurableAccountConfig {
    /// Validates owner count, ordering, addresses, weights, and threshold reachability, returning
    /// the total owner weight.
    pub fn validate(&self) -> Result<u8, ConfigurableAccountConfigError> {
        self.validate_inner(None)
    }

    /// Performs [`Self::validate`] and rejects initial self-ownership.
    pub fn validate_for_account(
        &self,
        account: Address,
    ) -> Result<u8, ConfigurableAccountConfigError> {
        self.validate_inner(Some(account))
    }

    /// Derives the account address from the initial configuration.
    ///
    /// Reserved namespace checks belong to the caller's chain context.
    pub fn derive_account(&self) -> Result<Address, ConfigurableAccountConfigError> {
        self.validate()?;
        let account = self.account_address()?;
        if account.is_zero() {
            return Err(ConfigurableAccountConfigError::DerivedAccountZero);
        }
        if self.owner_weight(account).is_some() {
            return Err(ConfigurableAccountConfigError::AccountIsOwner);
        }
        Ok(account)
    }

    /// Computes the persisted commitment for this configuration.
    pub fn commitment(&self) -> Result<B256, ConfigurableAccountConfigError> {
        self.validate()?;
        Ok(self.commitment_validated())
    }

    /// Returns the configured weight for an owner, if present.
    pub fn owner_weight(&self, owner: Address) -> Option<u8> {
        self.owners
            .binary_search_by_key(&owner, |entry| entry.owner)
            .ok()
            .map(|idx| self.owners[idx].weight)
    }
    /// Byte length of the account preimage: domain, 32-byte salt, 1-byte threshold,
    /// 1-byte owner count, and a 20-byte address plus 1-byte weight per owner.
    pub const fn account_preimage_len(&self) -> usize {
        CONFIGURABLE_ACCOUNT_DOMAIN.len() + 32 + 2 + self.owners.len() * 21
    }

    /// Hashing gas to derive the account address from this configuration (TIP-1114).
    /// Returns `None` if the cost overflows `u64`.
    pub fn derivation_gas(&self) -> Option<u64> {
        keccak_gas(self.account_preimage_len())
    }

    /// Byte length of the commitment preimage: domain, 32-byte salt, 8-byte version, 1-byte
    /// threshold, 1-byte owner count, and a 20-byte address plus 1-byte weight per owner.
    pub const fn commitment_preimage_len(&self) -> usize {
        CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN.len() + 32 + 8 + 2 + self.owners.len() * 21
    }

    /// Encodes the canonical account preimage.
    ///
    /// This checks that the owner count is encodable; callers must separately validate the config
    /// before relying on the resulting hash.
    pub fn account_preimage(&self) -> Result<Vec<u8>, ConfigurableAccountConfigError> {
        let owner_count = self.encoded_owner_count()?;
        let mut input = Vec::with_capacity(self.account_preimage_len());
        input.extend_from_slice(CONFIGURABLE_ACCOUNT_DOMAIN);
        input.extend_from_slice(self.salt.as_slice());
        self.append_owner_set(&mut input, owner_count);
        Ok(input)
    }

    /// Encodes the canonical configuration-commitment preimage.
    ///
    /// This checks that the owner count is encodable; callers must separately validate the config
    /// before relying on the resulting hash.
    pub fn commitment_preimage(&self) -> Result<Vec<u8>, ConfigurableAccountConfigError> {
        let owner_count = self.encoded_owner_count()?;
        let mut input = Vec::with_capacity(self.commitment_preimage_len());
        input.extend_from_slice(CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN);
        input.extend_from_slice(self.salt.as_slice());
        input.extend_from_slice(&self.version.to_be_bytes());
        self.append_owner_set(&mut input, owner_count);
        Ok(input)
    }

    fn validate_inner(
        &self,
        account: Option<Address>,
    ) -> Result<u8, ConfigurableAccountConfigError> {
        validate_owner_set(
            &self.owners,
            self.threshold,
            self.version,
            account,
            |o| o.owner,
            |o| o.weight,
        )
    }

    fn commitment_validated(&self) -> B256 {
        keccak256(
            self.commitment_preimage()
                .expect("validated account config has an encodable owner count"),
        )
    }

    const fn encoded_owner_count(&self) -> Result<u8, ConfigurableAccountConfigError> {
        if self.owners.len() > MAX_CONFIGURABLE_ACCOUNT_OWNERS {
            return Err(ConfigurableAccountConfigError::TooManyOwners);
        }
        Ok(self.owners.len() as u8)
    }

    fn append_owner_set(&self, input: &mut Vec<u8>, owner_count: u8) {
        input.push(self.threshold);
        input.push(owner_count);
        for owner in &self.owners {
            input.extend_from_slice(owner.owner.as_slice());
            input.push(owner.weight);
        }
    }

    fn account_address(&self) -> Result<Address, ConfigurableAccountConfigError> {
        Ok(Address::from_word(keccak256(self.account_preimage()?)))
    }
}

fn validate_owner_set<Owner, Id: Ord + Default>(
    owners: &[Owner],
    threshold: u8,
    version: u64,
    account: Option<Id>,
    id: impl Fn(&Owner) -> Id,
    weight: impl Fn(&Owner) -> u8,
) -> Result<u8, ConfigurableAccountConfigError> {
    if owners.is_empty() {
        return Err(ConfigurableAccountConfigError::EmptyOwners);
    }
    if owners.len() > MAX_CONFIGURABLE_ACCOUNT_OWNERS {
        return Err(ConfigurableAccountConfigError::TooManyOwners);
    }
    if threshold == 0 {
        return Err(ConfigurableAccountConfigError::ZeroThreshold);
    }
    // TIP-1109 orders errors across the entire owner list, not within each owner.
    for owner in owners {
        if id(owner) == Id::default() {
            return Err(ConfigurableAccountConfigError::ZeroOwner);
        }
        if version == 0 && account == Some(id(owner)) {
            return Err(ConfigurableAccountConfigError::AccountIsOwner);
        }
    }
    if owners.iter().any(|owner| weight(owner) == 0) {
        return Err(ConfigurableAccountConfigError::ZeroWeight);
    }
    if owners.windows(2).any(|pair| id(&pair[0]) >= id(&pair[1])) {
        // Only invalid ordering needs this bounded scan for nonadjacent duplicates.
        // Valid sorted configurations retain linear, allocation-free validation.
        if owners.iter().enumerate().any(|(index, owner)| {
            owners[..index]
                .iter()
                .any(|previous| id(previous) == id(owner))
        }) {
            return Err(ConfigurableAccountConfigError::DuplicateOwner);
        }
        return Err(ConfigurableAccountConfigError::OwnersNotAscending);
    }
    let total_weight = owners
        .iter()
        .try_fold(0u8, |total, owner| total.checked_add(weight(owner)))
        .ok_or(ConfigurableAccountConfigError::TotalWeightExceedsMax)?;
    let mut largest_weights = [0u8; MAX_CONFIGURABLE_ACCOUNT_SIGNATURES];
    for owner in owners {
        if weight(owner) > largest_weights[0] {
            largest_weights[0] = weight(owner);
            largest_weights.sort_unstable();
        }
    }
    let reachable_weight: u16 = largest_weights.into_iter().map(u16::from).sum();
    if u16::from(threshold) > reachable_weight {
        return Err(ConfigurableAccountConfigError::ThresholdExceedsWeight);
    }

    Ok(total_weight)
}

/// TIP-1191 domain for V1 account address derivation.
pub const CONFIGURABLE_ACCOUNT_V1_DOMAIN: &[u8] = b"tempo:configurable-account:v1:account";

/// TIP-1191 domain for V1 configuration commitments.
pub const CONFIGURABLE_ACCOUNT_CONFIG_V1_DOMAIN: &[u8] = b"tempo:configurable-account:v1:config";

/// `configV1` owner entry: a 32-byte owner ID and its weight (TIP-1191).
///
/// A 20-byte address `addr` is the owner ID `0x00 * 12 || addr`; an SLH-DSA-SHAKE-256s key's owner
/// ID never starts with 12 zero bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigurableAccountOwnerV1 {
    /// 32-byte owner ID.
    pub owner_id: B256,
    /// Nonzero owner weight.
    pub weight: u8,
}

/// `configV1` configuration: `[salt, version, threshold, owners32, 1]` (TIP-1191).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigurableAccountConfigV1 {
    /// Caller-chosen salt that establishes the account identity.
    pub salt: B256,
    /// Configuration version. Zero identifies the initial configuration.
    pub version: u64,
    /// Minimum total owner weight required to authorize a transaction.
    pub threshold: u8,
    /// Owner list in strictly ascending owner ID order.
    pub owners: Vec<ConfigurableAccountOwnerV1>,
}

impl ConfigurableAccountConfigV1 {
    /// Derives the initial address. Reserved namespace checks belong to the caller.
    pub fn derive_account(&self) -> Result<Address, ConfigurableAccountConfigError> {
        let account = Address::from_word(self.hash_config(None)?);
        if account.is_zero() {
            return Err(ConfigurableAccountConfigError::DerivedAccountZero);
        }
        if self
            .owners
            .iter()
            .any(|owner| owner.owner_id == account.into_word())
        {
            return Err(ConfigurableAccountConfigError::AccountIsOwner);
        }
        Ok(account)
    }

    /// Computes the configuration commitment including the big-endian rotation counter.
    pub fn commitment(&self) -> Result<B256, ConfigurableAccountConfigError> {
        self.hash_config(Some(self.version))
    }

    fn hash_config(&self, version: Option<u64>) -> Result<B256, ConfigurableAccountConfigError> {
        validate_owner_set(
            &self.owners,
            self.threshold,
            self.version,
            None,
            |o| o.owner_id,
            |o| o.weight,
        )?;
        let count = u8::try_from(self.owners.len())
            .map_err(|_| ConfigurableAccountConfigError::TooManyOwners)?;
        let mut hasher = Keccak256::new();
        hasher.update(if version.is_some() {
            CONFIGURABLE_ACCOUNT_CONFIG_V1_DOMAIN
        } else {
            CONFIGURABLE_ACCOUNT_V1_DOMAIN
        });
        hasher.update(self.salt);
        if let Some(version) = version {
            hasher.update(version.to_be_bytes());
        }
        hasher.update([self.threshold, count]);
        for owner in &self.owners {
            hasher.update(owner.owner_id);
            hasher.update([owner.weight]);
        }
        Ok(hasher.finalize())
    }
}

/// Configurable account transaction signature.
#[derive(Clone, Debug, alloy_rlp::RlpEncodable)]
#[cfg_attr(test, reth_codecs::add_arbitrary_tests(rlp))]
pub struct ConfigurableAccountSignature {
    /// Configurable account authorized by this signature.
    ///
    /// This is explicit because a versioned configuration cannot derive the account's stable
    /// address.
    account: Address,
    /// Complete applicable account configuration.
    config: ConfigurableAccountConfig,
    /// Owner approvals over the configurable account digest.
    ///
    /// Each approval is a primitive signature; recursive authorization is not supported.
    signatures: Vec<PrimitiveSignature>,
    /// Inner digest whose owner quorum last verified.
    ///
    /// Excluded from encoding, equality and hashing.
    #[rlp(skip)]
    verified_digest: OnceLock<B256>,
}

// Equality and hashing exclude the verification cache.
impl PartialEq for ConfigurableAccountSignature {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account
            && self.config == other.config
            && self.signatures == other.signatures
    }
}

impl Eq for ConfigurableAccountSignature {}

impl core::hash::Hash for ConfigurableAccountSignature {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.account.hash(state);
        self.config.hash(state);
        self.signatures.hash(state);
    }
}

impl ConfigurableAccountSignature {
    /// Constructs a bounded primitive-owner witness.
    ///
    /// The named account remains untrusted: derived identity or the stored commitment,
    /// account code, and the owner quorum must be checked against state.
    pub fn try_new(
        account: Address,
        config: ConfigurableAccountConfig,
        signatures: Vec<PrimitiveSignature>,
    ) -> Result<Self, ConfigurableAccountSignatureError> {
        let signature = Self {
            account,
            config,
            signatures,
            verified_digest: OnceLock::new(),
        };
        signature.validate_shape()?;
        Ok(signature)
    }

    /// Returns the configurable account address.
    pub const fn account(&self) -> Address {
        self.account
    }

    /// Returns the complete applicable account configuration.
    pub const fn config(&self) -> &ConfigurableAccountConfig {
        &self.config
    }

    /// Returns encoded owner approvals.
    pub fn signatures(&self) -> &[PrimitiveSignature] {
        &self.signatures
    }

    /// Returns the configurable account owner-approval digest for this signature.
    pub fn digest(&self, inner_digest: B256) -> B256 {
        configurable_account_digest(inner_digest, self.account(), self.config.version)
    }

    /// Computes the commitment of the configuration validated at construction or decoding.
    pub fn config_commitment(&self) -> B256 {
        self.config.commitment_validated()
    }

    fn validate_shape(&self) -> Result<(), ConfigurableAccountSignatureError> {
        if self.account().is_zero() {
            return Err(ConfigurableAccountSignatureError::ZeroAccount);
        }
        self.config.validate_for_account(self.account())?;
        if self.signatures.is_empty() {
            return Err(ConfigurableAccountSignatureError::EmptySignatures);
        }
        if self.signatures.len() > MAX_CONFIGURABLE_ACCOUNT_SIGNATURES {
            return Err(ConfigurableAccountSignatureError::TooManySignatures);
        }
        Ok(())
    }

    /// Verifies the owner approvals against this configuration, without checking account state.
    ///
    /// Caches a successful digest, so repeated checks of the same role are free.
    pub fn verify_approvals(
        &self,
        inner_digest: B256,
    ) -> Result<(), ConfigurableAccountQuorumError> {
        if self.verified_digest.get() == Some(&inner_digest) {
            return Ok(());
        }
        let digest = self.digest(inner_digest);
        let mut weight = ConfigurableAccountWeightAccumulator::new(self.config.threshold)?;
        for (approval_index, approval) in self.signatures.iter().enumerate() {
            let owner = approval.recover_signer(&digest).map_err(|_| {
                ConfigurableAccountQuorumError::OwnerSignatureRecoveryFailed { approval_index }
            })?;
            let owner_weight = self
                .config
                .owner_weight(owner)
                .ok_or(ConfigurableAccountQuorumError::SignerNotOwner)?;
            weight.record_owner(owner, owner_weight)?;
            if weight.has_quorum() && approval_index + 1 != self.signatures.len() {
                return Err(ConfigurableAccountQuorumError::ExcessSignatures);
            }
        }
        weight.finish()?;
        #[allow(clippy::useless_conversion)]
        self.verified_digest.get_or_init(|| inner_digest.into());
        Ok(())
    }

    /// Checks the stored commitment or, on first use, derives the named account.
    /// Does not read state, inspect code, or verify owner approvals.
    pub fn validate_account_commitment(
        &self,
        stored: B256,
    ) -> Result<(), ConfigurableAccountStateError> {
        let actual = self.config_commitment();
        if actual.is_zero() || (!stored.is_zero() && stored != actual) {
            return Err(ConfigurableAccountStateError::CommitmentMismatch {
                expected: stored,
                actual,
            });
        }
        if stored.is_zero() {
            if self.config.version != 0 {
                return Err(ConfigurableAccountStateError::UnregisteredVersion {
                    actual: self.config.version,
                });
            }
            // The config was validated against `account` at construction, which excludes a zero or
            // owner account, so a derived collision with either is reported as a mismatch.
            let expected = self
                .config
                .account_address()
                .expect("validated account config has an encodable owner count");
            if expected != self.account {
                return Err(ConfigurableAccountStateError::InitialAccountMismatch {
                    expected,
                    actual: self.account,
                });
            }
        }
        Ok(())
    }

    /// Writes the type-prefixed signature encoding.
    pub(crate) fn encode_bytes_into(&self, out: &mut dyn BufMut) {
        out.put_u8(SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT);
        Encodable::encode(self, out);
    }

    /// Length of [`Self::encode_bytes_into`].
    pub(crate) fn encoded_length(&self) -> usize {
        1 + Encodable::length(self)
    }

    /// Returns a heuristic for the in-memory size of the signature.
    pub(crate) fn size(&self) -> usize {
        size_of::<Self>()
            + self.config.owners.capacity() * size_of::<ConfigurableAccountOwner>()
            + self.signatures.capacity() * size_of::<PrimitiveSignature>()
            + self
                .signatures
                .iter()
                .map(|signature| signature.size() - size_of::<PrimitiveSignature>())
                .sum::<usize>()
    }

    /// Full owner quorum verification cost for a registered account, before account access:
    /// each approval, the calldata of the account and config witness, and the hashes of the
    /// config commitment and the approval digest preimages.
    ///
    /// Initial address derivation is not included. Returns `None` if the cost overflows `u64`.
    pub fn verification_gas(&self) -> Option<u64> {
        let mut witness = alloy_rlp::encode(self.account);
        self.config.encode(&mut witness);
        self.signatures
            .iter()
            .map(PrimitiveSignature::verification_gas)
            .chain([
                tokens_in_calldata(&witness) * STANDARD_TOKEN_COST,
                keccak_gas(self.config.commitment_preimage_len())?,
                keccak_gas(CONFIGURABLE_ACCOUNT_SIGNATURE_PREIMAGE_LEN)?,
            ])
            .try_fold(0u64, u64::checked_add)
    }

    /// [`Self::verification_gas`] as charged by precompile helpers from T15, whose input cost
    /// already covers the approval bytes: each approval costs only its
    /// [`PrimitiveSignature::base_verification_gas`], as in `recover`, so neither WebAuthn data nor
    /// SLH-DSA encodings pay calldata gas twice (TIP-1190). Returns `None` if the cost overflows
    /// `u64`.
    pub fn precompile_verification_gas(&self) -> Option<u64> {
        let approval_calldata_gas = self
            .signatures
            .iter()
            .map(|signature| signature.verification_gas() - signature.base_verification_gas())
            .try_fold(0u64, u64::checked_add)?;
        self.verification_gas()?.checked_sub(approval_calldata_gas)
    }

    /// Verification gas this signature adds on top of the base 21k, which already covers one
    /// secp256k1 verification. Returns `None` if the cost overflows `u64`.
    pub fn intrinsic_verification_gas(&self) -> Option<u64> {
        self.verification_gas()
            .map(|gas| gas.saturating_sub(SECP256K1_VERIFY_GAS))
    }

    /// Verifies the owner quorum over `inner_digest` and returns the named account.
    ///
    /// Stateless: the account's code, commitment or initial derivation must still be checked
    /// against state.
    pub fn recover_account(&self, inner_digest: B256) -> Result<Address, RecoveryError> {
        self.verify_approvals(inner_digest)
            .map_err(|_| RecoveryError::new())?;
        Ok(self.account)
    }
}

impl Decodable for ConfigurableAccountSignature {
    /// Decodes the signature and checks its configuration and size limits.
    /// Does not verify owner signatures or account state.
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        #[derive(alloy_rlp::RlpDecodable)]
        struct WireSignature {
            account: Address,
            config: ConfigurableAccountConfig,
            signatures: Vec<PrimitiveSignature>,
        }
        let wire = <WireSignature as Decodable>::decode(buf)?;
        Self::try_new(wire.account, wire.config, wire.signatures)
            .map_err(|error| RlpError::Custom(error.as_str()))
    }
}

/// Account config validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigurableAccountConfigError {
    /// The owner list is empty.
    EmptyOwners,
    /// The owner list exceeds [`MAX_CONFIGURABLE_ACCOUNT_OWNERS`].
    TooManyOwners,
    /// The threshold is zero.
    ZeroThreshold,
    /// An owner address is zero.
    ZeroOwner,
    /// An owner weight is zero.
    ZeroWeight,
    /// The owner list contains a duplicate owner.
    DuplicateOwner,
    /// The owner list is not strictly ascending.
    OwnersNotAscending,
    /// Total owner weight exceeds `u8::MAX`.
    TotalWeightExceedsMax,
    /// The threshold exceeds the weight reachable within the approval limit.
    ThresholdExceedsWeight,
    /// The derived configurable account address is zero.
    DerivedAccountZero,
    /// The configurable account is included in its own owner set.
    AccountIsOwner,
}

impl ConfigurableAccountConfigError {
    /// Returns the stable validation message for this error.
    const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyOwners => "configurable account owners cannot be empty",
            Self::TooManyOwners => "too many configurable account owners",
            Self::ZeroThreshold => "configurable account threshold cannot be zero",
            Self::ZeroOwner => "configurable account owner cannot be zero",
            Self::ZeroWeight => "configurable account owner weight cannot be zero",
            Self::DuplicateOwner => "configurable account owners cannot contain duplicates",
            Self::OwnersNotAscending => "configurable account owners must be strictly ascending",
            Self::TotalWeightExceedsMax => {
                "configurable account total owner weight exceeds u8::MAX"
            }
            Self::ThresholdExceedsWeight => {
                "configurable account threshold cannot be reached within the owner approval limit"
            }
            Self::DerivedAccountZero => "configurable account cannot be zero",
            Self::AccountIsOwner => "configurable account cannot own itself",
        }
    }
}

impl core::fmt::Display for ConfigurableAccountConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configurable account signature construction and shape validation error.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigurableAccountSignatureError {
    /// The supplied config is invalid.
    InvalidConfig(ConfigurableAccountConfigError),
    /// The claimed configurable account is zero.
    ZeroAccount,
    /// The owner approval list is empty.
    EmptySignatures,
    /// The owner approval list exceeds [`MAX_CONFIGURABLE_ACCOUNT_SIGNATURES`].
    TooManySignatures,
}

impl ConfigurableAccountSignatureError {
    /// Returns the stable validation message for this error.
    const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig(error) => error.as_str(),
            Self::ZeroAccount => "configurable account cannot be zero",
            Self::EmptySignatures => "configurable account signatures cannot be empty",
            Self::TooManySignatures => "too many configurable account signatures",
        }
    }
}

impl core::fmt::Display for ConfigurableAccountSignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<ConfigurableAccountConfigError> for ConfigurableAccountSignatureError {
    fn from(error: ConfigurableAccountConfigError) -> Self {
        Self::InvalidConfig(error)
    }
}

/// Why a witness does not match the current account commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigurableAccountStateError {
    /// The witness hash differs from the stored hash or is zero.
    CommitmentMismatch {
        /// Stored hash.
        expected: B256,
        /// Witness hash.
        actual: B256,
    },
    /// First use requires version zero.
    UnregisteredVersion {
        /// Witness version.
        actual: u64,
    },
    /// The initial configuration derives a different address.
    InitialAccountMismatch {
        /// Derived account.
        expected: Address,
        /// Account named in the witness.
        actual: Address,
    },
}

impl core::fmt::Display for ConfigurableAccountStateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CommitmentMismatch { expected, actual } => write!(
                f,
                "account configuration commitment mismatch: expected {expected}, actual {actual}"
            ),
            Self::UnregisteredVersion { actual } => {
                write!(
                    f,
                    "unregistered configuration version mismatch: expected 0, actual {actual}"
                )
            }
            Self::InitialAccountMismatch { expected, actual } => {
                write!(
                    f,
                    "initial configurable account mismatch: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

/// Configurable account quorum validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigurableAccountQuorumError {
    /// The configured threshold is zero.
    ZeroThreshold,
    /// The signature list is empty.
    EmptySignatures,
    /// The signature list exceeds [`MAX_CONFIGURABLE_ACCOUNT_SIGNATURES`].
    TooManySignatures,
    /// The signature list has an approval the quorum does not need.
    ExcessSignatures,
    /// A recovered signer is not a configured owner.
    SignerNotOwner,
    /// Recovered signers are not strictly ascending.
    SignersNotAscending,
    /// Recovered signer weight does not meet the threshold.
    WeightBelowThreshold,
    /// An owner approval could not recover a signer.
    OwnerSignatureRecoveryFailed { approval_index: usize },
}

impl ConfigurableAccountQuorumError {
    /// Returns the stable validation message for this error.
    const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroThreshold => "configurable account threshold cannot be zero",
            Self::EmptySignatures => "configurable account signatures cannot be empty",
            Self::TooManySignatures => "too many configurable account signatures",
            Self::ExcessSignatures => "excess configurable account owner signatures",
            Self::SignerNotOwner => "configurable account signer is not an owner",
            Self::SignersNotAscending => {
                "configurable account recovered owners must be strictly ascending"
            }
            Self::WeightBelowThreshold => "configurable account signature weight below threshold",
            Self::OwnerSignatureRecoveryFailed { .. } => {
                "invalid configurable account owner signature"
            }
        }
    }
}

impl core::fmt::Display for ConfigurableAccountQuorumError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Accumulates recovered configurable account owner weights while enforcing owner ordering.
pub struct ConfigurableAccountWeightAccumulator {
    threshold: u8,
    prev_owner: Option<Address>,
    recovered_weight: u16,
    /// Lightest recorded approval weight.
    min_weight: Option<u8>,
    signer_count: usize,
}

impl ConfigurableAccountWeightAccumulator {
    /// Creates a new accumulator for a configurable account threshold.
    pub const fn new(threshold: u8) -> Result<Self, ConfigurableAccountQuorumError> {
        if threshold == 0 {
            return Err(ConfigurableAccountQuorumError::ZeroThreshold);
        }
        Ok(Self {
            threshold,
            prev_owner: None,
            recovered_weight: 0,
            min_weight: None,
            signer_count: 0,
        })
    }

    /// Records one recovered owner address and its configured weight.
    pub fn record_owner(
        &mut self,
        owner: Address,
        weight: u8,
    ) -> Result<(), ConfigurableAccountQuorumError> {
        if self.has_quorum() {
            return Err(ConfigurableAccountQuorumError::ExcessSignatures);
        }
        if weight == 0 {
            return Err(ConfigurableAccountQuorumError::SignerNotOwner);
        }
        self.signer_count += 1;
        if self.signer_count > MAX_CONFIGURABLE_ACCOUNT_SIGNATURES {
            return Err(ConfigurableAccountQuorumError::TooManySignatures);
        }

        if self.prev_owner.is_some_and(|prev| prev >= owner) {
            return Err(ConfigurableAccountQuorumError::SignersNotAscending);
        }
        self.prev_owner = Some(owner);

        self.recovered_weight += u16::from(weight);
        self.min_weight = Some(self.min_weight.map_or(weight, |min| min.min(weight)));
        Ok(())
    }

    /// Returns whether the accumulated weight satisfies the configured threshold.
    fn has_quorum(&self) -> bool {
        self.signer_count > 0 && self.recovered_weight >= u16::from(self.threshold)
    }

    /// Enforces that the signers reach the configured threshold and that every approval is needed.
    pub fn finish(self) -> Result<(), ConfigurableAccountQuorumError> {
        if self.signer_count == 0 {
            return Err(ConfigurableAccountQuorumError::EmptySignatures);
        }
        if self.recovered_weight < u16::from(self.threshold) {
            return Err(ConfigurableAccountQuorumError::WeightBelowThreshold);
        }
        // Dropping the lightest approval must fall below the threshold, so no approval can be
        // stripped from a valid quorum.
        if self
            .min_weight
            .is_some_and(|min| self.recovered_weight >= u16::from(self.threshold) + u16::from(min))
        {
            return Err(ConfigurableAccountQuorumError::ExcessSignatures);
        }
        Ok(())
    }
}

/// Computes the digest that configurable account owners approve.
///
/// This free function is also used while constructing a signature, before a
/// [`ConfigurableAccountSignature`] exists; [`ConfigurableAccountSignature::digest`] supplies the
/// account and version from an existing value.
pub fn configurable_account_digest(
    inner_digest: B256,
    account: Address,
    config_version: u64,
) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update(CONFIGURABLE_ACCOUNT_SIGNATURE_DOMAIN);
    hasher.update(inner_digest);
    hasher.update(account);
    hasher.update(config_version.to_be_bytes());
    hasher.finalize()
}

#[cfg(feature = "serde")]
mod serde_impls {
    use super::ConfigurableAccountSignature;
    use alloy_primitives::Bytes;
    use alloy_rlp::decode_exact;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    impl Serialize for ConfigurableAccountSignature {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            Bytes::from(alloy_rlp::encode(self)).serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for ConfigurableAccountSignature {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            let encoded = Bytes::deserialize(deserializer)?;
            decode_exact(&encoded).map_err(D::Error::custom)
        }
    }
}

#[cfg(any(test, feature = "arbitrary"))]
mod arbitrary_impl {
    use super::{
        ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
        MAX_CONFIGURABLE_ACCOUNT_SIGNATURES, MAX_WEBAUTHN_SIGNATURE_LENGTH, PrimitiveSignature,
    };
    use alloc::{vec, vec::Vec};
    use alloy_primitives::Address;
    use arbitrary::{Arbitrary, Result, Unstructured};

    impl<'a> Arbitrary<'a> for ConfigurableAccountSignature {
        fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
            let len = u.int_in_range(1..=MAX_CONFIGURABLE_ACCOUNT_SIGNATURES)?;
            let mut signatures = Vec::with_capacity(len);
            for _ in 0..len {
                let mut signature = PrimitiveSignature::arbitrary(u)?;
                if let PrimitiveSignature::WebAuthn(signature) = &mut signature {
                    // Standalone primitive generation is unbounded; an owner approval is not.
                    let len = signature
                        .webauthn_data
                        .len()
                        .min(MAX_WEBAUTHN_SIGNATURE_LENGTH - 128);
                    signature.webauthn_data = signature.webauthn_data.slice(..len);
                }
                signatures.push(signature);
            }

            let mut owner = Address::arbitrary(u)?;
            if owner.is_zero() {
                owner = Address::repeat_byte(1);
            }
            let config = ConfigurableAccountConfig {
                salt: u.arbitrary()?,
                version: 0,
                threshold: 1,
                owners: vec![ConfigurableAccountOwner { owner, weight: 1 }],
            };
            // A single nonzero owner of weight 1 at threshold 1 is valid, a derived account equals
            // zero or that owner only by a hash collision, and every approval is within the owner
            // size cap: a failure here is a generator bug that fuzzing must surface, not skip.
            let account = config
                .derive_account()
                .expect("generated single-owner account config is valid");
            Ok(Self::try_new(account, config, signatures)
                .expect("generated configurable account signature satisfies its shape limits"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_primitives::{address, b256};

    #[test]
    fn config_v1_hash_domains() {
        let mut config = ConfigurableAccountConfigV1 {
            salt: B256::ZERO,
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwnerV1 {
                owner_id: B256::repeat_byte(0x11),
                weight: 1,
            }],
        };
        assert_eq!(
            config.derive_account().unwrap(),
            address!("e6091e72b53b08537c3668bfa1c023f4bb9c80e6")
        );
        assert_eq!(
            config.commitment().unwrap(),
            b256!("a2c3502b76a66ccfa36acd7c2373991775b1500f11e6a0dbdd8ee87aa7a387e3")
        );
        assert!(!CONFIGURABLE_ACCOUNT_V1_DOMAIN.starts_with(CONFIGURABLE_ACCOUNT_DOMAIN));
        assert!(
            !CONFIGURABLE_ACCOUNT_CONFIG_V1_DOMAIN.starts_with(CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN)
        );
        let address = config.derive_account().unwrap();
        config.version = 0x0102030405060708;
        assert_eq!(config.derive_account().unwrap(), address);
        assert_eq!(
            config.commitment().unwrap(),
            b256!("1c64d7542c55cdbe83c5a4a5564a39c5a7e1178909cca2171810f305ad3b397c")
        );
        config.owners[0].owner_id = B256::ZERO;
        assert_eq!(
            config.commitment(),
            Err(ConfigurableAccountConfigError::ZeroOwner)
        );
    }
}
