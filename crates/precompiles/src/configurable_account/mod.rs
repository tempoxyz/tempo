//! Configurable account management and protocol account code.

pub mod dispatch;
pub mod shim;

use crate::{
    error::{Result, TempoPrecompileError},
    storage::{ConfigCommitmentWriteGas, Handler, account_config_commitment},
};
use alloy::{
    primitives::{Address, B256, KECCAK256_EMPTY},
    sol_types::SolCall,
};
pub use tempo_chainspec::is_valid_native_account as valid_account;
use tempo_contracts::precompiles::{
    CONFIGURABLE_ACCOUNT_ADDRESS, ConfigurableAccountError, ConfigurableAccountEvent,
    IConfigurableAccount,
};
use tempo_precompiles_macros::{Storable, contract};
use tempo_primitives::transaction::{
    AccountConfig, ConfigurableAccountConfig, ConfigurableAccountConfigV1,
    ConfigurableAccountOwner, ConfigurableAccountOwnerV1,
    configurable_account::CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN,
};

pub use tempo_primitives::account::{CONFIGURABLE_ACCOUNT_CODE, CONFIGURABLE_ACCOUNT_CODE_HASH};

/// Configurable account precompile.
///
/// Every field is transient transaction context, seeded by the handler before execution.
#[contract(addr = CONFIGURABLE_ACCOUNT_ADDRESS)]
pub struct ConfigurableAccount {
    // WARNING: transient storage slots must always be placed at the very end until the `contract`
    // macro is refactored and has 2 independent layouts (persistent and transient).
    // If new (persistent) storage fields need to be added to the precompile, they must go above
    // the fields below.
    tx_origin: Address,
    directly_authorized_account: Address,
    upgrade_eligibility: UpgradeEligibility,
}

impl ConfigurableAccount {
    /// Seeds only the direct outer owner-quorum authority, never a delegate or sponsor, and
    /// whether the transaction may migrate its sender.
    pub fn set_authority(
        &mut self,
        origin: Address,
        directly_authorized: Address,
        upgrade_eligibility: UpgradeEligibility,
    ) -> Result<()> {
        self.tx_origin.t_write(origin)?;
        self.directly_authorized_account
            .t_write(directly_authorized)?;
        self.upgrade_eligibility.t_write(upgrade_eligibility)
    }

    fn derive_account(
        &self,
        salt: B256,
        threshold: u8,
        owners: &[IConfigurableAccount::ConfigurableAccountOwner],
    ) -> Result<Address> {
        let config = config(salt, 0, threshold, owners);
        // Reject an invalid configuration before charging the derivation gas.
        config.validate()?;
        self.storage.deduct_gas(
            config
                .derivation_gas()
                .ok_or(TempoPrecompileError::OutOfGas)?,
        )?;
        let account = config.derive_account()?;
        if !valid_account(account, self.storage.spec()) {
            return Err(ConfigurableAccountError::invalid_account().into());
        }
        Ok(account)
    }

    fn get_config_commitment(&self, account: Address) -> Result<B256> {
        self.storage.config_commitment(account)
    }

    fn update_config(
        &mut self,
        sender: Address,
        current: &IConfigurableAccount::ConfigurableAccountConfig,
        threshold: u8,
        owners: Vec<IConfigurableAccount::ConfigurableAccountOwner>,
    ) -> Result<()> {
        // The wrapper rejects delegatecall. `directly_authorized_account` is seeded only with the
        // account of the transaction's outer owner quorum, which validation binds to the
        // transaction caller, so a match with `sender` already implies `sender` is the origin.
        if sender.is_zero() || self.directly_authorized_account.t_read()? != sender {
            return Err(
                ConfigurableAccountError::unauthorized_configurable_account_caller().into(),
            );
        }
        let current = config(
            current.salt,
            current.version,
            current.threshold,
            &current.owners,
        );
        let stored = self.get_config_commitment(sender)?;
        // `current` is not validated: only validated configurations are stored, so an invalid one
        // cannot match the stored hash and is rejected as stale.
        let hash = self.storage.keccak256(
            &current
                .commitment_preimage()
                .map_err(|_| ConfigurableAccountError::invalid_config())?,
        )?;
        if stored != hash {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        let version = current
            .version
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::invalid_config)?;
        let next = config(current.salt, version, threshold, &owners);
        next.validate_for_account(sender)?;
        let hash = self.storage.keccak256(&next.commitment_preimage()?)?;
        if hash.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        self.storage
            .set_config_commitment(sender, hash, ConfigCommitmentWriteGas::Precompile)?;
        self.emit_event(
            ConfigurableAccountEvent::configurable_account_config_updated(
                sender, next.salt, version, threshold, owners,
            ),
        )
    }

    fn derive_account_v1(
        &self,
        salt: B256,
        threshold: u8,
        owners: &[IConfigurableAccount::ConfigurableAccountOwnerV1],
    ) -> Result<Address> {
        self.require_tip1190(IConfigurableAccount::deriveAccountV1Call::SELECTOR)?;
        let config = config_v1(salt, 0, threshold, owners);
        // Reject an invalid configuration before charging the derivation gas.
        config.validate()?;
        let config = AccountConfig::V1(config);
        self.storage.deduct_gas(
            config
                .derivation_gas()
                .ok_or(TempoPrecompileError::OutOfGas)?,
        )?;
        let account = config.derive_account()?;
        if !valid_account(account, self.storage.spec()) {
            return Err(ConfigurableAccountError::invalid_account().into());
        }
        Ok(account)
    }

    /// Replaces `sender`'s current configuration (`configV0` or `configV1`, RLP-encoded) with the
    /// next version of a `configV1` configuration (TIP-1190), with the checks of
    /// [`Self::update_config`].
    fn update_config_v1(
        &mut self,
        sender: Address,
        current: &[u8],
        threshold: u8,
        owners: Vec<IConfigurableAccount::ConfigurableAccountOwnerV1>,
    ) -> Result<()> {
        self.require_tip1190(IConfigurableAccount::updateConfigV1Call::SELECTOR)?;
        if sender.is_zero() || self.directly_authorized_account.t_read()? != sender {
            return Err(
                ConfigurableAccountError::unauthorized_configurable_account_caller().into(),
            );
        }
        let current: AccountConfig = alloy::rlp::decode_exact(current)
            .map_err(|_| ConfigurableAccountError::invalid_config())?;
        let stored = self.get_config_commitment(sender)?;
        // `current` is not validated: only validated configurations are stored, so an invalid one
        // cannot match the stored hash and is rejected as stale.
        let preimage = match &current {
            AccountConfig::V0(config) => config.commitment_preimage(),
            AccountConfig::V1(config) => config.commitment_preimage(),
        }
        .map_err(|_| ConfigurableAccountError::invalid_config())?;
        if stored != self.storage.keccak256(&preimage)? {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        let salt = match &current {
            AccountConfig::V0(config) => config.salt,
            AccountConfig::V1(config) => config.salt,
        };
        let version = current
            .version()
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::invalid_config)?;
        let next = config_v1(salt, version, threshold, &owners);
        next.validate_for_account(sender)?;
        let hash = self.storage.keccak256(&next.commitment_preimage()?)?;
        if hash.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        self.storage
            .set_config_commitment(sender, hash, ConfigCommitmentWriteGas::Precompile)?;
        self.emit_event(
            ConfigurableAccountEvent::configurable_account_config_v_1_updated(
                sender, hash, salt, version, threshold, owners,
            ),
        )
    }

    /// Installs a version-one configuration for `sender`, an EOA that signed with its root key.
    ///
    /// Checks fail in TIP-1113's order, so the first failing condition decides the error. The
    /// root key may also be listed as an owner.
    fn upgrade_account(
        &mut self,
        sender: Address,
        threshold: u8,
        owners: Vec<IConfigurableAccount::ConfigurableAccountOwner>,
    ) -> Result<B256> {
        let salt = self.upgrade_salt(sender)?;
        let upgraded = config(salt, 1, threshold, &owners);
        upgraded
            .validate_for_account(sender)
            .map_err(|_| ConfigurableAccountError::invalid_config())?;
        let hash = self.storage.keccak256(
            &upgraded
                .commitment_preimage()
                .map_err(|_| ConfigurableAccountError::invalid_config())?,
        )?;
        if hash.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        self.storage
            .set_config_commitment(sender, hash, ConfigCommitmentWriteGas::Precompile)?;
        self.emit_event(ConfigurableAccountEvent::account_upgraded(
            sender, hash, salt, threshold, owners,
        ))?;
        Ok(hash)
    }

    /// Installs a version-one `configV1` configuration for `sender` (TIP-1190), with the checks
    /// and salt of [`Self::upgrade_account`].
    fn upgrade_account_v1(
        &mut self,
        sender: Address,
        threshold: u8,
        owners: Vec<IConfigurableAccount::ConfigurableAccountOwnerV1>,
    ) -> Result<B256> {
        self.require_tip1190(IConfigurableAccount::upgradeAccountV1Call::SELECTOR)?;
        let salt = self.upgrade_salt(sender)?;
        let upgraded = config_v1(salt, 1, threshold, &owners);
        upgraded
            .validate_for_account(sender)
            .map_err(|_| ConfigurableAccountError::invalid_config())?;
        let hash = self.storage.keccak256(
            &upgraded
                .commitment_preimage()
                .map_err(|_| ConfigurableAccountError::invalid_config())?,
        )?;
        if hash.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        self.storage
            .set_config_commitment(sender, hash, ConfigCommitmentWriteGas::Precompile)?;
        self.emit_event(ConfigurableAccountEvent::account_v_1_upgraded(
            sender, hash, salt, threshold, owners,
        ))?;
        Ok(hash)
    }

    /// Checks that `sender` may migrate itself in this transaction and returns its upgrade salt
    /// `keccak256("tempo:configurable-account:upgrade" || sender)`.
    fn upgrade_salt(&mut self, sender: Address) -> Result<B256> {
        // Only the transaction's own sender may migrate itself.
        if self.tx_origin.t_read()? != sender {
            return Err(ConfigurableAccountError::upgrade_must_be_direct_call().into());
        }
        match self.upgrade_eligibility.t_read()? {
            UpgradeEligibility::HasAuthorizationList => {
                return Err(ConfigurableAccountError::upgrade_must_be_direct_call().into());
            }
            UpgradeEligibility::NotPrimitiveRoot => {
                return Err(ConfigurableAccountError::primitive_root_required().into());
            }
            UpgradeEligibility::PrimitiveRoot => {}
        }
        let spec = self.storage.spec();
        let (invalid_code, commitment) = self.storage.with_account_info(sender, |info| {
            let commitment = account_config_commitment(info, spec)?;
            Ok((
                !info.is_empty_code_hash() && !valid_account_code(info.code_hash, commitment),
                commitment,
            ))
        })?;
        if invalid_code {
            return Err(ConfigurableAccountError::account_has_code().into());
        }
        if !commitment.is_zero() {
            return Err(ConfigurableAccountError::account_already_configurable().into());
        }
        self.storage
            .keccak256(&[CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN, sender.as_slice()].concat())
    }

    /// Where TIP-1190 is inactive, its methods do not exist.
    fn require_tip1190(&self, selector: [u8; 4]) -> Result<()> {
        if self
            .storage
            .with_block_env(|block| block.ext.slh_dsa_owner_signatures)
        {
            Ok(())
        } else {
            Err(TempoPrecompileError::UnknownFunctionSelector(selector))
        }
    }

    /// Registers `account` at its initial `config` when it has no commitment yet, and emits
    /// [`registration_event`]. The write and the event are charged in intrinsic gas.
    pub fn register(
        &mut self,
        account: Address,
        config: &AccountConfig,
        commitment: B256,
    ) -> Result<()> {
        if !self.get_config_commitment(account)?.is_zero() {
            return Ok(());
        }
        self.storage.set_config_commitment(
            account,
            commitment,
            ConfigCommitmentWriteGas::Intrinsic,
        )?;
        self.emit_event(registration_event(account, config, commitment))
    }

    /// One-time storage initialization.
    pub fn initialize(&mut self) -> Result<()> {
        self.__initialize()
    }
}

/// What the transaction allows `upgradeAccount` to do, as decided by the handler before execution.
///
/// Variants are ordered from the most to the least restrictive, so the zero value of an unseeded
/// context rejects every migration.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Storable)]
pub enum UpgradeEligibility {
    /// The transaction carries an authorization list.
    HasAuthorizationList,
    /// No authorization list, but the outer signature is not a primitive root signature.
    NotPrimitiveRoot,
    /// The transaction carries no authorization list and is signed by a primitive root key.
    PrimitiveRoot,
}

/// Builds the configuration with the given `salt`, `version`, `threshold` and `owners`.
pub fn config(
    salt: B256,
    version: u64,
    threshold: u8,
    owners: &[IConfigurableAccount::ConfigurableAccountOwner],
) -> ConfigurableAccountConfig {
    ConfigurableAccountConfig {
        salt,
        version,
        threshold,
        owners: owners
            .iter()
            .map(|owner| ConfigurableAccountOwner {
                owner: owner.owner,
                weight: owner.weight,
            })
            .collect(),
    }
}

/// Builds the `configV1` configuration with the given `salt`, `version`, `threshold` and
/// `owners`.
pub fn config_v1(
    salt: B256,
    version: u64,
    threshold: u8,
    owners: &[IConfigurableAccount::ConfigurableAccountOwnerV1],
) -> ConfigurableAccountConfigV1 {
    ConfigurableAccountConfigV1 {
        salt,
        version,
        threshold,
        owners: owners
            .iter()
            .map(|owner| ConfigurableAccountOwnerV1 {
                owner_id: owner.ownerId,
                weight: owner.weight,
            })
            .collect(),
    }
}

/// The event announcing `account`'s initial registration at `config`, whose commitment is
/// `commitment`: `ConfigurableAccountConfigUpdated` for `configV0` and
/// `ConfigurableAccountConfigV1Updated` for `configV1` (TIP-1190).
pub fn registration_event(
    account: Address,
    config: &AccountConfig,
    commitment: B256,
) -> ConfigurableAccountEvent {
    match config {
        AccountConfig::V0(config) => ConfigurableAccountEvent::configurable_account_config_updated(
            account,
            config.salt,
            config.version,
            config.threshold,
            config
                .owners
                .iter()
                .map(|owner| IConfigurableAccount::ConfigurableAccountOwner {
                    owner: owner.owner,
                    weight: owner.weight,
                })
                .collect(),
        ),
        AccountConfig::V1(config) => {
            ConfigurableAccountEvent::configurable_account_config_v_1_updated(
                account,
                commitment,
                config.salt,
                config.version,
                config.threshold,
                config
                    .owners
                    .iter()
                    .map(|owner| IConfigurableAccount::ConfigurableAccountOwnerV1 {
                        ownerId: owner.owner_id,
                        weight: owner.weight,
                    })
                    .collect(),
            )
        }
    }
}

/// Whether code matches the account's registration state.
pub fn valid_account_code(code_hash: B256, commitment: B256) -> bool {
    code_hash
        == if commitment.is_zero() {
            KECCAK256_EMPTY
        } else {
            CONFIGURABLE_ACCOUNT_CODE_HASH
        }
}
