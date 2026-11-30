//! TIP-1183 timelocked recovery owners.
//!
//! Recovery owners never sign transactions. A recovery owner announces the commitment of one next
//! configuration, waits out its delay in public, and then installs exactly that configuration with
//! enough other approvals to reach the account's threshold. The account's owners can cancel a
//! request while it is live.

use super::{ConfigurableAccount, config};
use crate::{
    error::Result,
    storage::{ConfigCommitmentWriteGas, Handler},
};
use alloy::primitives::{Address, B256, Bytes};
use tempo_contracts::precompiles::{
    ConfigurableAccountError, ConfigurableAccountEvent, IConfigurableAccount,
};
use tempo_precompiles_macros::Storable;
use tempo_primitives::transaction::{
    ConfigurableAccountConfig, ConfigurableAccountOwner,
    configurable_account::MAX_CONFIGURABLE_ACCOUNT_SIGNATURES, tt_signature::PrimitiveSignature,
};

/// Maximum number of recovery owners in a recovery set.
pub const MAX_RECOVERY_OWNERS: usize = 8;
/// Shortest allowed recovery delay: one day.
pub const MIN_RECOVERY_DELAY: u32 = 86_400;
/// Longest allowed recovery delay: 365 days.
pub const MAX_RECOVERY_DELAY: u32 = 31_536_000;

/// Domain prefix for recovery set commitments.
pub const RECOVERY_SET_DOMAIN: &[u8] = b"tempo:configurable-account:recovery-set";
/// Domain prefix for recovery request signatures.
pub const RECOVERY_REQUEST_DOMAIN: &[u8] = b"tempo:configurable-account:recovery-request";
/// Domain prefix for recovery cancellation signatures.
pub const RECOVERY_CANCEL_DOMAIN: &[u8] = b"tempo:configurable-account:recovery-cancel";
/// Domain prefix for recovery apply signatures.
pub const RECOVERY_APPLY_DOMAIN: &[u8] = b"tempo:configurable-account:recovery-apply";

/// Per-account recovery parameters, packed into one word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Storable)]
pub struct RecoveryParams {
    /// Incremented by every recovery set update, which ends older requests.
    pub epoch: u64,
    /// Owner weight needed to cancel a request. Zero when the account has no recovery set.
    pub cancel_threshold: u8,
    /// Largest recovery owner weight, kept below every future threshold.
    pub max_weight: u8,
}

/// One recovery owner's request record. Records are never deleted, so `nonce` only grows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Storable)]
pub struct RecoveryRequest {
    /// Configuration version the request was made under.
    pub version: u64,
    /// Recovery epoch the request was made under.
    pub epoch: u64,
    /// When the delay ends. Zero once cancelled.
    pub activates_at: u64,
    /// Incremented by every request and cancellation.
    pub nonce: u64,
    /// Commitment of the configuration the request installs.
    pub target: B256,
}

impl RecoveryRequest {
    /// Whether the request was made under `version` and `epoch` and hasn't been cancelled.
    pub const fn is_live(&self, version: u64, epoch: u64) -> bool {
        self.version == version && self.epoch == epoch && self.activates_at != 0
    }

    /// Whether the request is live and its delay has passed at `now`.
    pub const fn is_ready(&self, version: u64, epoch: u64, now: u64) -> bool {
        self.is_live(version, epoch) && self.activates_at <= now
    }
}

/// Sum of the eight largest owner weights: the most any approval list can reach.
pub fn reachable_weight(owners: &[ConfigurableAccountOwner]) -> u16 {
    let mut largest = [0u8; MAX_CONFIGURABLE_ACCOUNT_SIGNATURES];
    for owner in owners {
        if owner.weight > largest[0] {
            largest[0] = owner.weight;
            largest.sort_unstable();
        }
    }
    largest.into_iter().map(u16::from).sum()
}

/// Canonical recovery set commitment preimage.
pub fn recovery_set_preimage(recovery: &IConfigurableAccount::RecoverySet) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(RECOVERY_SET_DOMAIN);
    input.push(recovery.cancelThreshold);
    input.push(recovery.owners.len() as u8);
    for owner in &recovery.owners {
        input.extend_from_slice(owner.owner.as_slice());
        input.push(owner.weight);
        input.extend_from_slice(&owner.delay.to_be_bytes());
    }
    input
}

/// Preimage of the digest a recovery owner signs to request `target`.
pub fn request_preimage(
    chain_id: u64,
    account: Address,
    owner: Address,
    version: u64,
    epoch: u64,
    nonce: u64,
    target: B256,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(RECOVERY_REQUEST_DOMAIN);
    input.extend_from_slice(&chain_id.to_be_bytes());
    input.extend_from_slice(account.as_slice());
    input.extend_from_slice(owner.as_slice());
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(&nonce.to_be_bytes());
    input.extend_from_slice(target.as_slice());
    input
}

/// Preimage of the digest owners sign to cancel a request.
pub fn cancel_preimage(
    chain_id: u64,
    account: Address,
    owner: Address,
    version: u64,
    epoch: u64,
    nonce: u64,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(RECOVERY_CANCEL_DOMAIN);
    input.extend_from_slice(&chain_id.to_be_bytes());
    input.extend_from_slice(account.as_slice());
    input.extend_from_slice(owner.as_slice());
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(&nonce.to_be_bytes());
    input
}

/// Preimage of the digest that joins a recovery's apply.
pub fn apply_preimage(
    chain_id: u64,
    account: Address,
    version: u64,
    epoch: u64,
    target: B256,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(RECOVERY_APPLY_DOMAIN);
    input.extend_from_slice(&chain_id.to_be_bytes());
    input.extend_from_slice(account.as_slice());
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(target.as_slice());
    input
}

/// Validates a recovery set against the account's current configuration, returning its largest
/// recovery weight, or `None` when the set breaks a TIP-1183 rule.
pub fn validate_recovery_set(
    account: Address,
    current: &ConfigurableAccountConfig,
    recovery: &IConfigurableAccount::RecoverySet,
) -> Option<u8> {
    if recovery.owners.is_empty() {
        return (recovery.cancelThreshold == 0).then_some(0);
    }
    if recovery.owners.len() > MAX_RECOVERY_OWNERS {
        return None;
    }
    let mut previous: Option<Address> = None;
    let mut max_weight = 0u8;
    for entry in &recovery.owners {
        if previous.is_some_and(|previous| previous >= entry.owner)
            || entry.owner.is_zero()
            || entry.owner == account
            || current.owner_weight(entry.owner).is_some()
            || entry.weight == 0
            || entry.weight >= current.threshold
            || !(MIN_RECOVERY_DELAY..=MAX_RECOVERY_DELAY).contains(&entry.delay)
        {
            return None;
        }
        previous = Some(entry.owner);
        max_weight = max_weight.max(entry.weight);
    }
    if recovery.cancelThreshold == 0
        || u16::from(recovery.cancelThreshold) > reachable_weight(&current.owners)
    {
        return None;
    }
    Some(max_weight)
}

/// Whether `next` keeps the recovery invariants of an account with `params`: its owners alone can
/// reach the cancel threshold and no recovery owner reaches its threshold alone.
pub fn satisfies_recovery_constraints(
    next: &ConfigurableAccountConfig,
    params: &RecoveryParams,
) -> bool {
    params.cancel_threshold == 0
        || (reachable_weight(&next.owners) >= u16::from(params.cancel_threshold)
            && next.threshold > params.max_weight)
}

fn find_recovery_owner(
    recovery: &IConfigurableAccount::RecoverySet,
    owner: Address,
) -> Option<&IConfigurableAccount::RecoveryOwner> {
    recovery
        .owners
        .binary_search_by_key(&owner, |entry| entry.owner)
        .ok()
        .map(|index| &recovery.owners[index])
}

impl ConfigurableAccount {
    /// Returns the primitive form of `current` after checking it against `account`'s nonzero
    /// stored commitment.
    fn current_config(
        &mut self,
        account: Address,
        current: &IConfigurableAccount::ConfigurableAccountConfig,
    ) -> Result<ConfigurableAccountConfig> {
        let current = config(
            current.salt,
            current.version,
            current.threshold,
            &current.owners,
        );
        let stored = self.get_config_commitment(account)?;
        if stored.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        let hash = self.storage.keccak256(
            &current
                .commitment_preimage()
                .map_err(|_| ConfigurableAccountError::invalid_config())?,
        )?;
        if stored != hash {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        Ok(current)
    }

    /// Checks `recovery` against `account`'s nonzero stored recovery commitment.
    fn check_recovery_set(
        &mut self,
        account: Address,
        recovery: &IConfigurableAccount::RecoverySet,
    ) -> Result<()> {
        let stored = self.recovery_commitment[account].read()?;
        if stored.is_zero()
            || recovery.owners.len() > MAX_RECOVERY_OWNERS
            || self.storage.keccak256(&recovery_set_preimage(recovery))? != stored
        {
            return Err(ConfigurableAccountError::recovery_not_configured().into());
        }
        Ok(())
    }

    /// Charges and verifies one primitive approval over `digest`, returning its signer.
    fn recover_approval(&mut self, digest: B256, signature: &[u8]) -> Result<Option<Address>> {
        let Ok(signature) = PrimitiveSignature::from_bytes(signature) else {
            return Ok(None);
        };
        self.storage.deduct_gas(signature.base_verification_gas())?;
        Ok(signature.recover_signer(&digest).ok())
    }

    /// Recovery parameters an owner update must preserve, read only once TIP-1183 is active.
    pub(super) fn recovery_params_for_update(&self, account: Address) -> Result<RecoveryParams> {
        if !self.storage.spec().is_t16() {
            return Ok(RecoveryParams::default());
        }
        self.recovery_params[account].read()
    }

    pub(super) fn set_recovery_set(
        &mut self,
        sender: Address,
        current: &IConfigurableAccount::ConfigurableAccountConfig,
        recovery: IConfigurableAccount::RecoverySet,
    ) -> Result<()> {
        // Same authority as updateConfig: only the account of the outer owner quorum.
        if sender.is_zero() || self.directly_authorized_account.t_read()? != sender {
            return Err(
                ConfigurableAccountError::unauthorized_configurable_account_caller().into(),
            );
        }
        let current = self.current_config(sender, current)?;
        let max_weight = validate_recovery_set(sender, &current, &recovery)
            .ok_or_else(ConfigurableAccountError::invalid_recovery_set)?;
        let params = self.recovery_params[sender].read()?;
        let epoch = params
            .epoch
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::invalid_recovery_set)?;
        let commitment = if recovery.owners.is_empty() {
            B256::ZERO
        } else {
            self.storage.keccak256(&recovery_set_preimage(&recovery))?
        };
        self.recovery_commitment[sender].write(commitment)?;
        self.recovery_params[sender].write(RecoveryParams {
            epoch,
            cancel_threshold: recovery.cancelThreshold,
            max_weight,
        })?;
        self.emit_event(ConfigurableAccountEvent::recovery_set_updated(
            sender,
            epoch,
            commitment,
            recovery.cancelThreshold,
            recovery.owners,
        ))
    }

    pub(super) fn request_recovery(
        &mut self,
        call: IConfigurableAccount::requestRecoveryCall,
    ) -> Result<u64> {
        let account = call.account;
        let current = self.current_config(account, &call.current)?;
        self.check_recovery_set(account, &call.recovery)?;
        let delay = find_recovery_owner(&call.recovery, call.owner)
            .ok_or_else(ConfigurableAccountError::not_recovery_owner)?
            .delay;
        if call.target.is_zero() {
            return Err(ConfigurableAccountError::invalid_recovery_target().into());
        }
        let params = self.recovery_params[account].read()?;
        let record = self.recovery_requests[account][call.owner].read()?;
        if record.is_live(current.version, params.epoch) {
            return Err(ConfigurableAccountError::recovery_exists().into());
        }
        let digest = self.storage.keccak256(&request_preimage(
            self.storage.chain_id(),
            account,
            call.owner,
            current.version,
            params.epoch,
            record.nonce,
            call.target,
        ))?;
        if self.recover_approval(digest, &call.signature)? != Some(call.owner) {
            return Err(ConfigurableAccountError::invalid_recovery_signature().into());
        }
        let now = self.storage.timestamp().saturating_to::<u64>();
        let activates_at = now
            .checked_add(u64::from(delay))
            .ok_or_else(ConfigurableAccountError::invalid_recovery_set)?;
        let nonce = record
            .nonce
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::recovery_exists)?;
        self.recovery_requests[account][call.owner].write(RecoveryRequest {
            version: current.version,
            epoch: params.epoch,
            activates_at,
            nonce,
            target: call.target,
        })?;
        self.emit_event(ConfigurableAccountEvent::recovery_requested(
            account,
            call.owner,
            call.target,
            current.version,
            params.epoch,
            activates_at,
            nonce,
        ))?;
        Ok(activates_at)
    }

    pub(super) fn cancel_recovery(
        &mut self,
        sender: Address,
        call: IConfigurableAccount::cancelRecoveryCall,
    ) -> Result<()> {
        let account = call.account;
        let current = self.current_config(account, &call.current)?;
        let params = self.recovery_params[account].read()?;
        let mut record = self.recovery_requests[account][call.owner].read()?;
        if !record.is_live(current.version, params.epoch) {
            return Err(ConfigurableAccountError::no_recovery().into());
        }
        if call.approvals.is_empty() {
            // The account's own outer quorum, as for updateConfig.
            if sender != account || self.directly_authorized_account.t_read()? != account {
                return Err(
                    ConfigurableAccountError::unauthorized_configurable_account_caller().into(),
                );
            }
        } else {
            let digest = self.storage.keccak256(&cancel_preimage(
                self.storage.chain_id(),
                account,
                call.owner,
                current.version,
                params.epoch,
                record.nonce,
            ))?;
            let weight = self.owner_approval_weight(&current, digest, &call.approvals)?;
            if weight < u16::from(params.cancel_threshold) {
                return Err(ConfigurableAccountError::invalid_recovery_approval().into());
            }
        }
        record.activates_at = 0;
        record.nonce = record
            .nonce
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::no_recovery)?;
        self.recovery_requests[account][call.owner].write(record)?;
        self.emit_event(ConfigurableAccountEvent::recovery_cancelled(
            account,
            call.owner,
            current.version,
            record.nonce,
        ))
    }

    /// Sums the weights of ascending owner approvals of `current` over `digest`.
    fn owner_approval_weight(
        &mut self,
        current: &ConfigurableAccountConfig,
        digest: B256,
        approvals: &[Bytes],
    ) -> Result<u16> {
        if approvals.len() > MAX_CONFIGURABLE_ACCOUNT_SIGNATURES {
            return Err(ConfigurableAccountError::invalid_recovery_approval().into());
        }
        let mut previous: Option<Address> = None;
        let mut weight = 0u16;
        for approval in approvals {
            let signer = self
                .recover_approval(digest, approval)?
                .filter(|signer| previous.is_none_or(|previous| previous < *signer))
                .ok_or_else(ConfigurableAccountError::invalid_recovery_approval)?;
            previous = Some(signer);
            weight += u16::from(
                current
                    .owner_weight(signer)
                    .ok_or_else(ConfigurableAccountError::invalid_recovery_approval)?,
            );
        }
        Ok(weight)
    }

    pub(super) fn apply_recovery(
        &mut self,
        call: IConfigurableAccount::applyRecoveryCall,
    ) -> Result<()> {
        let account = call.account;
        let current = self.current_config(account, &call.current)?;
        self.check_recovery_set(account, &call.recovery)?;
        let owner_weight = find_recovery_owner(&call.recovery, call.owner)
            .ok_or_else(ConfigurableAccountError::not_recovery_owner)?
            .weight;
        let params = self.recovery_params[account].read()?;
        let record = self.recovery_requests[account][call.owner].read()?;
        if !record.is_live(current.version, params.epoch) {
            return Err(ConfigurableAccountError::no_recovery().into());
        }
        let now = self.storage.timestamp().saturating_to::<u64>();
        if !record.is_ready(current.version, params.epoch, now) {
            return Err(ConfigurableAccountError::recovery_not_ready().into());
        }

        let version = current
            .version
            .checked_add(1)
            .ok_or_else(ConfigurableAccountError::invalid_config)?;
        let next = config(current.salt, version, call.threshold, &call.owners);
        next.validate_for_account(account)?;
        let hash = self.storage.keccak256(&next.commitment_preimage()?)?;
        if hash.is_zero() {
            return Err(ConfigurableAccountError::invalid_config().into());
        }
        if hash != record.target {
            return Err(ConfigurableAccountError::recovery_target_mismatch().into());
        }
        if !satisfies_recovery_constraints(&next, &params) {
            return Err(ConfigurableAccountError::recovery_constraint_violated().into());
        }

        if call.approvals.len() > MAX_CONFIGURABLE_ACCOUNT_SIGNATURES {
            return Err(ConfigurableAccountError::invalid_recovery_approval().into());
        }
        let digest = self.storage.keccak256(&apply_preimage(
            self.storage.chain_id(),
            account,
            current.version,
            params.epoch,
            record.target,
        ))?;
        let mut weight = u16::from(owner_weight);
        let mut previous: Option<Address> = None;
        for approval in &call.approvals {
            let signer = self
                .recover_approval(digest, approval)?
                .filter(|signer| {
                    *signer != call.owner && previous.is_none_or(|previous| previous < *signer)
                })
                .ok_or_else(ConfigurableAccountError::invalid_recovery_approval)?;
            previous = Some(signer);
            let signer_weight = match current.owner_weight(signer) {
                Some(signer_weight) => signer_weight,
                None => {
                    // Another recovery owner joins only with its own ready request for this target.
                    let entry = find_recovery_owner(&call.recovery, signer)
                        .ok_or_else(ConfigurableAccountError::invalid_recovery_approval)?;
                    let joined = self.recovery_requests[account][signer].read()?;
                    if !joined.is_ready(current.version, params.epoch, now)
                        || joined.target != record.target
                    {
                        return Err(ConfigurableAccountError::invalid_recovery_approval().into());
                    }
                    entry.weight
                }
            };
            weight += u16::from(signer_weight);
        }
        if weight < u16::from(current.threshold) {
            return Err(ConfigurableAccountError::recovery_weight_below_threshold().into());
        }

        // The version bump ends every live request, including this one.
        self.storage
            .set_config_commitment(account, hash, ConfigCommitmentWriteGas::Precompile)?;
        self.emit_event(
            ConfigurableAccountEvent::configurable_account_config_updated(
                account,
                next.salt,
                version,
                call.threshold,
                call.owners,
            ),
        )?;
        self.emit_event(ConfigurableAccountEvent::recovery_applied(
            account,
            call.owner,
            record.target,
            version,
        ))
    }

    pub(super) fn get_recovery_set(
        &self,
        account: Address,
    ) -> Result<IConfigurableAccount::getRecoverySetReturn> {
        let params = self.recovery_params[account].read()?;
        Ok(IConfigurableAccount::getRecoverySetReturn {
            commitment: self.recovery_commitment[account].read()?,
            cancelThreshold: params.cancel_threshold,
            maxWeight: params.max_weight,
            epoch: params.epoch,
        })
    }

    pub(super) fn get_recovery_request(
        &self,
        account: Address,
        owner: Address,
    ) -> Result<IConfigurableAccount::getRecoveryRequestReturn> {
        let record = self.recovery_requests[account][owner].read()?;
        Ok(IConfigurableAccount::getRecoveryRequestReturn {
            version: record.version,
            epoch: record.epoch,
            activatesAt: record.activates_at,
            nonce: record.nonce,
            target: record.target,
        })
    }
}
