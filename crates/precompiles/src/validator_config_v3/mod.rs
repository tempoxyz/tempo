//! Post-quantum Validator Config V3 precompile — index-canonical, on-chain consensus validator
//! registry storing both Ed25519 identity keys and FIPS 204 ML-DSA-65 signing/P2P keys, with
//! dual proof-of-possession signature verification and live migration from V2.

pub mod dispatch;

pub use tempo_contracts::precompiles::{IValidatorConfigV3, ValidatorConfigV3Error};
use tempo_contracts::precompiles::{VALIDATOR_CONFIG_V3_ADDRESS, ValidatorConfigV3Event};
use tempo_precompiles_macros::{Storable, contract};

use crate::{
    error::Result,
    ip::{IpAddr, IpAddrWithPort, IpParseError, IpWithPortParseError},
    storage::{Handler, Mapping},
    validator_config_v2::ValidatorConfigV2,
};
use alloy::primitives::{Address, B256, Bytes, Keccak256, keccak256};
use commonware_codec::{DecodeExt as _, FixedSize as _};
use commonware_cryptography::{
    Verifier as _,
    ed25519::{PublicKey as Ed25519PublicKey, Signature as Ed25519Signature},
    ml_dsa::{MlDsa65, PublicKey as MlDsaPublicKey, Signature as MlDsaSignature},
};
use tempo_primitives::crypto;
use tracing::trace;

/// Signature namespace for V3 `addValidator` operations.
pub const VALIDATOR_V3_NS_ADD: &[u8] = b"TEMPO_VALIDATOR_CONFIG_V3_ADD_VALIDATOR";
/// Signature namespace for V3 `rotateValidator` operations.
pub const VALIDATOR_V3_NS_ROTATE: &[u8] = b"TEMPO_VALIDATOR_CONFIG_V3_ROTATE_VALIDATOR";
/// Signature namespace for V3 `migrateValidator` operations.
pub const VALIDATOR_V3_NS_MIGRATE: &[u8] = b"TEMPO_VALIDATOR_CONFIG_V3_MIGRATE_VALIDATOR";

/// Distinguishes `addValidator` from `rotateValidator` signatures at the type level.
enum SignatureKind {
    Add { fee_recipient: Address },
    Rotate,
}

/// Contract-level configuration: ownership, initialization state, and V2 migration bookkeeping.
#[derive(Debug, Storable)]
struct Config {
    /// Contract admin address.
    owner: Address,
    /// `true` once the contract is fully initialized (post-migration or direct init).
    is_init: bool,
    /// Block height at which initialization completed.
    init_at_height: u64,
    /// Snapshotted active V2 validator count, captured on the first `migrateValidator` call.
    v2_validator_count: u64,
}

impl Config {
    fn new(owner: Address, is_init: bool, init_at_height: u64) -> Self {
        Self {
            owner,
            is_init,
            init_at_height,
            v2_validator_count: 0,
        }
    }

    fn is_owner(&self, addr: Address) -> bool {
        self.owner == addr
    }

    fn require_init(self) -> Result<Self> {
        if self.is_init {
            return Ok(self);
        }
        Err(ValidatorConfigV3Error::not_initialized())?
    }

    fn require_not_init(self) -> Result<Self> {
        if self.is_init {
            Err(ValidatorConfigV3Error::already_initialized())?
        }
        Ok(self)
    }

    fn require_owner(self, caller: Address) -> Result<Self> {
        if !self.is_owner(caller) {
            Err(ValidatorConfigV3Error::unauthorized())?
        }
        Ok(self)
    }

    fn require_owner_or_validator(self, caller: Address, validator: Address) -> Result<Self> {
        if caller != validator && !self.is_owner(caller) {
            Err(ValidatorConfigV3Error::unauthorized())?
        }
        Ok(self)
    }
}

/// A single entry in the append-only `validators` vector.
#[derive(Debug, Storable)]
struct ValidatorRecord {
    /// Ed25519 identity public key (32 bytes, unique across all records, reserved forever).
    public_key: B256,
    /// ML-DSA-65 consensus and P2P public key (1952 bytes, unique across all records, reserved forever).
    ml_dsa_public_key: Bytes,
    /// Ethereum-style address of the validator (unique among active validators).
    validator_address: Address,
    /// Inbound address for peer connections (`<ip>:<port>`).
    ingress: String,
    /// Outbound IP for firewall whitelisting (`<ip>`).
    egress: String,
    /// Address that receives execution-layer fees for this validator.
    fee_recipient: Address,
    /// Position in the `validators` array.
    index: u64,
    /// 1-indexed position in `active_indices` (0 = not active).
    active_idx: u64,
    /// Block height at which this record was created (or overwritten during rotation).
    added_at_height: u64,
    /// Block height at which this record was deactivated (0 = still active).
    deactivated_at_height: u64,
}

/// Post-quantum Validator Config V3 precompile.
#[contract(addr = VALIDATOR_CONFIG_V3_ADDRESS)]
pub struct ValidatorConfigV3 {
    /// Contract-level config: ownership, initialization state, and migration bookkeeping.
    config: Config,
    /// Append-only array of all validators ever registered (including deactivated snapshots).
    validators: Vec<ValidatorRecord>,
    /// Validator address -> 1-indexed position in `validators` (0 = not found).
    address_to_index: Mapping<Address, u64>,
    /// Ed25519 public key -> 1-indexed position in `validators` (0 = not found).
    pubkey_to_index: Mapping<B256, u64>,
    /// `keccak256(mlDsaPublicKey)` -> 1-indexed position in `validators` (0 = not found).
    ml_dsa_pubkey_to_index: Mapping<B256, u64>,
    /// Epoch at which a network identity rotation is scheduled.
    next_network_identity_rotation_epoch: u64,
    /// Prevents two active validators from sharing the same ingress IP address.
    active_ingress_ips: Mapping<B256, bool>,
    /// Compact list of 1-indexed global positions of currently active validators.
    active_indices: Vec<u64>,
}

impl ValidatorConfigV3 {
    /// Initializes the validator config V3 precompile directly (for fresh PQ networks).
    pub fn initialize(&mut self, owner: Address) -> Result<()> {
        trace!(address = %self.address, %owner, "Initializing validator config v3 precompile");
        self.__initialize()?;

        let config = Config::new(owner, true, self.storage.block_number());
        self.config.write(config)
    }

    pub fn owner(&self) -> Result<Address> {
        self.config.owner.read()
    }

    pub fn get_initialized_at_height(&self) -> Result<u64> {
        self.config.init_at_height.read()
    }

    pub fn is_initialized(&self) -> Result<bool> {
        self.config.is_init.read()
    }

    pub fn validator_count(&self) -> Result<u64> {
        Ok(self.validators.len()? as u64)
    }

    fn get_active_validator(&self, idx: u64) -> Result<ValidatorRecord> {
        if idx >= self.validators.len()? as u64 {
            Err(ValidatorConfigV3Error::validator_not_found())?
        }
        let v = self.validators[idx as usize].read()?;
        if v.deactivated_at_height != 0 {
            Err(ValidatorConfigV3Error::validator_already_deactivated())?
        }
        Ok(v)
    }

    fn read_validator_at(&self, index: u64) -> Result<IValidatorConfigV3::Validator> {
        debug_assert!(index < self.validator_count()?, "OOB index");

        let v = self.validators[index as usize].read()?;
        Ok(IValidatorConfigV3::Validator {
            publicKey: v.public_key,
            mlDsaPublicKey: v.ml_dsa_public_key,
            validatorAddress: v.validator_address,
            ingress: v.ingress,
            egress: v.egress,
            feeRecipient: v.fee_recipient,
            index: v.index,
            addedAtHeight: v.added_at_height,
            deactivatedAtHeight: v.deactivated_at_height,
        })
    }

    pub fn validator_by_index(&self, index: u64) -> Result<IValidatorConfigV3::Validator> {
        if index >= self.validator_count()? {
            Err(ValidatorConfigV3Error::validator_not_found())?
        }
        self.read_validator_at(index)
    }

    pub fn validator_by_address(&self, addr: Address) -> Result<IValidatorConfigV3::Validator> {
        let idx1 = self.address_to_index[addr].read()?;
        if idx1 == 0 {
            Err(ValidatorConfigV3Error::validator_not_found())?
        }
        self.read_validator_at(idx1 - 1)
    }

    pub fn validator_by_public_key(&self, pubkey: B256) -> Result<IValidatorConfigV3::Validator> {
        let idx1 = self.pubkey_to_index[pubkey].read()?;
        if idx1 == 0 {
            Err(ValidatorConfigV3Error::validator_not_found())?
        }
        self.read_validator_at(idx1 - 1)
    }

    pub fn validator_by_ml_dsa_public_key(
        &self,
        ml_dsa_pubkey: &[u8],
    ) -> Result<IValidatorConfigV3::Validator> {
        let hash = keccak256(ml_dsa_pubkey);
        let idx1 = self.ml_dsa_pubkey_to_index[hash].read()?;
        if idx1 == 0 {
            Err(ValidatorConfigV3Error::validator_not_found())?
        }
        self.read_validator_at(idx1 - 1)
    }

    pub fn get_active_validators(&self) -> Result<Vec<IValidatorConfigV3::Validator>> {
        let count = self.active_indices.len()?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let global_idx1 = self.active_indices[i].read()?;
            out.push(self.read_validator_at(global_idx1 - 1)?);
        }
        Ok(out)
    }

    pub fn get_next_network_identity_rotation_epoch(&self) -> Result<u64> {
        self.next_network_identity_rotation_epoch.read()
    }

    fn validate_endpoints<'a>(
        &self,
        ingress: &'a str,
        egress: &'a str,
    ) -> Result<(IpAddrWithPort<'a>, IpAddr<'a>)> {
        let spec = self.storage.spec();
        let parsed_ingress = IpAddrWithPort::parse(ingress, spec).map_err(|err| match err {
            err @ (IpWithPortParseError::TooLong | IpWithPortParseError::Ipv4Mapped) => {
                ValidatorConfigV3Error::invalid_ip(ingress.into(), err.to_string())
            }
            err => ValidatorConfigV3Error::not_ip_port(ingress.into(), err.to_string()),
        })?;

        let parsed_egress = IpAddr::parse(egress, spec).map_err(|err| match err {
            err @ (IpParseError::TooLong | IpParseError::Ipv4Mapped) => {
                ValidatorConfigV3Error::invalid_ip(egress.into(), err.to_string())
            }
            err => ValidatorConfigV3Error::not_ip(egress.into(), err.to_string()),
        })?;

        Ok((parsed_ingress, parsed_egress))
    }

    fn ingress_key(ingress: &str) -> Result<B256> {
        let ingress = ingress
            .parse::<std::net::SocketAddr>()
            .map_err(IpWithPortParseError::from)
            .map_err(|err| {
                ValidatorConfigV3Error::not_ip_port(ingress.to_string(), err.to_string())
            })?;
        let mut hasher = Keccak256::new();
        match ingress {
            std::net::SocketAddr::V4(v4) => {
                hasher.update(v4.ip().octets());
                hasher.update(v4.port().to_be_bytes());
            }
            std::net::SocketAddr::V6(v6) => {
                hasher.update(v6.ip().octets());
                hasher.update(v6.scope_id().to_be_bytes());
                hasher.update(v6.port().to_be_bytes());
            }
        }
        Ok(hasher.finalize())
    }

    fn require_unique_ingress(&self, ingress: &str) -> Result<B256> {
        let ingress_hash = Self::ingress_key(ingress)?;
        if self.active_ingress_ips[ingress_hash].read()? {
            Err(ValidatorConfigV3Error::ingress_already_exists(
                ingress.to_string(),
            ))?
        }
        Ok(ingress_hash)
    }

    fn update_ingress_ip_tracking(&mut self, old_ingress: &str, new_ingress: &str) -> Result<()> {
        let old_ingress_hash = Self::ingress_key(old_ingress)?;
        let new_ingress_hash = Self::ingress_key(new_ingress)?;

        if old_ingress_hash != new_ingress_hash {
            if self.active_ingress_ips[new_ingress_hash].read()? {
                Err(ValidatorConfigV3Error::ingress_already_exists(
                    new_ingress.to_string(),
                ))?
            }
            self.active_ingress_ips[old_ingress_hash].delete()?;
            self.active_ingress_ips[new_ingress_hash].write(true)?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_validator(
        &mut self,
        addr: Address,
        pubkey: B256,
        ml_dsa_pubkey: Bytes,
        ml_dsa_pubkey_hash: B256,
        ingress: String,
        egress: String,
        fee_recipient: Address,
        added_at_height: u64,
        deactivated_at_height: u64,
    ) -> Result<u64> {
        let count = self.validator_count()?;
        let mut active_idx = 0u64;

        if deactivated_at_height == 0 {
            self.active_indices.push(count + 1)?;
            active_idx = self.active_indices.len()? as u64;
        }

        let v = ValidatorRecord {
            public_key: pubkey,
            ml_dsa_public_key: ml_dsa_pubkey,
            validator_address: addr,
            ingress,
            egress,
            fee_recipient,
            index: count,
            active_idx,
            added_at_height,
            deactivated_at_height,
        };

        self.validators.push(v)?;
        self.pubkey_to_index[pubkey].write(count + 1)?;
        self.ml_dsa_pubkey_to_index[ml_dsa_pubkey_hash].write(count + 1)?;
        self.address_to_index[addr].write(count + 1)?;

        Ok(count)
    }

    fn require_new_address(&self, addr: Address) -> Result<()> {
        if addr.is_zero() {
            Err(ValidatorConfigV3Error::invalid_validator_address())?
        }
        let idx1 = self.address_to_index[addr].read()?;
        if idx1 != 0
            && self.validators[(idx1 - 1) as usize]
                .deactivated_at_height
                .read()?
                == 0
        {
            Err(ValidatorConfigV3Error::address_already_has_validator())?
        }
        Ok(())
    }

    fn require_new_pubkey(&self, pubkey: B256) -> Result<()> {
        if pubkey.is_zero() {
            Err(ValidatorConfigV3Error::invalid_public_key())?
        }
        if self.pubkey_to_index[pubkey].read()? != 0 {
            Err(ValidatorConfigV3Error::public_key_already_exists())?
        }
        Ok(())
    }

    fn require_new_ml_dsa_pubkey(
        &self,
        ml_dsa_pubkey: &[u8],
    ) -> Result<(MlDsaPublicKey<MlDsa65>, B256)> {
        if ml_dsa_pubkey.len() != MlDsaPublicKey::<MlDsa65>::SIZE
            || ml_dsa_pubkey.iter().all(|&b| b == 0)
        {
            Err(ValidatorConfigV3Error::invalid_ml_dsa_public_key())?
        }
        let decoded = MlDsaPublicKey::<MlDsa65>::decode(commonware_codec::Copying(ml_dsa_pubkey))
            .map_err(|_| ValidatorConfigV3Error::invalid_ml_dsa_public_key())?;
        let hash = keccak256(ml_dsa_pubkey);
        if self.ml_dsa_pubkey_to_index[hash].read()? != 0 {
            Err(ValidatorConfigV3Error::ml_dsa_public_key_already_exists())?
        }
        Ok((decoded, hash))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_validator_signatures(
        &self,
        kind: SignatureKind,
        pubkey: &B256,
        ed25519_sig: &[u8],
        ml_dsa_pk: &MlDsaPublicKey<MlDsa65>,
        ml_dsa_pk_hash: B256,
        ml_dsa_sig: &[u8],
        validator_address: Address,
        ingress: IpAddrWithPort<'_>,
        egress: IpAddr<'_>,
    ) -> Result<()> {
        let ed_sig = Ed25519Signature::decode(commonware_codec::Copying(ed25519_sig))
            .map_err(|_| ValidatorConfigV3Error::invalid_signature_format())?;
        let pq_sig = MlDsaSignature::<MlDsa65>::decode(commonware_codec::Copying(ml_dsa_sig))
            .map_err(|_| ValidatorConfigV3Error::invalid_ml_dsa_signature_format())?;

        let mut hasher = Keccak256::new();
        hasher.update(self.storage.chain_id().to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(validator_address.as_slice());
        hasher.update([ingress.len()]);
        hasher.update(ingress.as_bytes());
        hasher.update([egress.len()]);
        hasher.update(egress.as_bytes());
        hasher.update(ml_dsa_pk_hash.as_slice());

        let namespace = match kind {
            SignatureKind::Add { fee_recipient } => {
                hasher.update(fee_recipient.as_slice());
                VALIDATOR_V3_NS_ADD
            }
            SignatureKind::Rotate => VALIDATOR_V3_NS_ROTATE,
        };
        let message = hasher.finalize();

        let ed_pk = Ed25519PublicKey::decode(commonware_codec::Copying(pubkey.as_slice()))
            .map_err(|_| ValidatorConfigV3Error::invalid_public_key())?;
        if !crypto::verify_ed25519(&ed_pk, namespace, message.as_slice(), &ed_sig) {
            Err(ValidatorConfigV3Error::invalid_signature())?
        }
        if !ml_dsa_pk.verify(namespace, message.as_slice(), &pq_sig) {
            Err(ValidatorConfigV3Error::invalid_ml_dsa_signature())?
        }

        Ok(())
    }

    fn verify_migration_signature(
        &self,
        validator_address: Address,
        ed25519_pubkey: B256,
        ml_dsa_pk: &MlDsaPublicKey<MlDsa65>,
        ml_dsa_pk_hash: B256,
        ml_dsa_sig: &[u8],
    ) -> Result<()> {
        let pq_sig = MlDsaSignature::<MlDsa65>::decode(commonware_codec::Copying(ml_dsa_sig))
            .map_err(|_| ValidatorConfigV3Error::invalid_ml_dsa_signature_format())?;

        let mut hasher = Keccak256::new();
        hasher.update(self.storage.chain_id().to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(validator_address.as_slice());
        hasher.update(ed25519_pubkey.as_slice());
        hasher.update(ml_dsa_pk_hash.as_slice());
        let message = hasher.finalize();

        if !ml_dsa_pk.verify(VALIDATOR_V3_NS_MIGRATE, message.as_slice(), &pq_sig) {
            Err(ValidatorConfigV3Error::invalid_ml_dsa_signature())?
        }
        Ok(())
    }

    /// Adds a new validator to the V3 registry (owner only).
    pub fn add_validator(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::addValidatorCall,
    ) -> Result<u64> {
        self.config.read()?.require_init()?.require_owner(sender)?;
        self.require_new_pubkey(call.publicKey)?;
        let (ml_dsa_pk, ml_dsa_pk_hash) = self.require_new_ml_dsa_pubkey(&call.mlDsaPublicKey)?;
        self.require_new_address(call.validatorAddress)?;

        let (ingress, egress) = self.validate_endpoints(&call.ingress, &call.egress)?;
        let ingress_hash = self.require_unique_ingress(&call.ingress)?;

        self.verify_validator_signatures(
            SignatureKind::Add {
                fee_recipient: call.feeRecipient,
            },
            &call.publicKey,
            &call.signature,
            &ml_dsa_pk,
            ml_dsa_pk_hash,
            &call.mlDsaSignature,
            call.validatorAddress,
            ingress,
            egress,
        )?;

        let block_height = self.storage.block_number();
        self.active_ingress_ips[ingress_hash].write(true)?;

        let index = self.append_validator(
            call.validatorAddress,
            call.publicKey,
            call.mlDsaPublicKey,
            ml_dsa_pk_hash,
            call.ingress.clone(),
            call.egress.clone(),
            call.feeRecipient,
            block_height,
            0,
        )?;

        self.emit_event(ValidatorConfigV3Event::validator_added(
            index,
            call.validatorAddress,
            call.publicKey,
            ml_dsa_pk_hash,
            call.ingress,
            call.egress,
            call.feeRecipient,
        ))?;

        Ok(index)
    }

    /// Deactivates a validator (owner or validator).
    pub fn deactivate_validator(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::deactivateValidatorCall,
    ) -> Result<()> {
        let v = self.get_active_validator(call.idx)?;
        self.config
            .read()?
            .require_owner_or_validator(sender, v.validator_address)?;

        self.active_ingress_ips[Self::ingress_key(&v.ingress)?].delete()?;

        let block_height = self.storage.block_number();
        self.validators[call.idx as usize]
            .deactivated_at_height
            .write(block_height)?;

        let active_index = (v.active_idx - 1) as usize;
        let last_pos = self.active_indices.len()? - 1;
        if active_index != last_pos {
            let moved_val = self.active_indices[last_pos].read()?;
            self.active_indices[active_index].write(moved_val)?;
            self.validators[(moved_val - 1) as usize]
                .active_idx
                .write((active_index + 1) as u64)?;
        }
        self.active_indices.pop()?;
        self.validators[call.idx as usize].active_idx.write(0)?;

        self.emit_event(ValidatorConfigV3Event::validator_deactivated(
            call.idx,
            v.validator_address,
        ))
    }

    pub fn transfer_ownership(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::transferOwnershipCall,
    ) -> Result<()> {
        if call.newOwner.is_zero() {
            Err(ValidatorConfigV3Error::invalid_owner())?
        }
        let mut config = self.config.read()?.require_init()?.require_owner(sender)?;
        let old_owner = config.owner;
        config.owner = call.newOwner;
        self.config.write(config)?;

        self.emit_event(ValidatorConfigV3Event::ownership_transferred(
            old_owner,
            call.newOwner,
        ))
    }

    pub fn set_network_identity_rotation_epoch(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::setNetworkIdentityRotationEpochCall,
    ) -> Result<()> {
        self.config.read()?.require_init()?.require_owner(sender)?;
        let previous_epoch = self.next_network_identity_rotation_epoch.read()?;
        self.next_network_identity_rotation_epoch
            .write(call.epoch)?;
        self.emit_event(ValidatorConfigV3Event::network_identity_rotation_epoch_set(
            previous_epoch,
            call.epoch,
        ))
    }

    /// Rotates a validator to new Ed25519 + ML-DSA-65 keys (owner or validator).
    pub fn rotate_validator(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::rotateValidatorCall,
    ) -> Result<()> {
        let v = self.get_active_validator(call.idx)?;
        self.config
            .read()?
            .require_init()?
            .require_owner_or_validator(sender, v.validator_address)?;
        self.require_new_pubkey(call.publicKey)?;
        let (ml_dsa_pk, ml_dsa_pk_hash) = self.require_new_ml_dsa_pubkey(&call.mlDsaPublicKey)?;

        let (ingress, egress) = self.validate_endpoints(&call.ingress, &call.egress)?;
        self.require_unique_ingress(&call.ingress)?;

        self.verify_validator_signatures(
            SignatureKind::Rotate,
            &call.publicKey,
            &call.signature,
            &ml_dsa_pk,
            ml_dsa_pk_hash,
            &call.mlDsaSignature,
            v.validator_address,
            ingress,
            egress,
        )?;

        let block_height = self.storage.block_number();
        self.update_ingress_ip_tracking(&v.ingress, &call.ingress)?;

        let old_ml_dsa_pk_hash = keccak256(&v.ml_dsa_public_key);
        let appended_idx = self.validators.len()? as u64;
        let snapshot = ValidatorRecord {
            public_key: v.public_key,
            ml_dsa_public_key: v.ml_dsa_public_key,
            validator_address: v.validator_address,
            ingress: v.ingress,
            egress: v.egress,
            fee_recipient: v.fee_recipient,
            index: appended_idx,
            active_idx: 0,
            added_at_height: v.added_at_height,
            deactivated_at_height: block_height,
        };
        self.validators.push(snapshot)?;

        // Point old keys at the deactivated snapshot so historical lookups remain immutable.
        self.pubkey_to_index[v.public_key].write(appended_idx + 1)?;
        self.ml_dsa_pubkey_to_index[old_ml_dsa_pk_hash].write(appended_idx + 1)?;

        // Update original active slot in-place.
        let mut updated = self.validators[call.idx as usize].read()?;
        updated.public_key = call.publicKey;
        updated.ml_dsa_public_key = call.mlDsaPublicKey;
        updated.ingress = call.ingress.clone();
        updated.egress = call.egress.clone();
        updated.added_at_height = block_height;
        self.validators[call.idx as usize].write(updated)?;

        self.pubkey_to_index[call.publicKey].write(call.idx + 1)?;
        self.ml_dsa_pubkey_to_index[ml_dsa_pk_hash].write(call.idx + 1)?;

        self.emit_event(ValidatorConfigV3Event::validator_rotated(
            call.idx,
            appended_idx,
            v.validator_address,
            v.public_key,
            call.publicKey,
            old_ml_dsa_pk_hash,
            ml_dsa_pk_hash,
            call.ingress,
            call.egress,
            sender,
        ))
    }

    pub fn set_fee_recipient(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::setFeeRecipientCall,
    ) -> Result<()> {
        let mut v = self.get_active_validator(call.idx)?;
        self.config
            .read()?
            .require_init()?
            .require_owner_or_validator(sender, v.validator_address)?;

        v.fee_recipient = call.feeRecipient;
        self.validators[call.idx as usize].write(v)?;

        self.emit_event(ValidatorConfigV3Event::fee_recipient_updated(
            call.idx,
            call.feeRecipient,
            sender,
        ))
    }

    pub fn set_ip_addresses(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::setIpAddressesCall,
    ) -> Result<()> {
        let mut v = self.get_active_validator(call.idx)?;
        self.config
            .read()?
            .require_init()?
            .require_owner_or_validator(sender, v.validator_address)?;

        self.validate_endpoints(&call.ingress, &call.egress)?;
        self.update_ingress_ip_tracking(&v.ingress, &call.ingress)?;

        v.ingress = call.ingress.clone();
        v.egress = call.egress.clone();
        self.validators[call.idx as usize].write(v)?;

        self.emit_event(ValidatorConfigV3Event::ip_addresses_updated(
            call.idx,
            call.ingress,
            call.egress,
            sender,
        ))
    }

    pub fn transfer_validator_ownership(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::transferValidatorOwnershipCall,
    ) -> Result<()> {
        let mut v = self.get_active_validator(call.idx)?;
        self.config
            .read()?
            .require_init()?
            .require_owner_or_validator(sender, v.validator_address)?;
        self.require_new_address(call.newAddress)?;

        let old_address = v.validator_address;
        v.validator_address = call.newAddress;
        self.validators[call.idx as usize].write(v)?;

        self.address_to_index[old_address].delete()?;
        self.address_to_index[call.newAddress].write(call.idx + 1)?;

        self.emit_event(ValidatorConfigV3Event::validator_ownership_transferred(
            call.idx,
            old_address,
            call.newAddress,
            sender,
        ))
    }

    // =========================================================================
    // Migration from ValidatorConfigV2
    // =========================================================================

    fn require_migration_owner(&mut self, caller: Address) -> Result<Config> {
        let mut config = self.config.read()?.require_not_init()?;

        if config.owner.is_zero() {
            let v2 = ValidatorConfigV2::new();
            if !v2.is_initialized()? {
                Err(ValidatorConfigV3Error::empty_v_2_validator_set())?
            }
            config.owner = v2.owner()?;
            let active_count = v2.get_active_validators()?.len() as u64;
            if active_count == 0 {
                Err(ValidatorConfigV3Error::empty_v_2_validator_set())?
            }
            config.v2_validator_count = active_count;
            self.config.write(Config {
                owner: config.owner,
                is_init: false,
                init_at_height: 0,
                v2_validator_count: config.v2_validator_count,
            })?;
        }

        config.require_owner(caller)
    }

    /// Migrates a single active validator from V2 to V3, binding its ML-DSA-65 public key
    /// after verifying an ML-DSA-65 proof-of-possession signature.
    pub fn migrate_validator(
        &mut self,
        sender: Address,
        call: IValidatorConfigV3::migrateValidatorCall,
    ) -> Result<()> {
        let config = self.require_migration_owner(sender)?;
        let v2 = ValidatorConfigV2::new();
        let active_v2 = v2.get_active_validators()?;

        let migrated = self.validator_count()?;
        if migrated >= config.v2_validator_count || call.idx != migrated {
            Err(ValidatorConfigV3Error::invalid_migration_index())?
        }
        let v2_val = active_v2
            .get(call.idx as usize)
            .ok_or_else(ValidatorConfigV3Error::invalid_migration_index)?;

        self.require_new_pubkey(v2_val.publicKey)?;
        let (ml_dsa_pk, ml_dsa_pk_hash) = self.require_new_ml_dsa_pubkey(&call.mlDsaPublicKey)?;
        self.require_new_address(v2_val.validatorAddress)?;
        let ingress_hash = self.require_unique_ingress(&v2_val.ingress)?;

        self.verify_migration_signature(
            v2_val.validatorAddress,
            v2_val.publicKey,
            &ml_dsa_pk,
            ml_dsa_pk_hash,
            &call.mlDsaSignature,
        )?;

        let block_height = self.storage.block_number();
        self.active_ingress_ips[ingress_hash].write(true)?;
        let migrated_idx = self.append_validator(
            v2_val.validatorAddress,
            v2_val.publicKey,
            call.mlDsaPublicKey,
            ml_dsa_pk_hash,
            v2_val.ingress.clone(),
            v2_val.egress.clone(),
            v2_val.feeRecipient,
            block_height,
            0,
        )?;

        self.emit_event(ValidatorConfigV3Event::validator_migrated(
            migrated_idx,
            v2_val.validatorAddress,
            v2_val.publicKey,
            ml_dsa_pk_hash,
        ))
    }

    /// Marks V3 initialized once all snapshotted active V2 validators have been migrated.
    pub fn initialize_if_migrated(&mut self, sender: Address) -> Result<()> {
        let mut config = self.config.read()?.require_not_init()?;
        if config.owner.is_zero() {
            Err(ValidatorConfigV3Error::migration_not_complete())?
        }
        config = config.require_owner(sender)?;
        if self.validator_count()? < config.v2_validator_count {
            Err(ValidatorConfigV3Error::migration_not_complete())?
        }

        let block_height = self.storage.block_number();
        config.is_init = true;
        config.init_at_height = block_height;
        self.config.write(config)?;

        let v2 = ValidatorConfigV2::new();
        self.next_network_identity_rotation_epoch
            .write(v2.get_next_network_identity_rotation_epoch()?)?;

        self.emit_event(ValidatorConfigV3Event::initialized(block_height))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{StorageCtx, hashmap::HashMapStorageProvider};
    use commonware_codec::Encode as _;
    use commonware_cryptography::{
        Signer as _, ed25519::PrivateKey as Ed25519PrivateKey,
        ml_dsa::PrivateKey as MlDsaPrivateKey,
    };

    fn key_pair(seed: u8) -> (Ed25519PrivateKey, MlDsaPrivateKey<MlDsa65>) {
        let ed = Ed25519PrivateKey::decode(commonware_codec::Copying(&[seed; 32][..])).unwrap();
        let pq = MlDsaPrivateKey::<MlDsa65>::decode(commonware_codec::Copying(
            &[seed.wrapping_add(100); 32][..],
        ))
        .unwrap();
        (ed, pq)
    }

    fn sign_v3_add(
        chain_id: u64,
        ed_sk: &Ed25519PrivateKey,
        pq_sk: &MlDsaPrivateKey<MlDsa65>,
        validator_address: Address,
        ingress: &str,
        egress: &str,
        fee_recipient: Address,
    ) -> (Bytes, Bytes) {
        let pq_pk_hash = keccak256(pq_sk.public_key().encode());
        let mut hasher = Keccak256::new();
        hasher.update(chain_id.to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(validator_address.as_slice());
        hasher.update([ingress.len() as u8]);
        hasher.update(ingress.as_bytes());
        hasher.update([egress.len() as u8]);
        hasher.update(egress.as_bytes());
        hasher.update(pq_pk_hash.as_slice());
        hasher.update(fee_recipient.as_slice());
        let msg = hasher.finalize();

        let ed_sig = ed_sk.sign(VALIDATOR_V3_NS_ADD, msg.as_slice());
        let pq_sig = pq_sk.sign(VALIDATOR_V3_NS_ADD, msg.as_slice());
        (ed_sig.encode().into(), pq_sig.encode().into())
    }

    fn sign_v3_rotate(
        chain_id: u64,
        ed_sk: &Ed25519PrivateKey,
        pq_sk: &MlDsaPrivateKey<MlDsa65>,
        validator_address: Address,
        ingress: &str,
        egress: &str,
    ) -> (Bytes, Bytes) {
        let pq_pk_hash = keccak256(pq_sk.public_key().encode());
        let mut hasher = Keccak256::new();
        hasher.update(chain_id.to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(validator_address.as_slice());
        hasher.update([ingress.len() as u8]);
        hasher.update(ingress.as_bytes());
        hasher.update([egress.len() as u8]);
        hasher.update(egress.as_bytes());
        hasher.update(pq_pk_hash.as_slice());
        let msg = hasher.finalize();

        let ed_sig = ed_sk.sign(VALIDATOR_V3_NS_ROTATE, msg.as_slice());
        let pq_sig = pq_sk.sign(VALIDATOR_V3_NS_ROTATE, msg.as_slice());
        (ed_sig.encode().into(), pq_sig.encode().into())
    }

    #[test]
    fn test_v3_add_lookup_rotate_and_reject_bad_pq_sig() {
        let mut storage = HashMapStorageProvider::new(1);
        let chain_id = 1u64;
        StorageCtx::enter(&mut storage, || {
            let owner = Address::repeat_byte(0xAA);
            let val_addr = Address::repeat_byte(0x11);
            let fee_recip = Address::repeat_byte(0xFE);

            let (ed_sk1, pq_sk1) = key_pair(1);
            let ed_pk1 = B256::from_slice(&ed_sk1.public_key().encode());
            let pq_pk1: Bytes = pq_sk1.public_key().encode().into();

            let mut v3 = ValidatorConfigV3::new();
            v3.initialize(owner).unwrap();

            // Reject invalid ML-DSA signature.
            let (ed_sig, mut bad_pq_sig) = sign_v3_add(
                chain_id,
                &ed_sk1,
                &pq_sk1,
                val_addr,
                "192.168.1.1:8000",
                "192.168.1.1",
                fee_recip,
            );
            let mut bad_vec = bad_pq_sig.to_vec();
            bad_vec[0] ^= 0xFF;
            bad_pq_sig = bad_vec.into();
            assert!(
                v3.add_validator(
                    owner,
                    IValidatorConfigV3::addValidatorCall {
                        validatorAddress: val_addr,
                        publicKey: ed_pk1,
                        mlDsaPublicKey: pq_pk1.clone(),
                        ingress: "192.168.1.1:8000".into(),
                        egress: "192.168.1.1".into(),
                        feeRecipient: fee_recip,
                        signature: ed_sig,
                        mlDsaSignature: bad_pq_sig,
                    },
                )
                .is_err()
            );

            // Valid add succeeds and is queryable by both Ed25519 and ML-DSA keys.
            let (ed_sig, pq_sig) = sign_v3_add(
                chain_id,
                &ed_sk1,
                &pq_sk1,
                val_addr,
                "192.168.1.1:8000",
                "192.168.1.1",
                fee_recip,
            );
            let idx = v3
                .add_validator(
                    owner,
                    IValidatorConfigV3::addValidatorCall {
                        validatorAddress: val_addr,
                        publicKey: ed_pk1,
                        mlDsaPublicKey: pq_pk1.clone(),
                        ingress: "192.168.1.1:8000".into(),
                        egress: "192.168.1.1".into(),
                        feeRecipient: fee_recip,
                        signature: ed_sig,
                        mlDsaSignature: pq_sig,
                    },
                )
                .unwrap();
            assert_eq!(idx, 0);

            let by_ed = v3.validator_by_public_key(ed_pk1).unwrap();
            assert_eq!(by_ed.mlDsaPublicKey, pq_pk1);
            let by_pq = v3.validator_by_ml_dsa_public_key(&pq_pk1).unwrap();
            assert_eq!(by_pq.publicKey, ed_pk1);

            // Rotate to fresh independent Ed25519 + ML-DSA-65 keys; historical lookup still resolves old key.
            let (ed_sk2, pq_sk2) = key_pair(2);
            let ed_pk2 = B256::from_slice(&ed_sk2.public_key().encode());
            let pq_pk2: Bytes = pq_sk2.public_key().encode().into();
            let (rot_ed_sig, rot_pq_sig) = sign_v3_rotate(
                chain_id,
                &ed_sk2,
                &pq_sk2,
                val_addr,
                "192.168.1.2:8000",
                "192.168.1.2",
            );
            v3.rotate_validator(
                val_addr,
                IValidatorConfigV3::rotateValidatorCall {
                    idx: 0,
                    publicKey: ed_pk2,
                    mlDsaPublicKey: pq_pk2.clone(),
                    ingress: "192.168.1.2:8000".into(),
                    egress: "192.168.1.2".into(),
                    signature: rot_ed_sig,
                    mlDsaSignature: rot_pq_sig,
                },
            )
            .unwrap();

            assert_eq!(
                v3.validator_by_public_key(ed_pk1).unwrap().mlDsaPublicKey,
                pq_pk1
            );
            assert_eq!(
                v3.validator_by_public_key(ed_pk2).unwrap().mlDsaPublicKey,
                pq_pk2
            );
            assert_eq!(v3.get_active_validators().unwrap().len(), 1);
            assert_eq!(
                v3.get_active_validators().unwrap()[0].mlDsaPublicKey,
                pq_pk2
            );
        });
    }

    #[test]
    fn test_v3_migrate_from_v2() {
        use crate::validator_config_v2::{IValidatorConfigV2, VALIDATOR_NS_ADD};
        use tempo_contracts::precompiles::VALIDATOR_CONFIG_V2_ADDRESS;

        let mut storage = HashMapStorageProvider::new(1);
        let chain_id = 1u64;
        StorageCtx::enter(&mut storage, || {
            let owner = Address::repeat_byte(0xAA);
            let val_addr = Address::repeat_byte(0x22);
            let fee_recip = Address::repeat_byte(0xFE);
            let (ed_sk, pq_sk) = key_pair(7);
            let ed_pk = B256::from_slice(&ed_sk.public_key().encode());
            let pq_pk: Bytes = pq_sk.public_key().encode().into();
            let (ingress, egress) = ("10.0.0.1:8000", "10.0.0.1");

            // Register validator in V2.
            let mut hasher = Keccak256::new();
            hasher.update(chain_id.to_be_bytes());
            hasher.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
            hasher.update(val_addr.as_slice());
            hasher.update([ingress.len() as u8]);
            hasher.update(ingress.as_bytes());
            hasher.update([egress.len() as u8]);
            hasher.update(egress.as_bytes());
            hasher.update(fee_recip.as_slice());
            let v2_sig = ed_sk.sign(VALIDATOR_NS_ADD, hasher.finalize().as_slice());

            let mut v2 = ValidatorConfigV2::new();
            v2.initialize(owner).unwrap();
            v2.add_validator(
                owner,
                IValidatorConfigV2::addValidatorCall {
                    validatorAddress: val_addr,
                    publicKey: ed_pk,
                    ingress: ingress.into(),
                    egress: egress.into(),
                    feeRecipient: fee_recip,
                    signature: v2_sig.encode().into(),
                },
            )
            .unwrap();

            // Migrate V2 validator into V3 with ML-DSA-65 proof-of-possession.
            let pq_pk_hash = keccak256(&pq_pk);
            let mut mhash = Keccak256::new();
            mhash.update(chain_id.to_be_bytes());
            mhash.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
            mhash.update(val_addr.as_slice());
            mhash.update(ed_pk.as_slice());
            mhash.update(pq_pk_hash.as_slice());
            let pq_sig: Bytes = pq_sk
                .sign(VALIDATOR_V3_NS_MIGRATE, mhash.finalize().as_slice())
                .encode()
                .into();

            let mut v3 = ValidatorConfigV3::new();
            v3.migrate_validator(
                owner,
                IValidatorConfigV3::migrateValidatorCall {
                    idx: 0,
                    mlDsaPublicKey: pq_pk.clone(),
                    mlDsaSignature: pq_sig,
                },
            )
            .unwrap();
            v3.initialize_if_migrated(owner).unwrap();

            assert!(v3.is_initialized().unwrap());
            assert_eq!(v3.get_active_validators().unwrap().len(), 1);
            assert_eq!(
                v3.validator_by_public_key(ed_pk).unwrap().mlDsaPublicKey,
                pq_pk
            );
        });
    }
}
