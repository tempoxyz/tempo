//! Provides [`ValidatorConfig`] which builds the keccak256 message preimages expected by
//! `addValidator` and `rotateValidator`, and verifies ed25519 signatures over them.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

use std::net::{IpAddr, SocketAddr};

use alloy_primitives::{Address, B256, Keccak256, keccak256};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Verifier as _, ed25519,
    ml_dsa::{self, MlDsa65},
};
use tempo_contracts::precompiles::{VALIDATOR_CONFIG_V2_ADDRESS, VALIDATOR_CONFIG_V3_ADDRESS};
use tempo_precompiles::{
    validator_config_v2::{VALIDATOR_NS_ADD, VALIDATOR_NS_ROTATE},
    validator_config_v3::{VALIDATOR_V3_NS_ADD, VALIDATOR_V3_NS_MIGRATE, VALIDATOR_V3_NS_ROTATE},
};

#[derive(Debug, thiserror::Error)]
pub enum ValidatorConfigError {
    #[error("invalid ed25519 public key")]
    InvalidPublicKey,
    #[error("invalid ed25519 signature")]
    InvalidSignature,
    #[error("signature verification failed")]
    SignatureVerificationFailed,
}
pub struct ValidatorConfig {
    pub chain_id: u64,
    pub validator_address: Address,
    pub public_key: B256,
    pub ingress: SocketAddr,
    pub egress: IpAddr,
}

impl ValidatorConfig {
    /// Returns the base hasher with the common preimage fields:
    /// `chainId || contractAddr || validatorAddr || len(ingress) || ingress || len(egress) || egress`.
    fn base_hasher(&self) -> Keccak256 {
        let ingress = self.ingress.to_string();
        let ingress_length = u8::try_from(ingress.len()).expect("ingress length must fit u8");

        let egress = self.egress.to_string();
        let egress_length = u8::try_from(egress.len()).expect("egress length must fit u8");

        let mut hasher = Keccak256::new();
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
        hasher.update(self.validator_address.as_slice());
        hasher.update([ingress_length]);
        hasher.update(ingress.as_bytes());
        hasher.update([egress_length]);
        hasher.update(egress.as_bytes());
        hasher
    }

    /// Returns the message hash for `addValidator`
    pub fn add_validator_message_hash(&self, fee_recipient: Address) -> B256 {
        let mut hasher = self.base_hasher();
        hasher.update(fee_recipient.as_slice());
        hasher.finalize()
    }

    /// Returns the message hash for `rotateValidator`
    pub fn rotate_validator_message_hash(&self) -> B256 {
        self.base_hasher().finalize()
    }

    /// Verifies that `signature` is a valid `addValidator` ed25519 signature.
    pub fn check_add_validator_signature(
        &self,
        fee_recipient: Address,
        signature: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let message = self.add_validator_message_hash(fee_recipient);
        self.check_signature(VALIDATOR_NS_ADD, &message, signature)
    }

    /// Verifies that `signature` is a valid `rotateValidator` ed25519 signature.
    pub fn check_rotate_validator_signature(
        &self,
        signature: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let message = self.rotate_validator_message_hash();
        self.check_signature(VALIDATOR_NS_ROTATE, &message, signature)
    }

    fn check_signature(
        &self,
        namespace: &[u8],
        message: &B256,
        signature: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let public_key =
            ed25519::PublicKey::decode(commonware_codec::Copying(self.public_key.as_slice()))
                .map_err(|_| ValidatorConfigError::InvalidPublicKey)?;
        let sig = ed25519::Signature::decode(commonware_codec::Copying(signature))
            .map_err(|_| ValidatorConfigError::InvalidSignature)?;
        if !public_key.verify(namespace, message.as_slice(), &sig) {
            return Err(ValidatorConfigError::SignatureVerificationFailed);
        }
        Ok(())
    }
}

/// Message preimage builder and signature verifier for post-quantum `ValidatorConfigV3`.
pub struct ValidatorConfigV3 {
    pub chain_id: u64,
    pub validator_address: Address,
    pub public_key: B256,
    pub ml_dsa_public_key: ml_dsa::PublicKey<MlDsa65>,
    pub ingress: SocketAddr,
    pub egress: IpAddr,
}

impl ValidatorConfigV3 {
    fn base_hasher(&self) -> Keccak256 {
        let ingress = self.ingress.to_string();
        let ingress_length = u8::try_from(ingress.len()).expect("ingress length must fit u8");
        let egress = self.egress.to_string();
        let egress_length = u8::try_from(egress.len()).expect("egress length must fit u8");
        let ml_dsa_pk_hash = keccak256(self.ml_dsa_public_key.encode());

        let mut hasher = Keccak256::new();
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(self.validator_address.as_slice());
        hasher.update([ingress_length]);
        hasher.update(ingress.as_bytes());
        hasher.update([egress_length]);
        hasher.update(egress.as_bytes());
        hasher.update(ml_dsa_pk_hash.as_slice());
        hasher
    }

    pub fn add_validator_message_hash(&self, fee_recipient: Address) -> B256 {
        let mut hasher = self.base_hasher();
        hasher.update(fee_recipient.as_slice());
        hasher.finalize()
    }

    pub fn rotate_validator_message_hash(&self) -> B256 {
        self.base_hasher().finalize()
    }

    pub fn migrate_validator_message_hash(&self) -> B256 {
        let ml_dsa_pk_hash = keccak256(self.ml_dsa_public_key.encode());
        let mut hasher = Keccak256::new();
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(VALIDATOR_CONFIG_V3_ADDRESS.as_slice());
        hasher.update(self.validator_address.as_slice());
        hasher.update(self.public_key.as_slice());
        hasher.update(ml_dsa_pk_hash.as_slice());
        hasher.finalize()
    }

    pub fn check_add_validator_signatures(
        &self,
        fee_recipient: Address,
        ed25519_sig: &[u8],
        ml_dsa_sig: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let message = self.add_validator_message_hash(fee_recipient);
        self.check_both(VALIDATOR_V3_NS_ADD, &message, ed25519_sig, ml_dsa_sig)
    }

    pub fn check_rotate_validator_signatures(
        &self,
        ed25519_sig: &[u8],
        ml_dsa_sig: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let message = self.rotate_validator_message_hash();
        self.check_both(VALIDATOR_V3_NS_ROTATE, &message, ed25519_sig, ml_dsa_sig)
    }

    pub fn check_migrate_validator_signature(
        &self,
        ml_dsa_sig: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let message = self.migrate_validator_message_hash();
        let pq_sig = ml_dsa::Signature::<MlDsa65>::decode(commonware_codec::Copying(ml_dsa_sig))
            .map_err(|_| ValidatorConfigError::InvalidSignature)?;
        if !self
            .ml_dsa_public_key
            .verify(VALIDATOR_V3_NS_MIGRATE, message.as_slice(), &pq_sig)
        {
            return Err(ValidatorConfigError::SignatureVerificationFailed);
        }
        Ok(())
    }

    fn check_both(
        &self,
        namespace: &[u8],
        message: &B256,
        ed25519_sig: &[u8],
        ml_dsa_sig: &[u8],
    ) -> Result<(), ValidatorConfigError> {
        let ed_pk =
            ed25519::PublicKey::decode(commonware_codec::Copying(self.public_key.as_slice()))
                .map_err(|_| ValidatorConfigError::InvalidPublicKey)?;
        let ed_sig = ed25519::Signature::decode(commonware_codec::Copying(ed25519_sig))
            .map_err(|_| ValidatorConfigError::InvalidSignature)?;
        if !ed_pk.verify(namespace, message.as_slice(), &ed_sig) {
            return Err(ValidatorConfigError::SignatureVerificationFailed);
        }
        let pq_sig = ml_dsa::Signature::<MlDsa65>::decode(commonware_codec::Copying(ml_dsa_sig))
            .map_err(|_| ValidatorConfigError::InvalidSignature)?;
        if !self
            .ml_dsa_public_key
            .verify(namespace, message.as_slice(), &pq_sig)
        {
            return Err(ValidatorConfigError::SignatureVerificationFailed);
        }
        Ok(())
    }
}
