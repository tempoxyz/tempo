pub mod dispatch;

use crate::{
    SIGNATURE_VERIFIER_ADDRESS,
    account_keychain::{AccountKeychain, AuthorizedKey},
    configurable_account::{valid_account, valid_account_code},
    error::{Result, TempoPrecompileError},
    storage::account_config_commitment,
};
use alloy::primitives::{Address, B256};
use tempo_contracts::precompiles::SignatureVerifierError;
use tempo_precompiles_macros::contract;
use tempo_primitives::transaction::{
    ConfigurableAccountSignature, SignatureType,
    tt_signature::{AccountSignature, KeychainSignature, PrimitiveSignature, TempoSignature},
};
use tracing::trace;

pub use dispatch::MAX_CALLDATA_LEN;

#[contract(addr = SIGNATURE_VERIFIER_ADDRESS)]
pub struct SignatureVerifier {}

impl SignatureVerifier {
    pub fn initialize(&mut self) -> Result<()> {
        self.__initialize()
    }

    pub fn recover(&self, hash: B256, signature: &[u8]) -> Result<Address> {
        // Parse and validate signature (handles size checks + type disambiguation).
        let sig = PrimitiveSignature::from_bytes(signature)
            .map_err(|_| SignatureVerifierError::invalid_format())?;
        self.recover_primitive(hash, &sig)
    }

    fn recover_primitive(&self, hash: B256, sig: &PrimitiveSignature) -> Result<Address> {
        // Charge verification gas before performing verification.
        self.storage.deduct_gas(sig.base_verification_gas())?;

        // Verify and recover signer.
        sig.recover_signer(&hash)
            .map_err(|_| SignatureVerifierError::invalid_signature().into())
    }

    /// Returns whether `signature` is an active access-key signature for `account`.
    ///
    /// From T14, `false` when a primitive inner signature's key ID has a nonzero configuration
    /// commitment (TIP-1113), even under a stored grant, or when the inner signature type differs
    /// from the stored key type.
    pub fn verify_keychain(&self, account: Address, hash: B256, signature: &[u8]) -> Result<bool> {
        let sig = TempoSignature::from_bytes(signature)
            .map_err(|_| SignatureVerifierError::invalid_format())?;
        if self.storage.spec().is_t14()
            && let Some(keychain_sig) = sig.as_keychain()
            && let Some(delegate) = keychain_sig.signature.as_configurable_account()
        {
            if keychain_sig.user_address != account {
                return Ok(false);
            }
            let signing_hash = KeychainSignature::signing_hash(hash, account);
            let Some(commitment) =
                self.verify_configurable_signature(delegate.account(), signing_hash, delegate)?
            else {
                return Ok(false);
            };
            let Some(key) = self.active_key(account, delegate.account(), None)? else {
                return Ok(false);
            };
            return AccountKeychain::accepts_signature_type(
                &key,
                SignatureType::ConfigurableAccount.into(),
                || Ok(!commitment.is_zero()),
            );
        }
        let recovered = self.recover_keychain_key(hash, &sig)?;
        if recovered.account != account || self.storage.is_retired_root(recovered.key_id)? {
            return Ok(false);
        }

        Ok(self
            .active_key(account, recovered.key_id, Some(recovered.signature_type))?
            .is_some())
    }

    /// Returns whether `signature` is an active admin access-key signature for `account`, or its
    /// root key's.
    ///
    /// From T14, `false` when the recovered key ID has a nonzero configuration commitment
    /// (TIP-1113), including the implicit root of `account` itself, or when the inner signature
    /// type of an access-key signature differs from the stored key type.
    pub fn verify_keychain_admin(
        &self,
        account: Address,
        hash: B256,
        signature: &[u8],
    ) -> Result<bool> {
        let sig = TempoSignature::from_bytes(signature)
            .map_err(|_| SignatureVerifierError::invalid_format())?;
        let recovered = self.recover_keychain_key(hash, &sig)?;
        if recovered.account != account || self.storage.is_retired_root(recovered.key_id)? {
            return Ok(false);
        }

        // The root is implicitly admin without a stored access-key grant.
        if recovered.key_id == account {
            return Ok(true);
        }
        Ok(self
            .active_key(account, recovered.key_id, Some(recovered.signature_type))?
            .is_some_and(|key| key.is_admin))
    }

    /// Returns the active access key, or `None` when the keychain rejects it.
    fn active_key(
        &self,
        account: Address,
        key_id: Address,
        signature_type: Option<SignatureType>,
    ) -> Result<Option<AuthorizedKey>> {
        let timestamp = self.storage.timestamp().saturating_to::<u64>();
        let expected_type = signature_type
            .filter(|_| self.storage.spec().is_t14())
            .map(Into::into);
        match AccountKeychain::new().validate_keychain_authorization(
            account,
            key_id,
            timestamp,
            expected_type,
        ) {
            Ok(key) => Ok(Some(key)),
            Err(err) if err.is_system_error() => Err(err),
            Err(err) => {
                trace!(?err, %account, %key_id, "keychain rejected the key");
                Ok(None)
            }
        }
    }

    fn recover_keychain_key(
        &self,
        hash: B256,
        sig: &TempoSignature,
    ) -> Result<RecoveredKeychainKey> {
        let keychain_sig = sig
            .as_keychain()
            .ok_or_else(SignatureVerifierError::invalid_format)?;

        if keychain_sig.is_legacy() {
            return Err(SignatureVerifierError::invalid_format().into());
        }
        let AccountSignature::Primitive(signature) = &keychain_sig.signature else {
            return Err(SignatureVerifierError::invalid_format().into());
        };

        let signing_hash = KeychainSignature::signing_hash(hash, keychain_sig.user_address);
        let key_id = self.recover_primitive(signing_hash, signature)?;
        Ok(RecoveredKeychainKey {
            account: keychain_sig.user_address,
            key_id,
            signature_type: signature.signature_type(),
        })
    }

    pub(crate) fn verify_configurable_account(
        &self,
        account: Address,
        hash: B256,
        bytes: &[u8],
    ) -> Result<bool> {
        let signature = TempoSignature::from_bytes(bytes).map_err(|error| {
            trace!(%error, "malformed configurable account signature");
            SignatureVerifierError::invalid_format()
        })?;
        let Some(signature) = signature.as_configurable_account() else {
            return Err(SignatureVerifierError::invalid_format().into());
        };
        Ok(self
            .verify_configurable_signature(account, hash, signature)?
            .is_some())
    }

    fn verify_configurable_signature(
        &self,
        account: Address,
        hash: B256,
        signature: &ConfigurableAccountSignature,
    ) -> Result<Option<B256>> {
        let spec = self.storage.spec();
        let (commitment, code_hash) = self.storage.with_account_info(account, |info| {
            Ok((account_config_commitment(info, spec)?, info.code_hash))
        })?;
        let verified = self.verify_configurable_signature_against(
            account,
            hash,
            signature,
            commitment,
            valid_account_code(code_hash, commitment),
        )?;
        Ok(verified.then_some(commitment))
    }

    /// Verifies a configurable account signature for `account` against `commitment`, without
    /// reading the account. A zero `commitment` means the account was unregistered: the signature
    /// must carry its version-0 configuration, whose derivation is charged on top.
    ///
    /// Charges the verification gas first. Returns `false` when the signature names another
    /// account, `account` cannot be configurable, `code_valid` is unset or the configuration
    /// doesn't match `commitment`, and reverts with `InvalidSignature` when the owner approvals
    /// don't reach the threshold.
    pub(crate) fn verify_configurable_signature_against(
        &self,
        account: Address,
        hash: B256,
        signature: &ConfigurableAccountSignature,
        commitment: B256,
        code_valid: bool,
    ) -> Result<bool> {
        let initial_proof_gas = if commitment.is_zero() {
            signature
                .config()
                .derivation_gas()
                .ok_or(TempoPrecompileError::OutOfGas)?
        } else {
            0
        };
        let verification_gas = signature
            .verification_gas()
            .and_then(|gas| gas.checked_add(initial_proof_gas))
            .ok_or(TempoPrecompileError::OutOfGas)?;
        self.storage.deduct_gas(verification_gas)?;
        if signature.account() != account
            || !valid_account(account, self.storage.spec())
            || !code_valid
            || signature.validate_account_commitment(commitment).is_err()
        {
            return Ok(false);
        }

        signature.verify_approvals(hash).map_err(|error| {
            trace!(%error, "invalid configurable account approvals");
            SignatureVerifierError::invalid_signature()
        })?;
        Ok(true)
    }
}

/// The access key a keychain signature was made with, and the account it claims to act for.
struct RecoveredKeychainKey {
    /// Account embedded in the keychain signature.
    account: Address,
    /// Key ID recovered from the inner primitive signature.
    key_id: Address,
    /// Type of the inner primitive signature.
    signature_type: SignatureType,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Precompile, expect_precompile_revert, test_util::with_storage};

    use alloy::{
        primitives::{U256, uint},
        sol_types::SolCall,
    };
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use p256::{ecdsa::SigningKey, elliptic_curve::rand_core::OsRng};
    use sha2::{Digest, Sha256};
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::ISignatureVerifier;
    use tempo_primitives::{
        crypto::mock::webauthn_data,
        transaction::tt_signature::{
            P256_ORDER, P256N_HALF, SIGNATURE_TYPE_KEYCHAIN, SIGNATURE_TYPE_KEYCHAIN_V2,
            SIGNATURE_TYPE_P256, SIGNATURE_TYPE_WEBAUTHN, derive_p256_address, normalize_p256_s,
        },
    };
    use test_case::test_case;

    const SECP256K1_ORDER: U256 =
        uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256);
    const SECP256K1N_HALF: U256 =
        uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

    fn p256_test_key() -> (SigningKey, B256, B256, Address) {
        let signing_key = SigningKey::random(&mut OsRng);
        let encoded = signing_key.verifying_key().to_encoded_point(false);
        let x = B256::from_slice(encoded.x().expect("missing x coord"));
        let y = B256::from_slice(encoded.y().expect("missing y coord"));
        let addr = derive_p256_address(&x, &y);
        (signing_key, x, y, addr)
    }

    fn call_recover_and_verify(hash: B256, sig: &[u8], expected: Address) -> eyre::Result<()> {
        let recover_cd = ISignatureVerifier::recoverCall {
            hash,
            signature: sig.to_vec().into(),
        }
        .abi_encode();
        let out = SignatureVerifier::new().call(&recover_cd, Address::ZERO)?;
        assert_eq!(
            ISignatureVerifier::recoverCall::abi_decode_returns(out.bytes())?,
            expected
        );

        for (signer, want) in [(expected, true), (Address::repeat_byte(0xFE), false)] {
            let verify_cd = ISignatureVerifier::verifyCall {
                signer,
                hash,
                signature: sig.to_vec().into(),
            }
            .abi_encode();
            let out = SignatureVerifier::new().call(&verify_cd, Address::ZERO)?;
            assert_eq!(
                ISignatureVerifier::verifyCall::abi_decode_returns(out.bytes())?,
                want
            );
        }
        Ok(())
    }

    fn assert_both_revert(hash: B256, sig: Vec<u8>, error: SignatureVerifierError) {
        let recover_cd = ISignatureVerifier::recoverCall {
            hash,
            signature: sig.clone().into(),
        }
        .abi_encode();
        expect_precompile_revert(
            &SignatureVerifier::new().call(&recover_cd, Address::ZERO),
            error.clone(),
        );

        let verify_cd = ISignatureVerifier::verifyCall {
            signer: Address::repeat_byte(0xDE),
            hash,
            signature: sig.into(),
        }
        .abi_encode();
        expect_precompile_revert(
            &SignatureVerifier::new().call(&verify_cd, Address::ZERO),
            error,
        );
    }

    fn sign_recover(hash: B256, signature: Vec<u8>) -> Result<Address> {
        SignatureVerifier::new().recover(hash, &signature)
    }

    #[test]
    fn test_verify_secp256k1_valid() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0xAA);
            let sig = signer.sign_hash_sync(&hash)?;
            let sig_bytes = sig.as_bytes().to_vec();
            assert_eq!(sig_bytes.len(), 65);

            let result = sign_recover(hash, sig_bytes)?;
            assert_eq!(result, signer.address());
            Ok(())
        })
    }

    #[test]
    fn test_verify_p256_valid() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signing_key = SigningKey::random(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let encoded = verifying_key.to_encoded_point(false);
            let pub_key_x =
                B256::from_slice(encoded.x().ok_or_else(|| eyre::eyre!("missing x coord"))?);
            let pub_key_y =
                B256::from_slice(encoded.y().ok_or_else(|| eyre::eyre!("missing y coord"))?);
            let expected_address = derive_p256_address(&pub_key_x, &pub_key_y);

            let hash = B256::repeat_byte(0xBB);
            let (signature, _) = signing_key.sign_prehash_recoverable(hash.as_slice())?;
            let r = B256::from_slice(&signature.r().to_bytes());
            let s =
                normalize_p256_s(&signature.s().to_bytes()).expect("p256 crate produces valid s");

            // Build encoded P256 signature: 0x01 || r || s || x || y || prehash(0)
            let mut sig_bytes = Vec::new();
            sig_bytes.push(SIGNATURE_TYPE_P256);
            sig_bytes.extend_from_slice(r.as_slice());
            sig_bytes.extend_from_slice(s.as_slice());
            sig_bytes.extend_from_slice(pub_key_x.as_slice());
            sig_bytes.extend_from_slice(pub_key_y.as_slice());
            sig_bytes.push(0); // pre_hash = false
            assert_eq!(sig_bytes.len(), 130);

            let result = sign_recover(hash, sig_bytes)?;
            assert_eq!(result, expected_address);
            Ok(())
        })
    }

    #[test]
    fn test_verify_empty_signature_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let result = sign_recover(B256::ZERO, vec![]);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_secp256k1_wrong_length_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            // 64 bytes — not 65
            let result = sign_recover(B256::ZERO, vec![0u8; 64]);
            assert!(result.is_err());
            // 66 bytes — not 65
            let result = sign_recover(B256::ZERO, vec![0u8; 66]);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_p256_wrong_length_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            // 0x01 prefix + 128 bytes (should be 129)
            let mut sig = vec![SIGNATURE_TYPE_P256];
            sig.extend_from_slice(&[0u8; 128]);
            let result = sign_recover(B256::ZERO, sig);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_webauthn_too_short_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            // 0x02 prefix + 127 bytes (min is 128)
            let mut sig = vec![SIGNATURE_TYPE_WEBAUTHN];
            sig.extend_from_slice(&[0u8; 127]);
            let result = sign_recover(B256::ZERO, sig);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_webauthn_too_long_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            // 0x02 prefix + 2049 bytes (max is 2048)
            let mut sig = vec![SIGNATURE_TYPE_WEBAUTHN];
            sig.extend_from_slice(&[0u8; 2049]);
            let result = sign_recover(B256::ZERO, sig);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_unknown_type_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let mut sig = vec![0x05];
            sig.extend_from_slice(&[0u8; 129]);
            let result = sign_recover(B256::ZERO, sig);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test]
    fn test_verify_invalid_secp256k1_signature_reverts() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let result = sign_recover(B256::ZERO, vec![0u8; 65]);
            assert!(result.is_err());
            Ok(())
        })
    }

    #[test_case(false)]
    #[test_case(true)]
    fn test_secp256k1_v_normalization_recover_and_verify(raw_v: bool) -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0x11);
            let mut sig = signer.sign_hash_sync(&hash)?.as_bytes().to_vec();
            if raw_v {
                sig[64] -= 27;
            }
            call_recover_and_verify(hash, &sig, signer.address())
        })
    }

    #[test]
    fn test_p256_and_webauthn_recover_and_verify() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let (key, x, y, expected) = p256_test_key();
            let hash = B256::repeat_byte(0x22);

            let (sig, _) = key.sign_prehash_recoverable(hash.as_slice())?;
            let mut p256_sig = Vec::with_capacity(130);
            p256_sig.push(SIGNATURE_TYPE_P256);
            p256_sig.extend_from_slice(&sig.r().to_bytes());
            p256_sig.extend_from_slice(normalize_p256_s(&sig.s().to_bytes()).unwrap().as_slice());
            p256_sig.extend_from_slice(x.as_slice());
            p256_sig.extend_from_slice(y.as_slice());
            p256_sig.push(0);
            call_recover_and_verify(hash, &p256_sig, expected)?;

            let data = webauthn_data(&hash);
            let mut msg = Vec::from(&data[..37]);
            msg.extend_from_slice(&Sha256::digest(&data[37..]));
            let digest = Sha256::digest(&msg);
            let (wsig, _) = key.sign_prehash_recoverable(&digest)?;
            let mut webauthn_sig = Vec::with_capacity(1 + data.len() + 128);
            webauthn_sig.push(SIGNATURE_TYPE_WEBAUTHN);
            webauthn_sig.extend_from_slice(&data);
            webauthn_sig.extend_from_slice(&wsig.r().to_bytes());
            webauthn_sig
                .extend_from_slice(normalize_p256_s(&wsig.s().to_bytes()).unwrap().as_slice());
            webauthn_sig.extend_from_slice(x.as_slice());
            webauthn_sig.extend_from_slice(y.as_slice());
            call_recover_and_verify(hash, &webauthn_sig, expected)
        })
    }

    #[test_case(None)]
    #[test_case(Some(SECP256K1N_HALF + U256::ONE))]
    #[test_case(Some(SECP256K1_ORDER - U256::ONE))]
    fn test_secp256k1_high_s_reverts(boundary_s: Option<U256>) -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0x33);
            let mut sig = signer.sign_hash_sync(&hash)?.as_bytes().to_vec();
            let s = U256::from_be_slice(&sig[32..64]);
            let high_s = boundary_s.unwrap_or_else(|| {
                if s <= SECP256K1N_HALF {
                    sig[64] = if sig[64] == 27 { 28 } else { 27 };
                    SECP256K1_ORDER - s
                } else {
                    s
                }
            });
            sig[32..64].copy_from_slice(&high_s.to_be_bytes::<32>());
            assert_both_revert(hash, sig, SignatureVerifierError::invalid_signature());
            Ok(())
        })
    }

    #[test_case(false, None)]
    #[test_case(false, Some(P256N_HALF + U256::ONE))]
    #[test_case(false, Some(P256_ORDER - U256::ONE))]
    #[test_case(true, None)]
    #[test_case(true, Some(P256N_HALF + U256::ONE))]
    #[test_case(true, Some(P256_ORDER - U256::ONE))]
    fn test_p256_and_webauthn_high_s_reverts(
        webauthn: bool,
        boundary_s: Option<U256>,
    ) -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let (key, x, y, _) = p256_test_key();
            let hash = B256::repeat_byte(0x44);
            let (data, digest) = if webauthn {
                let data = webauthn_data(&hash);
                let mut msg = Vec::from(&data[..37]);
                msg.extend_from_slice(&Sha256::digest(&data[37..]));
                (Some(data), B256::from_slice(&Sha256::digest(&msg)))
            } else {
                (None, hash)
            };
            let (raw, _) = key.sign_prehash_recoverable(digest.as_slice())?;
            let s_val = U256::from_be_slice(&raw.s().to_bytes());
            let low_s = if s_val > P256N_HALF {
                P256_ORDER - s_val
            } else {
                s_val
            };
            let high_s = boundary_s.unwrap_or(P256_ORDER - low_s).to_be_bytes::<32>();

            let mut sig = Vec::new();
            if let Some(data) = data {
                sig.push(SIGNATURE_TYPE_WEBAUTHN);
                sig.extend_from_slice(&data);
                sig.extend_from_slice(&raw.r().to_bytes());
                sig.extend_from_slice(&high_s);
                sig.extend_from_slice(x.as_slice());
                sig.extend_from_slice(y.as_slice());
            } else {
                sig.push(SIGNATURE_TYPE_P256);
                sig.extend_from_slice(&raw.r().to_bytes());
                sig.extend_from_slice(&high_s);
                sig.extend_from_slice(x.as_slice());
                sig.extend_from_slice(y.as_slice());
                sig.push(0);
            }
            assert_both_revert(hash, sig, SignatureVerifierError::invalid_signature());
            Ok(())
        })
    }

    #[test_case(vec![])]
    #[test_case(vec![0x01])]
    #[test_case(vec![0x05; 64])]
    #[test_case(vec![0x05; 66])]
    #[test_case([vec![SIGNATURE_TYPE_P256], vec![0; 128]].concat())]
    #[test_case([vec![SIGNATURE_TYPE_P256], vec![0; 130]].concat())]
    #[test_case([vec![SIGNATURE_TYPE_WEBAUTHN], vec![0; 127]].concat())]
    #[test_case([vec![SIGNATURE_TYPE_WEBAUTHN], vec![0; 2049]].concat())]
    #[test_case([vec![0x00], vec![1; 65]].concat())]
    #[test_case([vec![0x05], vec![1; 65]].concat())]
    #[test_case([vec![0x80], vec![1; 65]].concat())]
    #[test_case([vec![0xFF], vec![1; 65]].concat())]
    fn test_bad_size_and_unknown_type_revert_invalid_format(sig: Vec<u8>) {
        with_storage(TempoHardfork::T3, || {
            assert_both_revert(
                B256::repeat_byte(0x55),
                sig,
                SignatureVerifierError::invalid_format(),
            );
        });
    }

    #[test_case(SIGNATURE_TYPE_KEYCHAIN)]
    #[test_case(SIGNATURE_TYPE_KEYCHAIN_V2)]
    fn test_keychain_prefixes_revert_invalid_format(prefix: u8) -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0x66);
            let inner = signer.sign_hash_sync(&hash)?.as_bytes();
            let mut sig = vec![prefix];
            sig.extend_from_slice(signer.address().as_slice());
            sig.extend_from_slice(&inner);
            assert_both_revert(hash, sig, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }

    #[test]
    fn test_garbage_p256_and_webauthn_revert_invalid_signature() {
        with_storage(TempoHardfork::T3, || {
            let (_, x, y, _) = p256_test_key();
            let hash = B256::repeat_byte(0x77);
            let mut p256 = vec![SIGNATURE_TYPE_P256];
            p256.extend_from_slice(&[0x11; 64]);
            p256.extend_from_slice(x.as_slice());
            p256.extend_from_slice(y.as_slice());
            p256.push(0);
            assert_both_revert(hash, p256, SignatureVerifierError::invalid_signature());

            let data = webauthn_data(&hash);
            let mut webauthn = vec![SIGNATURE_TYPE_WEBAUTHN];
            webauthn.extend_from_slice(&data);
            webauthn.extend_from_slice(&[0x22; 64]);
            webauthn.extend_from_slice(x.as_slice());
            webauthn.extend_from_slice(y.as_slice());
            assert_both_revert(hash, webauthn, SignatureVerifierError::invalid_signature());
        });
    }
}
