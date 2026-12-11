use super::SignatureVerifier;
use crate::{Precompile, charge_input_cost, dispatch, view};
use alloy::{primitives::Address, sol_types::SolCall};
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::{ISignatureVerifier, SignatureVerifierError};
use tempo_primitives::MAX_WEBAUTHN_SIGNATURE_LENGTH;

/// Maximum valid calldata size: `verify(address,bytes32,bytes)` with a WebAuthn signature is the
/// worst case. ABI encoding pads the dynamic `bytes` field independently, so only round the
/// dynamic portion: selector(4) + args(4×32) + padded_sig_bytes.
pub const MAX_CALLDATA_LEN: usize =
    4 + 32 * 4 + (MAX_WEBAUTHN_SIGNATURE_LENGTH + 1).next_multiple_of(32);

/// From T16, the maximum `recover` and `verify` calldata size: `verify(address,bytes32,bytes)`
/// with an SLH-DSA signature (`8,036` bytes) fits (TIP-1190). Other selectors keep
/// [`MAX_CALLDATA_LEN`].
const MAX_VERIFIER_RECOVER_CALLDATA: usize = 8_192;

impl Precompile for SignatureVerifier {
    fn call(&mut self, calldata: &[u8], _msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // `verifyConfigurableAccount` and `verifyKeychain` input, which can carry a configurable
        // account signature, is bounded by its decoder and already charged.
        let max_calldata_len = if self.storage.spec().is_t16()
            && [
                ISignatureVerifier::recoverCall::SELECTOR,
                ISignatureVerifier::verifyCall::SELECTOR,
            ]
            .iter()
            .any(|selector| calldata.starts_with(selector))
        {
            MAX_VERIFIER_RECOVER_CALLDATA
        } else {
            MAX_CALLDATA_LEN
        };
        if calldata.len() > max_calldata_len
            && !(self.storage.spec().is_t14()
                && [
                    ISignatureVerifier::verifyConfigurableAccountCall::SELECTOR,
                    ISignatureVerifier::verifyKeychainCall::SELECTOR,
                ]
                .iter()
                .any(|selector| calldata.starts_with(selector)))
        {
            return self
                .storage
                .abi_revert(SignatureVerifierError::invalid_format());
        }

        dispatch!(
            calldata,
            |call| match call {
                ISignatureVerifier::ISignatureVerifierCalls {
                    recover(call) => view(call, |c| self.recover(c.hash, &c.signature)),
                    verify(call) => view(call, |c| {
                        self.recover(c.hash, &c.signature).map(|sig| sig == c.signer)
                    }),
                    #[schedule(since = T6)]
                    verifyKeychain(call) => view(call, |c| {
                        self.verify_keychain(c.account, c.hash, &c.signature)
                    }),
                    #[schedule(since = T6)]
                    verifyKeychainAdmin(call) => view(call, |c| {
                        self.verify_keychain_admin(c.account, c.hash, &c.signature)
                    }),
                    #[schedule(since = T14)]
                    verifyConfigurableAccount(call) => view(call, |c| {
                        self.verify_configurable_account(c.account, c.hash, &c.signature)
                    }),
                }
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Precompile,
        account_keychain::{AccountKeychain, KeyRestrictions, SignatureType},
        expect_precompile_revert,
        test_util::{
            KeychainSetup, assert_full_coverage, check_selector_coverage, revert_bytes,
            with_storage,
        },
    };
    use alloy::{
        primitives::B256,
        sol_types::{SolCall, SolError, SolInterface},
    };
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::{
        ISignatureVerifier, ISignatureVerifier::ISignatureVerifierCalls as ISVCalls,
        UnknownFunctionSelector,
    };
    use tempo_primitives::transaction::tt_signature::{
        KeychainSignature, PrimitiveSignature, TempoSignature,
    };
    use test_case::test_case;

    fn call_verify_keychain(
        account: Address,
        hash: B256,
        signature: Vec<u8>,
    ) -> eyre::Result<bool> {
        let calldata = ISignatureVerifier::verifyKeychainCall {
            account,
            hash,
            signature: signature.into(),
        }
        .abi_encode();

        let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
        let ret = ISignatureVerifier::verifyKeychainCall::abi_decode_returns(output.bytes())?;
        Ok(ret)
    }

    fn call_verify_keychain_admin(
        account: Address,
        hash: B256,
        signature: Vec<u8>,
    ) -> eyre::Result<bool> {
        let calldata = ISignatureVerifier::verifyKeychainAdminCall {
            account,
            hash,
            signature: signature.into(),
        }
        .abi_encode();

        let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
        let ret = ISignatureVerifier::verifyKeychainAdminCall::abi_decode_returns(output.bytes())?;
        Ok(ret)
    }

    fn keychain_signature(
        account: Address,
        key: &PrivateKeySigner,
        hash: B256,
    ) -> eyre::Result<Vec<u8>> {
        let signing_hash = KeychainSignature::signing_hash(hash, account);
        let inner = key.sign_hash_sync(&signing_hash)?;
        Ok(TempoSignature::Keychain(KeychainSignature::new(
            account,
            PrimitiveSignature::Secp256k1(inner),
        ))
        .to_bytes()
        .to_vec())
    }

    #[test]
    fn test_signature_verifier_selector_coverage() -> eyre::Result<()> {
        with_storage(TempoHardfork::T14, || {
            let mut verifier = SignatureVerifier::new();

            let unsupported = check_selector_coverage(
                &mut verifier,
                ISVCalls::SELECTORS,
                "ISignatureVerifier",
                ISVCalls::name_by_selector,
            );

            assert_full_coverage([unsupported]);
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_selector_rejected_before_t6() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let calldata = ISignatureVerifier::verifyKeychainCall {
                account: Address::random(),
                hash: B256::ZERO,
                signature: vec![0u8; 65].into(),
            }
            .abi_encode();

            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            assert!(
                UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok(),
                "verifyKeychain should be selector-gated before T6"
            );
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_admin_selector_rejected_before_t6() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let calldata = ISignatureVerifier::verifyKeychainAdminCall {
                account: Address::random(),
                hash: B256::ZERO,
                signature: vec![0u8; 65].into(),
            }
            .abi_encode();

            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            assert!(
                UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok(),
                "verifyKeychainAdmin should be selector-gated before T6"
            );
            Ok(())
        })
    }

    #[test]
    fn test_verify_returns_true_for_correct_signer() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0xAA);
            let sig = signer.sign_hash_sync(&hash)?;

            let calldata = ISignatureVerifier::verifyCall {
                signer: signer.address(),
                hash,
                signature: sig.as_bytes().into(),
            }
            .abi_encode();

            let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
            let ret = ISignatureVerifier::verifyCall::abi_decode_returns(output.bytes())?;
            assert!(ret, "verify should return true for the correct signer");
            Ok(())
        })
    }

    #[test]
    fn test_verify_returns_false_for_wrong_signer() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0xBB);
            let sig = signer.sign_hash_sync(&hash)?;

            let calldata = ISignatureVerifier::verifyCall {
                signer: Address::random(),
                hash,
                signature: sig.as_bytes().into(),
            }
            .abi_encode();

            let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
            let ret = ISignatureVerifier::verifyCall::abi_decode_returns(output.bytes())?;
            assert!(!ret, "verify should return false for a wrong signer");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_returns_true_for_active_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let access_key = PrivateKeySigner::random();

            KeychainSetup::new(account)
                .key(access_key.address(), KeyRestrictions::unrestricted())
                .apply()?;

            let hash = B256::repeat_byte(0x44);
            let signature = keychain_signature(account, &access_key, hash)?;

            let ret = call_verify_keychain(account, hash, signature)?;
            assert!(ret, "active keychain key should verify");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_returns_false_for_missing_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let access_key = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0x55);
            let signature = keychain_signature(account, &access_key, hash)?;

            let ret = call_verify_keychain(account, hash, signature)?;
            assert!(!ret, "unknown keychain key should not verify");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_returns_false_for_root_key_without_access_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let root = PrivateKeySigner::random();
            let account = root.address();
            let hash = B256::repeat_byte(0x56);
            let signature = keychain_signature(account, &root, hash)?;

            let ret = call_verify_keychain(account, hash, signature)?;
            assert!(
                !ret,
                "root key should not verify as an active access key unless explicitly stored"
            );
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_returns_false_for_account_mismatch() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let access_key = PrivateKeySigner::random();

            KeychainSetup::new(account)
                .key(access_key.address(), KeyRestrictions::unrestricted())
                .apply()?;

            let hash = B256::repeat_byte(0x57);
            let signature = keychain_signature(account, &access_key, hash)?;

            let ret = call_verify_keychain(Address::random(), hash, signature)?;
            assert!(
                !ret,
                "keychain signature should not verify for a different account"
            );
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_admin_returns_true_for_admin_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let admin = PrivateKeySigner::random();

            let mut keychain = AccountKeychain::initialized()?;
            keychain.set_tx_origin(account)?;
            keychain.authorize_admin_key(
                account,
                admin.address(),
                SignatureType::Secp256k1,
                None,
            )?;

            let hash = B256::repeat_byte(0x66);
            let signature = keychain_signature(account, &admin, hash)?;

            let ret = call_verify_keychain_admin(account, hash, signature)?;
            assert!(ret, "active admin keychain key should verify as admin");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_admin_returns_true_for_root_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let root = PrivateKeySigner::random();
            let account = root.address();
            let hash = B256::repeat_byte(0x67);
            let signature = keychain_signature(account, &root, hash)?;

            let ret = call_verify_keychain_admin(account, hash, signature)?;
            assert!(ret, "root keychain key should verify as admin");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_admin_returns_false_for_account_mismatch() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let admin = PrivateKeySigner::random();

            let mut keychain = AccountKeychain::initialized()?;
            keychain.set_tx_origin(account)?;
            keychain.authorize_admin_key(
                account,
                admin.address(),
                SignatureType::Secp256k1,
                None,
            )?;

            let hash = B256::repeat_byte(0x68);
            let signature = keychain_signature(account, &admin, hash)?;

            let ret = call_verify_keychain_admin(Address::random(), hash, signature)?;
            assert!(
                !ret,
                "admin keychain signature should not verify for a different account"
            );
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_admin_returns_false_for_non_admin_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let account = Address::random();
            let access_key = PrivateKeySigner::random();

            KeychainSetup::new(account)
                .key(access_key.address(), KeyRestrictions::unrestricted())
                .apply()?;

            let hash = B256::repeat_byte(0x77);
            let signature = keychain_signature(account, &access_key, hash)?;

            let ret = call_verify_keychain_admin(account, hash, signature)?;
            assert!(!ret, "non-admin keychain key should not verify as admin");
            Ok(())
        })
    }

    #[test]
    fn test_verify_keychain_reverts_for_non_keychain_signature() -> eyre::Result<()> {
        with_storage(TempoHardfork::T6, || {
            let signer = PrivateKeySigner::random();
            let hash = B256::repeat_byte(0x88);
            let sig = signer.sign_hash_sync(&hash)?;

            let calldata = ISignatureVerifier::verifyKeychainCall {
                account: signer.address(),
                hash,
                signature: sig.as_bytes().into(),
            }
            .abi_encode();

            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }

    #[test]
    fn test_oversized_calldata_reverts_with_invalid_format() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let calldata = vec![0u8; MAX_CALLDATA_LEN + 1];
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);

            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }

    #[test]
    fn test_max_webauthn_verify_passes_size_guard() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            let mut sig = vec![0x02u8];
            sig.extend_from_slice(&[0u8; MAX_WEBAUTHN_SIGNATURE_LENGTH]);

            let calldata = ISignatureVerifier::verifyCall {
                signer: Address::ZERO,
                hash: B256::ZERO,
                signature: sig.into(),
            }
            .abi_encode();

            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            // Should NOT be rejected by the size guard, should fail later at signature validation
            assert!(
                SignatureVerifierError::abi_decode(revert_bytes(&result))
                    .map(|e| e != SignatureVerifierError::invalid_format())
                    .unwrap_or(true),
                "max-size WebAuthn calldata was wrongly rejected by size guard"
            );
            Ok(())
        })
    }

    #[test]
    fn test_max_calldata_is_not_rejected() -> eyre::Result<()> {
        with_storage(TempoHardfork::T3, || {
            // Exactly MAX_CALLDATA_LEN bytes should pass the size guard (and fail at ABI
            // decode instead). A zeroed selector is unknown, so we expect an
            // UnknownFunctionSelector revert — not InvalidFormat.
            let calldata = vec![0u8; MAX_CALLDATA_LEN];
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);

            assert!(
                SignatureVerifierError::abi_decode(revert_bytes(&result)).is_err(),
                "should not be an InvalidFormat revert"
            );
            Ok(())
        })
    }
    fn slh_signature(
        seed: u8,
        payload: &tempo_primitives::crypto::SlhDsaPayload,
    ) -> (Address, alloy::primitives::Bytes) {
        use tempo_primitives::{
            crypto::{derive_slh_dsa_128s_address, slh_dsa_test_utils},
            transaction::tt_signature::SlhDsa128sSignature,
        };
        let key = slh_dsa_test_utils::signing_key(seed);
        let public_key = slh_dsa_test_utils::public_key(&key);
        let signature = PrimitiveSignature::SlhDsa128s(SlhDsa128sSignature {
            public_key,
            signature: slh_dsa_test_utils::sign(&key, payload).into(),
        });
        (
            derive_slh_dsa_128s_address(&public_key),
            signature.to_bytes(),
        )
    }

    fn ml_signature(
        seed: u8,
        payload: &tempo_primitives::crypto::SlhDsaPayload,
    ) -> (Address, alloy::primitives::Bytes) {
        use tempo_primitives::{
            crypto::{derive_ml_dsa_87_address, ml_dsa_test_utils},
            transaction::tt_signature::MlDsa87Signature,
        };
        let key = ml_dsa_test_utils::signing_key(seed);
        let public_key = ml_dsa_test_utils::public_key(&key);
        let signature = PrimitiveSignature::MlDsa87(MlDsa87Signature {
            public_key: public_key.clone().into(),
            signature: ml_dsa_test_utils::sign(&key, payload).into(),
        });
        (derive_ml_dsa_87_address(&public_key), signature.to_bytes())
    }

    /// A post-quantum signature helper: the signer address and encoded signature of `payload`.
    type PostQuantumSigner =
        fn(u8, &tempo_primitives::crypto::SlhDsaPayload) -> (Address, alloy::primitives::Bytes);

    #[test_case(slh_signature)]
    #[test_case(ml_signature)]
    fn test_post_quantum_recover_and_verify_from_t16(sign: PostQuantumSigner) -> eyre::Result<()> {
        use tempo_primitives::crypto::SlhDsaPayload;
        with_storage(TempoHardfork::T16, || {
            let hash = B256::repeat_byte(0xA5);
            let (owner, signature) = sign(7, &SlhDsaPayload::message(hash));

            let calldata = ISignatureVerifier::recoverCall {
                hash,
                signature: signature.clone(),
            }
            .abi_encode();
            assert!(calldata.len() > MAX_CALLDATA_LEN);
            let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
            assert_eq!(
                ISignatureVerifier::recoverCall::abi_decode_returns(output.bytes())?,
                owner
            );

            for (signer, expected) in [(owner, true), (Address::random(), false)] {
                let calldata = ISignatureVerifier::verifyCall {
                    signer,
                    hash,
                    signature: signature.clone(),
                }
                .abi_encode();
                let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
                assert_eq!(
                    ISignatureVerifier::verifyCall::abi_decode_returns(output.bytes())?,
                    expected
                );
            }

            // A different hash, or a transaction-context signature, does not recover.
            for (hash, signature) in [
                (B256::ZERO, signature),
                (hash, sign(7, &SlhDsaPayload::tx(hash.as_slice())).1),
            ] {
                let calldata = ISignatureVerifier::recoverCall { hash, signature }.abi_encode();
                let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
                expect_precompile_revert(&result, SignatureVerifierError::invalid_signature());
            }
            Ok(())
        })
    }

    #[test_case(slh_signature)]
    #[test_case(ml_signature)]
    fn test_post_quantum_recover_rejected_before_t16(sign: PostQuantumSigner) -> eyre::Result<()> {
        use tempo_primitives::crypto::SlhDsaPayload;
        with_storage(TempoHardfork::T15, || {
            let hash = B256::repeat_byte(0xA5);
            let (_, signature) = sign(7, &SlhDsaPayload::message(hash));
            let calldata = ISignatureVerifier::recoverCall { hash, signature }.abi_encode();
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());

            // Decoding alone also rejects it before T16.
            let (_, signature) = sign(7, &SlhDsaPayload::message(hash));
            assert!(SignatureVerifier::new().recover(hash, &signature).is_err());
            Ok(())
        })
    }

    #[test]
    fn test_padded_keychain_admin_calldata_reverts_from_t16() -> eyre::Result<()> {
        with_storage(TempoHardfork::T16, || {
            let root = PrivateKeySigner::random();
            let account = root.address();
            let hash = B256::repeat_byte(0x67);
            let signature = keychain_signature(account, &root, hash)?;
            assert!(call_verify_keychain_admin(
                account,
                hash,
                signature.clone()
            )?);

            let mut calldata = ISignatureVerifier::verifyKeychainAdminCall {
                account,
                hash,
                signature: signature.into(),
            }
            .abi_encode();
            assert!(calldata.len() < MAX_CALLDATA_LEN);
            calldata.resize(4_096, 0);
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }

    #[test]
    fn test_oversized_calldata_reverts_from_t16() -> eyre::Result<()> {
        with_storage(TempoHardfork::T16, || {
            let calldata = vec![0u8; MAX_VERIFIER_RECOVER_CALLDATA + 1];
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }
}
