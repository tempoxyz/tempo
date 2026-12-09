use super::SignatureVerifier;
use crate::{Precompile, charge_input_cost, dispatch, view};
use alloy::{primitives::Address, sol_types::SolCall};
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::{ISignatureVerifier, SignatureVerifierError};
use tempo_primitives::{
    MAX_WEBAUTHN_SIGNATURE_LENGTH, transaction::tt_signature::SLH_DSA_128S_SIGNATURE_ENCODED_LENGTH,
};

/// Maximum valid calldata size: `verify(address,bytes32,bytes)` with a WebAuthn signature is the
/// worst case. ABI encoding pads the dynamic `bytes` field independently, so only round the
/// dynamic portion: selector(4) + args(4×32) + padded_sig_bytes.
const MAX_CALLDATA_LEN: usize =
    4 + 32 * 4 + (MAX_WEBAUTHN_SIGNATURE_LENGTH + 1).next_multiple_of(32);

/// From T15, the maximum `recover`, `verify` and `verifyKeychainAdmin` calldata size:
/// `verify(address,bytes32,bytes)` with an SLH-DSA signature (`8,036` bytes) and
/// `verifyKeychainAdmin` with an SLH-DSA keychain signature fit (TIP-1190), and so do the smaller
/// ML-DSA-65 ones (TIP-1193). Other selectors keep [`MAX_CALLDATA_LEN`].
const MAX_VERIFIER_RECOVER_CALLDATA: usize = 8_192;

// `verify(address,bytes32,bytes)`: selector, three head words, the length word and the padded
// SLH-DSA encoding.
const _: () = assert!(
    MAX_VERIFIER_RECOVER_CALLDATA
        >= 4 + 32 * 4 + SLH_DSA_128S_SIGNATURE_ENCODED_LENGTH.next_multiple_of(32)
);

impl Precompile for SignatureVerifier {
    fn call(&mut self, calldata: &[u8], _msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // `verifyConfigurableAccount` and `verifyKeychain` input, which can carry a configurable
        // account signature, is bounded by its decoder and already charged.
        let max_calldata_len = if self.storage.spec().is_t15()
            && [
                ISignatureVerifier::recoverCall::SELECTOR,
                ISignatureVerifier::verifyCall::SELECTOR,
                ISignatureVerifier::verifyKeychainAdminCall::SELECTOR,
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

        // From T15, `verifyKeychainAdmin` input past [`MAX_CALLDATA_LEN`] must be canonically
        // encoded, so the larger bound only admits a longer signature, not trailing bytes.
        if self.storage.spec().is_t15()
            && calldata.len() > MAX_CALLDATA_LEN
            && calldata.starts_with(&ISignatureVerifier::verifyKeychainAdminCall::SELECTOR)
            && !ISignatureVerifier::verifyKeychainAdminCall::abi_decode(calldata)
                .is_ok_and(|call| call.abi_encoded_size() + 4 == calldata.len())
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
    use tempo_primitives::{
        crypto::post_quantum_test_utils,
        transaction::{
            SignatureType as PqType,
            tt_signature::{KeychainSignature, PrimitiveSignature, TempoSignature},
        },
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
    /// The `signature_type` post-quantum signer from `seed` and its encoded signature of `digest`.
    fn pq_signature(
        signature_type: PqType,
        seed: u8,
        digest: &B256,
    ) -> (Address, alloy::primitives::Bytes) {
        (
            post_quantum_test_utils::address(signature_type, seed),
            post_quantum_test_utils::sign(signature_type, seed, digest).to_bytes(),
        )
    }

    #[test_case(PqType::SlhDsa128s; "slh-dsa")]
    #[test_case(PqType::MlDsa65; "ml-dsa")]
    fn test_post_quantum_recover_and_verify_from_t15(signature_type: PqType) -> eyre::Result<()> {
        with_storage(TempoHardfork::T15, || {
            let hash = B256::repeat_byte(0xA5);
            let (owner, signature) = pq_signature(signature_type, 7, &hash);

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
                assert!(calldata.len() <= MAX_VERIFIER_RECOVER_CALLDATA);
                let output = SignatureVerifier::new().call(&calldata, Address::ZERO)?;
                assert_eq!(
                    ISignatureVerifier::verifyCall::abi_decode_returns(output.bytes())?,
                    expected
                );
            }

            // A different hash, or a signature over the hash's hash, does not recover.
            for (hash, signature) in [
                (B256::ZERO, signature),
                (
                    hash,
                    pq_signature(signature_type, 7, &alloy::primitives::keccak256(hash)).1,
                ),
            ] {
                let calldata = ISignatureVerifier::recoverCall { hash, signature }.abi_encode();
                let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
                expect_precompile_revert(&result, SignatureVerifierError::invalid_signature());
            }
            Ok(())
        })
    }

    /// A post-quantum access key's `verifyKeychain` signature for `account`, signing `digest`
    /// (normally `KeychainSignature::signing_hash(hash, account)`).
    fn pq_keychain_signature(
        signature_type: PqType,
        seed: u8,
        account: Address,
        digest: &B256,
    ) -> (Address, Vec<u8>) {
        let inner = post_quantum_test_utils::sign(signature_type, seed, digest);
        (
            post_quantum_test_utils::address(signature_type, seed),
            TempoSignature::Keychain(KeychainSignature::new(account, inner))
                .to_bytes()
                .to_vec(),
        )
    }

    #[test_case(PqType::SlhDsa128s; "slh-dsa")]
    #[test_case(PqType::MlDsa65; "ml-dsa")]
    fn test_post_quantum_access_key_verifies_keychain_from_t15(
        signature_type: PqType,
    ) -> eyre::Result<()> {
        with_storage(TempoHardfork::T15, || {
            let account = Address::random();
            let hash = B256::repeat_byte(0x5A);
            let (key_id, signature) = pq_keychain_signature(
                signature_type,
                11,
                account,
                &KeychainSignature::signing_hash(hash, account),
            );

            let mut keychain = AccountKeychain::initialized()?;
            keychain.set_transaction_key(Address::ZERO)?;
            keychain.set_tx_origin(account)?;
            keychain.authorize_key(
                account,
                key_id,
                signature_type.into(),
                KeyRestrictions::unrestricted(),
                None,
            )?;

            assert!(call_verify_keychain(account, hash, signature.clone())?);
            // From T14 every access key is a regular key, never an admin key.
            assert!(!call_verify_keychain_admin(
                account,
                hash,
                signature.clone()
            )?);

            // Trailing bytes past the canonical encoding still revert.
            let mut calldata = ISignatureVerifier::verifyKeychainAdminCall {
                account,
                hash,
                signature: signature.into(),
            }
            .abi_encode();
            calldata.extend([0u8; 32]);
            assert!(calldata.len() <= MAX_VERIFIER_RECOVER_CALLDATA);
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());

            // The same key signing another digest, such as the bare hash or another account's
            // keychain signing hash, does not verify.
            for digest in [
                hash,
                KeychainSignature::signing_hash(hash, Address::random()),
            ] {
                let (_, wrong) = pq_keychain_signature(signature_type, 11, account, &digest);
                assert!(call_verify_keychain(account, hash, wrong).is_err());
            }
            Ok(())
        })
    }

    #[test_case(PqType::SlhDsa128s; "slh-dsa")]
    #[test_case(PqType::MlDsa65; "ml-dsa")]
    fn test_post_quantum_keychain_rejected_before_t15(signature_type: PqType) -> eyre::Result<()> {
        use tempo_contracts::precompiles::AccountKeychainError;
        with_storage(TempoHardfork::T14, || {
            let account = Address::random();
            let hash = B256::repeat_byte(0x7C);
            let (key_id, signature) = pq_keychain_signature(
                signature_type,
                13,
                account,
                &KeychainSignature::signing_hash(hash, account),
            );

            let mut keychain = AccountKeychain::initialized()?;
            keychain.set_transaction_key(Address::ZERO)?;
            keychain.set_tx_origin(account)?;
            assert_eq!(
                keychain.authorize_key(
                    account,
                    key_id,
                    signature_type.into(),
                    KeyRestrictions::unrestricted(),
                    None,
                ),
                Err(AccountKeychainError::invalid_signature_type().into())
            );

            let calldata = ISignatureVerifier::verifyKeychainCall {
                account,
                hash,
                signature: signature.into(),
            }
            .abi_encode();
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }

    #[test_case(PqType::SlhDsa128s; "slh-dsa")]
    #[test_case(PqType::MlDsa65; "ml-dsa")]
    fn test_post_quantum_recover_rejected_before_t15(signature_type: PqType) -> eyre::Result<()> {
        with_storage(TempoHardfork::T14, || {
            let hash = B256::repeat_byte(0xA5);
            let (_, signature) = pq_signature(signature_type, 7, &hash);
            let calldata = ISignatureVerifier::recoverCall {
                hash,
                signature: signature.clone(),
            }
            .abi_encode();
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());

            // Decoding alone also rejects it before T15.
            assert!(SignatureVerifier::new().recover(hash, &signature).is_err());
            Ok(())
        })
    }

    #[test]
    fn test_padded_keychain_admin_calldata_reverts_from_t15() -> eyre::Result<()> {
        with_storage(TempoHardfork::T15, || {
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
    fn test_oversized_calldata_reverts_from_t15() -> eyre::Result<()> {
        with_storage(TempoHardfork::T15, || {
            let calldata = vec![0u8; MAX_VERIFIER_RECOVER_CALLDATA + 1];
            let result = SignatureVerifier::new().call(&calldata, Address::ZERO);
            expect_precompile_revert(&result, SignatureVerifierError::invalid_format());
            Ok(())
        })
    }
}
