//! Tempo's own signature checks. Under `mock-crypto` they also accept mock signatures once
//! `mock::install` ran.

mod ed25519;
mod ml_dsa;
mod p256;
#[cfg(feature = "std")]
mod p384;
mod slh_dsa;
mod webauthn;

pub use ed25519::verify_ed25519;
<<<<<<< 5c0a37d11fff8236c24c89c47b545f5afb6fbcaf
#[cfg(feature = "std")]
pub use ml_dsa::MlDsa65Backend;
=======
>>>>>>> 219201e020fd82f7d04711e4c48dffd91071e2e6
#[cfg(any(test, feature = "test-utils"))]
pub use ml_dsa::ml_dsa_test_utils;
pub use ml_dsa::{
    ML_DSA_65_ADDRESS_DOMAIN, ML_DSA_65_ADDRESS_DOMAIN_TAG, ML_DSA_65_PUBLIC_KEY_LENGTH,
    ML_DSA_65_SIGNATURE_LENGTH, derive_ml_dsa_65_address, verify_ml_dsa_65,
};
pub use p256::{P256_ORDER, P256N_HALF, derive_p256_address, normalize_p256_s, verify_p256};
#[cfg(feature = "std")]
pub use p384::{verify_p384_der, verify_p384_fixed};
#[cfg(any(test, feature = "test-utils"))]
pub use slh_dsa::slh_dsa_test_utils;
pub use slh_dsa::{
    SLH_DSA_128S_ADDRESS_DOMAIN, SLH_DSA_128S_ADDRESS_DOMAIN_TAG, SLH_DSA_128S_PUBLIC_KEY_LENGTH,
    SLH_DSA_128S_SIGNATURE_LENGTH, derive_slh_dsa_128s_address, verify_slh_dsa_128s,
};
pub use webauthn::verify_webauthn;

#[cfg(feature = "mock-crypto")]
pub mod mock;

/// Deterministic post-quantum signatures of either type for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod post_quantum_test_utils {
    use crate::transaction::{
        MlDsa65Signature, PrimitiveSignature, SignatureType, SlhDsa128sSignature,
    };
    use alloc::boxed::Box;
    use alloy_primitives::{Address, B256, FixedBytes};

    /// The `signature_type` signature of `digest` by the deterministic key from `seed`.
    ///
    /// Panics unless `signature_type` is post-quantum.
    pub fn sign(signature_type: SignatureType, seed: u8, digest: &B256) -> PrimitiveSignature {
        match signature_type {
            SignatureType::SlhDsa128s => {
                let key = super::slh_dsa_test_utils::signing_key(seed);
                PrimitiveSignature::SlhDsa128s(Box::new(SlhDsa128sSignature {
                    public_key: super::slh_dsa_test_utils::public_key(&key),
                    signature: FixedBytes::from_slice(&super::slh_dsa_test_utils::sign(
                        &key, digest,
                    )),
                }))
            }
            SignatureType::MlDsa65 => {
                let key = super::ml_dsa_test_utils::signing_key(seed);
                PrimitiveSignature::MlDsa65(Box::new(MlDsa65Signature {
                    public_key: FixedBytes::from_slice(&super::ml_dsa_test_utils::public_key(&key)),
                    signature: FixedBytes::from_slice(&super::ml_dsa_test_utils::sign(
                        &key, digest,
                    )),
                }))
            }
            _ => panic!("{signature_type:?} is not post-quantum"),
        }
    }

    /// The address of the deterministic `signature_type` key from `seed`.
    pub fn address(signature_type: SignatureType, seed: u8) -> Address {
        match signature_type {
            SignatureType::SlhDsa128s => {
                super::derive_slh_dsa_128s_address(&super::slh_dsa_test_utils::public_key(
                    &super::slh_dsa_test_utils::signing_key(seed),
                ))
            }
            SignatureType::MlDsa65 => super::derive_ml_dsa_65_address(
                &super::ml_dsa_test_utils::public_key(&super::ml_dsa_test_utils::signing_key(seed)),
            ),
            _ => panic!("{signature_type:?} is not post-quantum"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secp256k1 or P256 address is `last20(keccak256(x || y))` over the 64-byte raw public key
    /// (TIP-1190 address derivation). A PQ address preimage `T || DOMAIN_TAG[T] || pk` is never
    /// 64 bytes long, so it never equals a classical preimage, whatever the domain tag is.
    #[test]
    fn pq_address_preimages_are_never_classical_public_keys() {
        assert_eq!(slh_dsa::SLH_DSA_128S_ADDRESS_PREIMAGE_LENGTH, 65);
        for length in [
            slh_dsa::SLH_DSA_128S_ADDRESS_PREIMAGE_LENGTH,
            1 + 32 + ML_DSA_65_PUBLIC_KEY_LENGTH,
        ] {
            assert_ne!(length, 64);
        }
    }
}
