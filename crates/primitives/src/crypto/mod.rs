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
    use alloy_primitives::{U256, uint};

    /// Whether some point on `y^2 = x^3 + a*x + b (mod p)` has x-coordinate `x`.
    fn is_curve_x(x: U256, p: U256, a: U256, b: U256) -> bool {
        if x >= p {
            return false;
        }
        let rhs = x
            .mul_mod(x, p)
            .mul_mod(x, p)
            .add_mod(a.mul_mod(x, p), p)
            .add_mod(b, p);
        rhs.is_zero() || rhs.pow_mod((p - U256::from(1)) / U256::from(2), p) == U256::from(1)
    }

    /// No PQ address preimage `DOMAIN_TAG[T] || pk` equals a secp256k1 or P256 address preimage,
    /// the 64-byte raw public key `x || y` (TIP-1190 address derivation): an ML-DSA-65 preimage
    /// is longer, and the 64-byte SLH-DSA preimage's first half is no x-coordinate on either curve.
    #[test]
    fn pq_address_preimages_are_never_classical_public_keys() {
        assert_ne!(32 + ML_DSA_65_PUBLIC_KEY_LENGTH, 64);
        assert_eq!(32 + SLH_DSA_128S_PUBLIC_KEY_LENGTH, 64);

        let x = U256::from_be_bytes(SLH_DSA_128S_ADDRESS_DOMAIN_TAG.0);
        let secp256k1_p =
            uint!(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f_U256);
        assert!(!is_curve_x(x, secp256k1_p, U256::ZERO, U256::from(7)));
        let p256_p = uint!(0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff_U256);
        let p256_b = uint!(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b_U256);
        assert!(!is_curve_x(x, p256_p, p256_p - U256::from(3), p256_b));
        // The check is not vacuous: the secp256k1 generator's x-coordinate passes.
        let g_x = uint!(0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_U256);
        assert!(is_curve_x(g_x, secp256k1_p, U256::ZERO, U256::from(7)));
    }
}
