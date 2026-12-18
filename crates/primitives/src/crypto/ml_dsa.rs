//! ML-DSA-65 (FIPS 204) signatures (TIP-1193, signature type `0x0a`).
//!
//! A `0x0a` signature is a pure-mode FIPS 204 signature with an empty context over the same
//! 32-byte digest a classical signature signs in its role, like an SLH-DSA `0x06` signature.

use crate::transaction::tt_signature::SIGNATURE_TYPE_ML_DSA_65;
use alloy_primitives::{Address, B256, Keccak256};

/// Public key length of ML-DSA-65: `pkEncode(rho, t1)`.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

/// Signature length of ML-DSA-65.
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;

/// Chain-neutral address-derivation domain string of ML-DSA-65 (TIP-1190 `ADDRESS_DOMAIN[0x0a]`).
/// It is never used as a raw prefix; derivation uses its hash [`ML_DSA_65_ADDRESS_DOMAIN_TAG`].
pub const ML_DSA_65_ADDRESS_DOMAIN: &[u8] = b"ml-dsa-65:address:v1";

/// Fixed-length address-derivation prefix of ML-DSA-65 (TIP-1190 `DOMAIN_TAG[0x0a]`):
/// `keccak256(ML_DSA_65_ADDRESS_DOMAIN)`.
pub const ML_DSA_65_ADDRESS_DOMAIN_TAG: B256 =
    alloy_primitives::b256!("0x16cb736a1b109893560f3122b5f4c6282910866d5448fe3f068bacf105c6d615");

/// FIPS 204 context of every `0x0a` signature: empty, because the signed role digest is already
/// domain separated.
const CONTEXT: &[u8] = &[];

/// Derives the 20-byte address of an ML-DSA-65 public key:
/// `last20(keccak256(0x0a || DOMAIN_TAG[0x0a] || public_key))`, where `DOMAIN_TAG[0x0a]` is
/// [`ML_DSA_65_ADDRESS_DOMAIN_TAG`].
pub fn derive_ml_dsa_65_address(public_key: &[u8]) -> Address {
    let mut hasher = Keccak256::new();
    hasher.update([SIGNATURE_TYPE_ML_DSA_65]);
    hasher.update(ML_DSA_65_ADDRESS_DOMAIN_TAG);
    hasher.update(public_key);
    Address::from_word(hasher.finalize())
}

/// Whether `signature` is a pure-mode ML-DSA-65 signature (FIPS 204 Algorithm 3, empty context)
/// by `public_key` over `digest`.
pub fn verify_ml_dsa_65(public_key: &[u8], signature: &[u8], digest: &B256) -> bool {
    #[cfg(feature = "mock-crypto")]
    if super::mock::verify_ml_dsa_65(public_key, signature, digest) {
        return true;
    }
    #[cfg(feature = "std")]
    return verify_with_aws_lc(public_key, signature, digest);
    #[cfg(not(feature = "std"))]
    return verify_with_ml_dsa(public_key, signature, digest);
}

/// RFC 5280 SubjectPublicKeyInfo header of a raw ML-DSA-65 public key.
#[cfg(feature = "std")]
const ML_DSA_65_SPKI_PREFIX: &[u8] =
    &alloy_primitives::hex!("308207b2300b0609608648016503040312038207a100");

#[cfg(feature = "std")]
fn verify_with_aws_lc(public_key: &[u8], signature: &[u8], digest: &B256) -> bool {
    use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};

    // aws-lc verifies pure ML-DSA with an empty context.
    debug_assert!(CONTEXT.is_empty());
    // Only raw FIPS 204 encodings, never DER-wrapped keys.
    if public_key.len() != ML_DSA_65_PUBLIC_KEY_LENGTH
        || signature.len() != ML_DSA_65_SIGNATURE_LENGTH
    {
        return false;
    }
    // aws-lc tries DER before raw keys, so wrap the key ourselves to never misread it.
    let spki = [ML_DSA_65_SPKI_PREFIX, public_key].concat();
    UnparsedPublicKey::new(&ML_DSA_65, spki)
        .verify(digest.as_slice(), signature)
        .is_ok()
}

<<<<<<< 5c0a37d11fff8236c24c89c47b545f5afb6fbcaf
/// The aws-lc ML-DSA arithmetic backend this CPU runs. aws-lc picks it at runtime.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsa65Backend {
    /// x86-64 with AVX2, the only tested and supported path.
    X86_64Avx2,
    /// AArch64 NEON.
    Aarch64Neon,
    /// Portable C, used on x86-64 without AVX2 and on other architectures.
    PortableC,
}

#[cfg(feature = "std")]
impl MlDsa65Backend {
    /// Detects the backend aws-lc selects on this CPU.
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                Self::X86_64Avx2
            } else {
                Self::PortableC
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64Neon
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Self::PortableC
        }
    }

    /// Whether this backend is tested and supported.
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::X86_64Avx2)
    }

    /// Short name for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64Avx2 => "x86-64 AVX2",
            Self::Aarch64Neon => "AArch64 NEON",
            Self::PortableC => "portable C",
        }
    }
}

=======
>>>>>>> 219201e020fd82f7d04711e4c48dffd91071e2e6
#[cfg(any(test, not(feature = "std")))]
fn verify_with_ml_dsa(public_key: &[u8], signature: &[u8], digest: &B256) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

    let (Ok(public_key), Ok(signature)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key),
        EncodedSignature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa65>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&public_key).verify_with_context(
        digest.as_slice(),
        CONTEXT,
        &signature,
    )
}

/// Deterministic ML-DSA-65 keys and signatures for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod ml_dsa_test_utils {
    use super::*;
    use alloc::vec::Vec;
    use ml_dsa::{B32, MlDsa65, SigningKey};

    /// A deterministic ML-DSA-65 signing key derived from `seed`.
    pub fn signing_key(seed: u8) -> SigningKey<MlDsa65> {
        SigningKey::from_seed(&B32::from([seed; 32]))
    }

    /// The 1,952-byte public key of `key`.
    pub fn public_key(key: &SigningKey<MlDsa65>) -> Vec<u8> {
        key.expanded_key().verifying_key().encode().to_vec()
    }

    /// The deterministic pure-mode signature of `digest` by `key`, with an empty context.
    pub fn sign(key: &SigningKey<MlDsa65>, digest: &B256) -> Vec<u8> {
        key.expanded_key()
            .sign_deterministic(digest.as_slice(), CONTEXT)
            .expect("the empty context is valid")
            .encode()
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{ml_dsa_test_utils::*, *};
    use alloc::vec::Vec;
    use ml_dsa::{B32, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

    #[test]
    fn lengths_match_fips_204() {
        let key = signing_key(1);
        assert_eq!(public_key(&key).len(), ML_DSA_65_PUBLIC_KEY_LENGTH);
        assert_eq!(sign(&key, &B256::ZERO).len(), ML_DSA_65_SIGNATURE_LENGTH);
    }

    #[test]
    fn round_trip_over_digest() {
        let digest = B256::repeat_byte(0x11);
        let key = signing_key(7);
        let pk = public_key(&key);
        let sig = sign(&key, &digest);
        assert!(verify_ml_dsa_65(&pk, &sig, &digest));

        // A hedged signature verifies too.
        let hedged = key
            .expanded_key()
            .sign_internal(&[&[0, 0], digest.as_slice()], &B32::from([0x5a; 32]))
            .encode()
            .to_vec();
        assert_ne!(hedged, sig);
        assert!(verify_ml_dsa_65(&pk, &hedged, &digest));

        // Another digest or key does not verify, nor a tampered or truncated signature or key.
        assert!(!verify_ml_dsa_65(&pk, &sig, &B256::repeat_byte(0x12)));
        assert!(!verify_ml_dsa_65(
            &public_key(&signing_key(8)),
            &sig,
            &digest
        ));
        let mut tampered = sig.clone();
        tampered[100] ^= 1;
        assert!(!verify_ml_dsa_65(&pk, &tampered, &digest));
        assert!(!verify_ml_dsa_65(&pk, &sig[1..], &digest));
        assert!(!verify_ml_dsa_65(&pk[1..], &sig, &digest));
    }

    #[test]
    fn rejects_other_fips_204_modes() {
        let digest = B256::repeat_byte(0x22);
        let key = signing_key(3);
        let pk = public_key(&key);

        // A non-empty context.
        let with_context = key
            .expanded_key()
            .sign_deterministic(digest.as_slice(), b"tempo")
            .unwrap()
            .encode()
            .to_vec();
        assert!(!verify_ml_dsa_65(&pk, &with_context, &digest));

        // A signature over a further hash of the digest.
        let double = sign(&key, &alloy_primitives::keccak256(digest));
        assert!(!verify_ml_dsa_65(&pk, &double, &digest));
    }

    #[cfg(feature = "std")]
    #[test]
    fn aws_lc_matches_ml_dsa() {
        let digest = B256::repeat_byte(0x33);
        let key = signing_key(9);
        let pk = public_key(&key);
        let sig = sign(&key, &digest);
        let mut tampered = sig.clone();
        tampered[ML_DSA_65_SIGNATURE_LENGTH - 1] ^= 1;
        let other_pk = public_key(&signing_key(10));
        // RFC 5280 SubjectPublicKeyInfo wrapping of the same key.
        let spki = [
            &alloy_primitives::hex!("308207b2300b0609608648016503040312038207a100")[..],
            &pk[..],
        ]
        .concat();
        for (pk, sig, digest, valid) in [
            (&pk[..], &sig[..], digest, true),
            (&pk[..], &sig[..], B256::ZERO, false),
            (&other_pk[..], &sig[..], digest, false),
            (&pk[..], &tampered[..], digest, false),
            (&pk[..], &sig[1..], digest, false),
            (&pk[1..], &sig[..], digest, false),
            (&spki[..], &sig[..], digest, false),
        ] {
            assert_eq!(verify_with_aws_lc(pk, sig, &digest), valid);
            assert_eq!(verify_with_ml_dsa(pk, sig, &digest), valid);
        }
    }

    /// A valid key whose `rho` starts with an ML-DSA-44 SPKI header, as "pk signature" hex over
    /// `0x44..44`.
    #[cfg(feature = "std")]
    #[test]
    fn raw_key_is_never_read_as_der() {
        let (pk, sig) = include_str!("fixtures/ml_dsa_65_der_prefixed_key.txt")
            .split_once(' ')
            .unwrap();
        let [pk, sig] = [pk, sig].map(|field| alloy_primitives::hex::decode(field).unwrap());
        let digest = B256::repeat_byte(0x44);
        assert!(verify_with_aws_lc(&pk, &sig, &digest));
        assert!(verify_with_ml_dsa(&pk, &sig, &digest));
    }

    /// NIST ACVP `ML-DSA-sigVer-FIPS204` ML-DSA-65 external pure-mode vectors, as
    /// "tcId passed pk message context signature" hex lines.
    #[test]
    fn pure_ml_dsa_matches_nist_acvp_vectors() {
        for line in include_str!("fixtures/acvp_ml_dsa_65_sigver_pure.txt").lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let [tc_id, passed, pk, message, context, signature] = fields[..] else {
                panic!("expected six fields")
            };
            let [pk, message, context, signature] = [pk, message, context, signature]
                .map(|field| alloy_primitives::hex::decode(field).unwrap());

            let verifying_key = VerifyingKey::<MlDsa65>::decode(
                &EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice()).unwrap(),
            );
            let verified =
                Signature::<MlDsa65>::try_from(signature.as_slice()).is_ok_and(|signature| {
                    verifying_key.verify_with_context(&message, &context, &signature)
                });
            assert_eq!(verified, passed == "1", "tcId {tc_id}");
        }
    }

    /// The domain tag is the Keccak-256 hash of the domain string (TIP-1190 `DOMAIN_TAG[0x0a]`).
    #[test]
    fn domain_tag_is_hash_of_domain() {
        assert_eq!(
            ML_DSA_65_ADDRESS_DOMAIN_TAG,
            alloy_primitives::keccak256(ML_DSA_65_ADDRESS_DOMAIN)
        );
    }

    /// TIP-1193 address of the ACVP tcId 32 key, computed independently with @noble/hashes'
    /// keccak_256.
    #[test]
    fn address_matches_independent_derivation() {
        let line = include_str!("fixtures/acvp_ml_dsa_65_sigver_pure.txt");
        let pk = alloy_primitives::hex::decode(line.split(' ').nth(2).unwrap()).unwrap();
        assert_eq!(
            derive_ml_dsa_65_address(&pk),
            alloy_primitives::address!("0x93a8e30c5df30f7dd9ac949d6fcae577954cf792")
        );
    }
}
