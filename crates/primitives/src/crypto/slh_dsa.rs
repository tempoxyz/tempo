//! SLH-DSA-SHAKE-128s (FIPS 205) signatures (TIP-1190, signature type `0x06`).
//!
//! A `0x06` signature is a pure-mode FIPS 205 signature with an empty context over the same
//! 32-byte digest a classical signature signs in its role (TIP-1190 §2), so it verifies through
//! the same digest-based paths as every other signature type.

use crate::transaction::tt_signature::SIGNATURE_TYPE_SLH_DSA_128S;
use alloy_primitives::{Address, B256, keccak256};
use slh_dsa::{Shake128s, Signature, VerifyingKey};

/// Public key length of SLH-DSA-SHAKE-128s: `PK.seed || PK.root`.
pub const SLH_DSA_128S_PUBLIC_KEY_LENGTH: usize = 32;

/// Signature length of SLH-DSA-SHAKE-128s.
pub const SLH_DSA_128S_SIGNATURE_LENGTH: usize = 7_856;

/// Chain-neutral address-derivation domain string of SLH-DSA-SHAKE-128s (TIP-1190
/// `ADDRESS_DOMAIN[0x06]`). It is never used as a raw prefix; derivation uses its hash
/// [`SLH_DSA_128S_ADDRESS_DOMAIN_TAG`].
pub const SLH_DSA_128S_ADDRESS_DOMAIN: &[u8] = b"slh-dsa-shake-128s:address:v1";

/// Fixed-length address-derivation prefix of SLH-DSA-SHAKE-128s (TIP-1190 `DOMAIN_TAG[0x06]`):
/// `keccak256(SLH_DSA_128S_ADDRESS_DOMAIN)`.
pub const SLH_DSA_128S_ADDRESS_DOMAIN_TAG: B256 =
    alloy_primitives::b256!("0xc58c257afeedc0f6377c8315c11091d58a20f65dfb39aa93e34c077a0cf5ad6d");

/// FIPS 205 context of every `0x06` signature: empty, because the signed role digest is already
/// domain separated (TIP-1190 §2).
const CONTEXT: &[u8] = &[];

/// Derives the 20-byte address of an SLH-DSA-SHAKE-128s public key:
/// `last20(keccak256(0x06 || DOMAIN_TAG[0x06] || public_key))`, where `DOMAIN_TAG[0x06]` is
/// [`SLH_DSA_128S_ADDRESS_DOMAIN_TAG`]. The 65-byte preimage fits in one Keccak-256 block.
pub fn derive_slh_dsa_128s_address(public_key: &B256) -> Address {
    let mut preimage = [0u8; SLH_DSA_128S_ADDRESS_PREIMAGE_LENGTH];
    preimage[0] = SIGNATURE_TYPE_SLH_DSA_128S;
    preimage[1..33].copy_from_slice(SLH_DSA_128S_ADDRESS_DOMAIN_TAG.as_slice());
    preimage[33..].copy_from_slice(public_key.as_slice());
    Address::from_word(keccak256(preimage))
}

/// Length of the SLH-DSA-SHAKE-128s address preimage `0x06 || DOMAIN_TAG[0x06] || public_key`.
pub(crate) const SLH_DSA_128S_ADDRESS_PREIMAGE_LENGTH: usize =
    1 + 32 + SLH_DSA_128S_PUBLIC_KEY_LENGTH;

/// Whether `signature` is a pure-mode SLH-DSA-SHAKE-128s signature (FIPS 205 Algorithm 24, empty
/// context) by `public_key` over `digest`.
pub fn verify_slh_dsa_128s(public_key: &B256, signature: &[u8], digest: &B256) -> bool {
    #[cfg(feature = "mock-crypto")]
    if super::mock::verify_slh_dsa_128s(public_key, signature, digest) {
        return true;
    }
    let (Ok(public_key), Ok(signature)) = (
        VerifyingKey::<Shake128s>::try_from(public_key.as_slice()),
        Signature::<Shake128s>::try_from(signature),
    ) else {
        return false;
    };
    public_key
        .try_verify_with_context(digest.as_slice(), CONTEXT, &signature)
        .is_ok()
}

/// Deterministic SLH-DSA-SHAKE-128s keys and signatures for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod slh_dsa_test_utils {
    use super::*;
    use alloc::vec::Vec;
    use slh_dsa::SigningKey;

    /// A deterministic SLH-DSA-SHAKE-128s signing key derived from `seed`.
    pub fn signing_key(seed: u8) -> SigningKey<Shake128s> {
        SigningKey::slh_keygen_internal(&[seed; 16], &[seed ^ 0xff; 16], &[seed; 16])
    }

    /// The 32-byte public key of `key`.
    pub fn public_key(key: &SigningKey<Shake128s>) -> B256 {
        B256::from_slice(&key.as_ref().to_bytes())
    }

    /// The deterministic pure-mode signature of `digest` by `key`, with an empty context.
    pub fn sign(key: &SigningKey<Shake128s>, digest: &B256) -> Vec<u8> {
        key.try_sign_with_context(digest.as_slice(), CONTEXT, None)
            .expect("the empty context is valid")
            .to_bytes()
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{slh_dsa_test_utils::*, *};
    use alloc::vec::Vec;
    use sha3::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    /// The first `N` bytes of SHAKE256 over `data`.
    fn shake256<const N: usize>(data: &[u8]) -> [u8; N] {
        let mut hasher = Shake256::default();
        hasher.update(data);
        let mut out = [0u8; N];
        hasher.finalize_xof().read(&mut out);
        out
    }

    #[test]
    fn lengths_match_fips_205() {
        let key = signing_key(1);
        assert_eq!(public_key(&key).len(), SLH_DSA_128S_PUBLIC_KEY_LENGTH);
        assert_eq!(sign(&key, &B256::ZERO).len(), SLH_DSA_128S_SIGNATURE_LENGTH);
    }

    #[test]
    fn round_trip_over_digest() {
        let digest = B256::repeat_byte(0x11);
        let key = signing_key(7);
        let pk = public_key(&key);
        let sig = sign(&key, &digest);
        assert!(verify_slh_dsa_128s(&pk, &sig, &digest));

        // Another digest or key does not verify, nor a tampered or truncated signature.
        assert!(!verify_slh_dsa_128s(&pk, &sig, &B256::repeat_byte(0x12)));
        assert!(!verify_slh_dsa_128s(
            &public_key(&signing_key(8)),
            &sig,
            &digest
        ));
        let mut tampered = sig.clone();
        tampered[100] ^= 1;
        assert!(!verify_slh_dsa_128s(&pk, &tampered, &digest));
        assert!(!verify_slh_dsa_128s(&pk, &sig[1..], &digest));
    }

    #[test]
    fn rejects_other_fips_205_modes() {
        let digest = B256::repeat_byte(0x22);
        let key = signing_key(3);
        let pk = public_key(&key);

        // A non-empty context.
        let with_context = key
            .try_sign_with_context(digest.as_slice(), b"tempo", None)
            .unwrap()
            .to_bytes()
            .to_vec();
        assert!(!verify_slh_dsa_128s(&pk, &with_context, &digest));

        // HashSLH-DSA (domain byte 0x01) with a SHAKE256 prehash of the digest.
        let oid_shake256 = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
        ];
        let prehash = shake256::<64>(digest.as_slice());
        let hash_slh_dsa = [&[0x01, 0x00][..], &oid_shake256, &prehash].concat();
        let hashed = key
            .slh_sign_internal(&[&hash_slh_dsa], None)
            .to_bytes()
            .to_vec();
        assert!(!verify_slh_dsa_128s(&pk, &hashed, &digest));

        // A signature over a further hash of the digest.
        let double = sign(&key, &alloy_primitives::keccak256(digest));
        assert!(!verify_slh_dsa_128s(&pk, &double, &digest));
    }

    /// NIST ACVP `SLH-DSA-sigGen-FIPS205` tcId 219: deterministic pure-mode SLH-DSA-SHAKE-128s with
    /// an empty context, as a "pk sk message signature" hex line.
    #[test]
    fn pure_slh_dsa_matches_nist_acvp_vector() {
        let fields: Vec<Vec<u8>> = include_str!("fixtures/acvp_slh_dsa_shake_128s_pure.txt")
            .split_whitespace()
            .map(|field| alloy_primitives::hex::decode(field).unwrap())
            .collect();
        let [pk, sk, message, expected] = &fields[..] else {
            panic!("expected four fields")
        };

        // Signing reproduces NIST's signature, and it verifies with the empty context.
        let key = slh_dsa::SigningKey::<Shake128s>::try_from(sk.as_slice()).unwrap();
        assert_eq!(
            key.try_sign_with_context(message, CONTEXT, None)
                .unwrap()
                .to_bytes()
                .to_vec(),
            *expected
        );
        let verifying_key = VerifyingKey::<Shake128s>::try_from(pk.as_slice()).unwrap();
        let signature = Signature::<Shake128s>::try_from(expected.as_slice()).unwrap();
        assert!(
            verifying_key
                .try_verify_with_context(message, CONTEXT, &signature)
                .is_ok()
        );
        assert!(
            verifying_key
                .try_verify_with_context(message, b"x", &signature)
                .is_err()
        );
    }

    /// The domain tag is the Keccak-256 hash of the domain string (TIP-1190 `DOMAIN_TAG[0x06]`).
    #[test]
    fn domain_tag_is_hash_of_domain() {
        assert_eq!(
            SLH_DSA_128S_ADDRESS_DOMAIN_TAG,
            keccak256(SLH_DSA_128S_ADDRESS_DOMAIN)
        );
    }

    /// TIP-1190 address of a fixed key, computed independently with @noble/hashes' keccak_256 and
    /// cross-checked with `cast keccak`.
    #[test]
    fn address_matches_independent_derivation() {
        let pk = alloy_primitives::b256!(
            "0xFCDC25DC1081EECE8E47C100EADF4C3ABE2DBECF9358D546512C8A8F26E42FCE"
        );
        assert_eq!(
            derive_slh_dsa_128s_address(&pk),
            alloy_primitives::address!("0x8a97b83bc947e876b9ced1cc03ff115cf8246be5")
        );
    }
}
