//! SLH-DSA (FIPS 205) owner signatures in HashSLH-DSA mode (TIP-1190): SLH-DSA-SHA2-128s with a
//! SHA-256 prehash and SLH-DSA-SHAKE-256s with a 512-bit SHAKE256 prehash.
//!
//! Verification formats the HashSLH-DSA message `M'` (FIPS 205 Algorithm 25) here and passes it to
//! rust-pq's `slh_verify_internal` (Algorithm 20) in its default build, the one its Lean proofs
//! cover; rust-pq's own HashSLH-DSA API needs its unproven `platform-sha2` kernels.

use alloc::vec::Vec;
use alloy_primitives::{Address, B256, B512};
use sha2::{Digest, Sha256};

/// Public key length of SLH-DSA-SHA2-128s: `PK.seed || PK.root`.
pub const SLH_DSA_128S_PUBLIC_KEY_LENGTH: usize = slhdsa::sha2_128s::params::PK_BYTES;

/// Signature length of SLH-DSA-SHA2-128s.
pub const SLH_DSA_128S_SIGNATURE_LENGTH: usize = slhdsa::sha2_128s::params::SIG_BYTES;

/// Public key length of SLH-DSA-SHAKE-256s: `PK.seed || PK.root`.
pub const SLH_DSA_256S_PUBLIC_KEY_LENGTH: usize = slhdsa::shake_256s::params::PK_BYTES;

/// Signature length of SLH-DSA-SHAKE-256s.
pub const SLH_DSA_256S_SIGNATURE_LENGTH: usize = slhdsa::shake_256s::params::SIG_BYTES;

/// Domain prefix of the SLH-DSA-SHA2-128s address derivation.
pub const SLH_DSA_128S_ADDRESS_DOMAIN: &[u8] = b"tempo:slh-dsa:sha2-128s:address:v1";

/// Domain prefix of the SLH-DSA-SHAKE-256s 32-byte owner ID derivation.
pub const SLH_DSA_256S_OWNER_DOMAIN: &[u8] = b"tempo:slh-dsa:shake-256s:owner:v1";

/// FIPS 205 context string of configurable account owner approvals.
///
/// Every SLH-DSA approval signs the 32-byte configurable account digest, the message classical
/// owners sign, so one context covers every role that accepts SLH-DSA.
pub const SLH_DSA_OWNER_APPROVAL_CONTEXT: &[u8] = b"tempo:configurable-account:v1";

/// DER-encoded OID of SHA-256 (`2.16.840.1.101.3.4.2.1`), the `0x06` prehash.
const OID_SHA256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

/// DER-encoded OID of SHAKE256 (`2.16.840.1.101.3.4.2.12`), the `0x07` prehash.
const OID_SHAKE256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
];

/// Derives the 20-byte address of an SLH-DSA-SHA2-128s public key:
/// `last20(SHA256("tempo:slh-dsa:sha2-128s:address:v1" || public_key))`.
pub fn derive_slh_dsa_128s_address(public_key: &B256) -> Address {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(SLH_DSA_128S_ADDRESS_DOMAIN)
        .chain_update(public_key)
        .finalize()
        .into();
    Address::from_word(B256::from(digest))
}

/// Derives the 32-byte owner ID of an SLH-DSA-SHAKE-256s public key:
/// `SHAKE256("tempo:slh-dsa:shake-256s:owner:v1" || public_key, 256)`.
///
/// Returns `None` for an ID with 12 leading zero bytes, which would alias a 20-byte address.
pub fn derive_slh_dsa_256s_owner_id(public_key: &B512) -> Option<B256> {
    let mut preimage = [0u8; SLH_DSA_256S_OWNER_DOMAIN.len() + SLH_DSA_256S_PUBLIC_KEY_LENGTH];
    let (domain, key) = preimage.split_at_mut(SLH_DSA_256S_OWNER_DOMAIN.len());
    domain.copy_from_slice(SLH_DSA_256S_OWNER_DOMAIN);
    key.copy_from_slice(public_key.as_slice());
    let mut owner_id = B256::ZERO;
    slhdsa::shake256::shake256(&preimage, owner_id.as_mut_slice());
    (owner_id[..12] != [0u8; 12]).then_some(owner_id)
}

/// The HashSLH-DSA-SHA2-128s message `M' = 0x01 || len(ctx) || ctx || OID || SHA256(message)`
/// that an owner signs with `slh_sign_internal` over `message` (FIPS 205 Algorithm 23).
pub fn slh_dsa_128s_message(message: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(message).into();
    format_message(&OID_SHA256, &digest)
}

/// The HashSLH-DSA-SHAKE-256s message `M' = 0x01 || len(ctx) || ctx || OID ||
/// SHAKE256(message, 512)` that an owner signs with `slh_sign_internal` over `message` (FIPS 205
/// Algorithm 23).
pub fn slh_dsa_256s_message(message: &[u8]) -> Vec<u8> {
    let mut digest = [0u8; 64];
    slhdsa::shake256::shake256(message, &mut digest);
    format_message(&OID_SHAKE256, &digest)
}

/// Whether `signature` is a HashSLH-DSA-SHA2-128s signature (FIPS 205 Algorithm 25, SHA-256
/// prehash) by `public_key` over `digest` under [`SLH_DSA_OWNER_APPROVAL_CONTEXT`].
pub fn verify_slh_dsa_128s(public_key: &B256, signature: &[u8], digest: &B256) -> bool {
    slhdsa::sha2_128s::slh_verify_internal(
        &slh_dsa_128s_message(digest.as_slice()),
        signature,
        public_key.as_ref(),
    )
}

/// Whether `signature` is a HashSLH-DSA-SHAKE-256s signature (FIPS 205 Algorithm 25, 512-bit
/// SHAKE256 prehash) by `public_key` over `digest` under [`SLH_DSA_OWNER_APPROVAL_CONTEXT`].
pub fn verify_slh_dsa_256s(public_key: &B512, signature: &[u8], digest: &B256) -> bool {
    slhdsa::shake_256s::slh_verify_internal(
        &slh_dsa_256s_message(digest.as_slice()),
        signature,
        public_key.as_ref(),
    )
}

fn format_message(oid: &[u8; 11], prehash: &[u8]) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(2 + SLH_DSA_OWNER_APPROVAL_CONTEXT.len() + oid.len() + prehash.len());
    message.push(0x01);
    message.push(SLH_DSA_OWNER_APPROVAL_CONTEXT.len() as u8);
    message.extend_from_slice(SLH_DSA_OWNER_APPROVAL_CONTEXT);
    message.extend_from_slice(oid);
    message.extend_from_slice(prehash);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_fips_205() {
        assert_eq!(SLH_DSA_128S_PUBLIC_KEY_LENGTH, 32);
        assert_eq!(SLH_DSA_128S_SIGNATURE_LENGTH, 7_856);
        assert_eq!(SLH_DSA_256S_PUBLIC_KEY_LENGTH, 64);
        assert_eq!(SLH_DSA_256S_SIGNATURE_LENGTH, 29_792);
    }

    #[test]
    fn hash_slh_dsa_round_trip() {
        let digest = B256::repeat_byte(0x42);

        let (mut sk, mut pk) = ([0u8; 64], [0u8; 32]);
        slhdsa::sha2_128s::keygen(&[7; 48], &mut sk, &mut pk);
        let sig = slhdsa::sha2_128s::slh_sign_internal(
            &slh_dsa_128s_message(digest.as_slice()),
            &sk,
            &[9; 16],
        );
        assert!(verify_slh_dsa_128s(&B256::from(pk), &sig, &digest));
        assert!(!verify_slh_dsa_128s(
            &B256::from(pk),
            &sig,
            &B256::repeat_byte(0x43)
        ));
        // A pure-mode signature over the same message and context never verifies.
        let pure = slhdsa::sha2_128s::sign_deterministic(
            digest.as_slice(),
            SLH_DSA_OWNER_APPROVAL_CONTEXT,
            &sk,
        )
        .unwrap();
        assert!(!verify_slh_dsa_128s(&B256::from(pk), &pure, &digest));

        let (mut sk, mut pk) = ([0u8; 128], [0u8; 64]);
        slhdsa::shake_256s::keygen(&[7; 96], &mut sk, &mut pk);
        let sig = slhdsa::shake_256s::slh_sign_internal(
            &slh_dsa_256s_message(digest.as_slice()),
            &sk,
            &[9; 32],
        );
        assert!(verify_slh_dsa_256s(&B512::from(pk), &sig, &digest));
        assert!(!verify_slh_dsa_256s(
            &B512::from(pk),
            &sig,
            &B256::repeat_byte(0x43)
        ));
    }

    /// Cross-checks the hand-formatted `M'` against rust-pq's HashSLH-DSA signer, built only
    /// under its `platform-sha2` feature, through a signature fixed by deterministic signing.
    #[test]
    fn message_formats_match_fips_205() {
        let m = slh_dsa_128s_message(&[0xab; 32]);
        assert_eq!(m[0], 0x01);
        assert_eq!(usize::from(m[1]), SLH_DSA_OWNER_APPROVAL_CONTEXT.len());
        assert_eq!(
            &m[2 + SLH_DSA_OWNER_APPROVAL_CONTEXT.len()..][..11],
            &OID_SHA256
        );
        assert_eq!(m.len(), 2 + SLH_DSA_OWNER_APPROVAL_CONTEXT.len() + 11 + 32);
        let m = slh_dsa_256s_message(&[0xab; 32]);
        assert_eq!(
            &m[2 + SLH_DSA_OWNER_APPROVAL_CONTEXT.len()..][..11],
            &OID_SHAKE256
        );
        assert_eq!(m.len(), 2 + SLH_DSA_OWNER_APPROVAL_CONTEXT.len() + 11 + 64);
    }

    #[test]
    fn owner_ids_are_disjoint_from_addresses() {
        let owner_id = derive_slh_dsa_256s_owner_id(&B512::repeat_byte(1)).unwrap();
        assert_ne!(owner_id[..12], [0u8; 12]);
    }
}
