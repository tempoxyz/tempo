//! HashSLH-DSA-SHA2-128s (FIPS 205 with a SHA-256 prehash, TIP-1190 signature type `0x06`) and
//! HashSLH-DSA-SHAKE-256s (512-bit SHAKE256 prehash, owner approval type `0x07`) signatures.
//!
//! Verification formats the HashSLH-DSA message `M'` (FIPS 205 Algorithm 25) here and checks it
//! with RustCrypto `slh-dsa`'s `slh_verify_internal` (Algorithm 20): the crate's public API is
//! pure-mode SLH-DSA only, which TIP-1190 never accepts.

use alloc::vec::Vec;
use alloy_primitives::{Address, B256, B512};
use sha2::{Digest, Sha256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update},
};
use slh_dsa::{Sha2_128s, Shake256s, Signature, VerifyingKey};

/// Public key length of SLH-DSA-SHA2-128s: `PK.seed || PK.root`.
pub const SLH_DSA_128S_PUBLIC_KEY_LENGTH: usize = 32;

/// Signature length of SLH-DSA-SHA2-128s.
pub const SLH_DSA_128S_SIGNATURE_LENGTH: usize = 7_856;

/// Public key length of SLH-DSA-SHAKE-256s: `PK.seed || PK.root`.
pub const SLH_DSA_256S_PUBLIC_KEY_LENGTH: usize = 64;

/// Signature length of SLH-DSA-SHAKE-256s.
pub const SLH_DSA_256S_SIGNATURE_LENGTH: usize = 29_792;

/// Domain prefix of the SLH-DSA-SHAKE-256s 32-byte owner ID derivation.
pub const SLH_DSA_256S_OWNER_DOMAIN: &[u8] = b"tempo:slh-dsa:shake-256s:owner:v1";

/// Domain prefix of the SLH-DSA-SHA2-128s address derivation.
pub const SLH_DSA_128S_ADDRESS_DOMAIN: &[u8] = b"tempo:slh-dsa:sha2-128s:address:v1";

/// FIPS 205 context of an SLH-DSA owner approval of a configurable account's own transaction
/// (TIP-1190 §3).
pub const SLH_DSA_CONFIGURABLE_TX_CONTEXT: &[u8] = b"tempo:configurable-account:tx:v1";

/// FIPS 205 context of an SLH-DSA owner approval of a configurable account message, verified by
/// `verifyConfigurableAccount` (TIP-1190 §3).
pub const SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT: &[u8] = b"tempo:configurable-account:message:v1";

/// FIPS 205 context of a standalone SLH-DSA account's own transaction (TIP-1190 §2).
pub const SLH_DSA_TX_CONTEXT: &[u8] = b"tempo:tx:v1";

/// FIPS 205 context of an SLH-DSA signature checked by `ISignatureVerifier.recover` and
/// `verify` (TIP-1190 §2).
pub const SLH_DSA_MESSAGE_CONTEXT: &[u8] = b"tempo:message:v1";

/// DER-encoded OID of SHA-256 (`2.16.840.1.101.3.4.2.1`), the HashSLH-DSA prehash.
const OID_SHA256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

/// DER-encoded OID of SHAKE256 (`2.16.840.1.101.3.4.2.12`), the `0x07` prehash.
const OID_SHAKE256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
];

/// What an SLH-DSA owner signs for one TIP-1190 §3 role: the role's FIPS 205 context and its
/// message `X`, which HashSLH-DSA prehashes with SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaPayload {
    /// FIPS 205 context string of the role.
    pub context: &'static [u8],
    /// Role message `X`.
    pub message: Vec<u8>,
}

impl SlhDsaPayload {
    /// A standalone account's own transaction: `X = S`, the transaction's signing bytes
    /// (`encode_for_signing`).
    pub fn tx(signing_bytes: &[u8]) -> Self {
        Self {
            context: SLH_DSA_TX_CONTEXT,
            message: signing_bytes.to_vec(),
        }
    }

    /// `ISignatureVerifier.recover` and `verify`: `X = hash`.
    pub fn message(hash: B256) -> Self {
        Self {
            context: SLH_DSA_MESSAGE_CONTEXT,
            message: hash.to_vec(),
        }
    }

    /// The account's own transaction: `X = S || account || version`, where `S` is the
    /// transaction's signing bytes (`encode_for_signing`) and `version` is the configuration
    /// version as 8 big-endian bytes.
    pub fn configurable_tx(signing_bytes: &[u8], account: Address, version: u64) -> Self {
        Self::configurable(
            SLH_DSA_CONFIGURABLE_TX_CONTEXT,
            signing_bytes,
            account,
            version,
        )
    }

    /// `verifyConfigurableAccount`: `X = hash || account || version`.
    pub fn configurable_message(hash: B256, account: Address, version: u64) -> Self {
        Self::configurable(
            SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT,
            hash.as_slice(),
            account,
            version,
        )
    }

    fn configurable(context: &'static [u8], signed: &[u8], account: Address, version: u64) -> Self {
        let mut message = Vec::with_capacity(signed.len() + 20 + 8);
        message.extend_from_slice(signed);
        message.extend_from_slice(account.as_slice());
        message.extend_from_slice(&version.to_be_bytes());
        Self { context, message }
    }

    /// The HashSLH-DSA message `M' = 0x01 || len(ctx) || ctx || OID || SHA256(X)` that an owner
    /// signs with `slh_sign_internal` (FIPS 205 Algorithm 23).
    pub fn hash_slh_dsa_message(&self) -> Vec<u8> {
        self.format(&OID_SHA256, &Sha256::digest(&self.message))
    }

    /// The HashSLH-DSA-SHAKE-256s message `M' = 0x01 || len(ctx) || ctx || OID ||
    /// SHAKE256(X, 512)` that an SLH-DSA-SHAKE-256s owner signs with `slh_sign_internal`.
    pub fn hash_slh_dsa_256s_message(&self) -> Vec<u8> {
        let mut digest = [0u8; 64];
        Shake256::default()
            .chain(&self.message)
            .finalize_xof_into(&mut digest);
        self.format(&OID_SHAKE256, &digest)
    }

    fn format(&self, oid: &[u8], digest: &[u8]) -> Vec<u8> {
        let context_len =
            u8::try_from(self.context.len()).expect("TIP-1190 contexts are at most 255 bytes");
        let mut message = Vec::with_capacity(2 + self.context.len() + oid.len() + digest.len());
        message.push(0x01);
        message.push(context_len);
        message.extend_from_slice(self.context);
        message.extend_from_slice(oid);
        message.extend_from_slice(digest);
        message
    }
}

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
    let mut owner_id = B256::ZERO;
    Shake256::default()
        .chain(SLH_DSA_256S_OWNER_DOMAIN)
        .chain(public_key)
        .finalize_xof_into(owner_id.as_mut_slice());
    (owner_id[..12] != [0u8; 12]).then_some(owner_id)
}

/// Whether `signature` is a HashSLH-DSA-SHAKE-256s signature (FIPS 205 Algorithm 25, 512-bit
/// SHAKE256 prehash) by `public_key` over the already formatted HashSLH-DSA message
/// ([`SlhDsaPayload::hash_slh_dsa_256s_message`]).
pub fn verify_slh_dsa_256s_message(
    public_key: &B512,
    signature: &[u8],
    hash_slh_dsa_message: &[u8],
) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        VerifyingKey::<Shake256s>::try_from(public_key.as_slice()),
        Signature::<Shake256s>::try_from(signature),
    ) else {
        return false;
    };
    public_key
        .slh_verify_internal(&[hash_slh_dsa_message], &signature)
        .is_ok()
}

/// Whether `signature` is a HashSLH-DSA-SHAKE-256s signature by `public_key` over `payload`.
pub fn verify_slh_dsa_256s(public_key: &B512, signature: &[u8], payload: &SlhDsaPayload) -> bool {
    verify_slh_dsa_256s_message(public_key, signature, &payload.hash_slh_dsa_256s_message())
}

/// Whether `signature` is a HashSLH-DSA-SHA2-128s signature (FIPS 205 Algorithm 25, SHA-256
/// prehash) by `public_key` over `payload`.
pub fn verify_slh_dsa_128s(public_key: &B256, signature: &[u8], payload: &SlhDsaPayload) -> bool {
    verify_slh_dsa_128s_message(public_key, signature, &payload.hash_slh_dsa_message())
}

/// Whether `signature` is an SLH-DSA-SHA2-128s signature by `public_key` over the already
/// formatted HashSLH-DSA message `hash_slh_dsa_message` ([`SlhDsaPayload::hash_slh_dsa_message`]).
///
/// Lets one signing role prehash its payload once and verify every approval against it.
pub fn verify_slh_dsa_128s_message(
    public_key: &B256,
    signature: &[u8],
    hash_slh_dsa_message: &[u8],
) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        VerifyingKey::<Sha2_128s>::try_from(public_key.as_slice()),
        Signature::<Sha2_128s>::try_from(signature),
    ) else {
        return false;
    };
    public_key
        .slh_verify_internal(&[hash_slh_dsa_message], &signature)
        .is_ok()
}

/// Deterministic SLH-DSA-SHA2-128s keys and signatures for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod slh_dsa_test_utils {
    use super::*;
    use slh_dsa::SigningKey;

    /// A deterministic SLH-DSA-SHA2-128s signing key derived from `seed`.
    pub fn signing_key(seed: u8) -> SigningKey<Sha2_128s> {
        SigningKey::slh_keygen_internal(&[seed; 16], &[seed ^ 0xff; 16], &[seed; 16])
    }

    /// The 32-byte public key of `key`.
    pub fn public_key(key: &SigningKey<Sha2_128s>) -> B256 {
        B256::from_slice(&key.as_ref().to_bytes())
    }

    /// The deterministic HashSLH-DSA signature of `payload` by `key`.
    pub fn sign(key: &SigningKey<Sha2_128s>, payload: &SlhDsaPayload) -> Vec<u8> {
        key.slh_sign_internal(&[&payload.hash_slh_dsa_message()], None)
            .to_bytes()
            .to_vec()
    }
    /// A deterministic SLH-DSA-SHAKE-256s signing key derived from `seed`.
    pub fn signing_key_256s(seed: u8) -> SigningKey<Shake256s> {
        SigningKey::slh_keygen_internal(&[seed; 32], &[seed ^ 0xff; 32], &[seed; 32])
    }

    /// The 64-byte public key of `key`.
    pub fn public_key_256s(key: &SigningKey<Shake256s>) -> B512 {
        B512::from_slice(&key.as_ref().to_bytes())
    }

    /// The deterministic HashSLH-DSA-SHAKE-256s signature of `payload` by `key`.
    pub fn sign_256s(key: &SigningKey<Shake256s>, payload: &SlhDsaPayload) -> Vec<u8> {
        key.slh_sign_internal(&[&payload.hash_slh_dsa_256s_message()], None)
            .to_bytes()
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{slh_dsa_test_utils::*, *};

    #[test]
    fn lengths_match_fips_205() {
        let key = signing_key(1);
        let payload = SlhDsaPayload::configurable_tx(&[0x76], Address::ZERO, 0);
        assert_eq!(public_key(&key).len(), SLH_DSA_128S_PUBLIC_KEY_LENGTH);
        assert_eq!(sign(&key, &payload).len(), SLH_DSA_128S_SIGNATURE_LENGTH);
    }

    #[test]
    fn hash_slh_dsa_round_trip() {
        let account = Address::repeat_byte(0x11);
        let payload = SlhDsaPayload::configurable_tx(&[0x76, 0x01, 0x02], account, 0);
        let key = signing_key(7);
        let pk = public_key(&key);
        let sig = sign(&key, &payload);
        assert!(verify_slh_dsa_128s(&pk, &sig, &payload));

        // Another role, version, key or message does not verify, nor a truncated signature.
        let other_role = SlhDsaPayload {
            context: SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT,
            message: payload.message.clone(),
        };
        assert!(!verify_slh_dsa_128s(&pk, &sig, &other_role));
        let other_version = SlhDsaPayload::configurable_tx(&[0x76, 0x01, 0x02], account, 1);
        assert!(!verify_slh_dsa_128s(&pk, &sig, &other_version));
        assert!(!verify_slh_dsa_128s(
            &public_key(&signing_key(8)),
            &sig,
            &payload
        ));
        let mut tampered = sig.clone();
        tampered[100] ^= 1;
        assert!(!verify_slh_dsa_128s(&pk, &tampered, &payload));
        assert!(!verify_slh_dsa_128s(&pk, &sig[1..], &payload));

        // A pure-mode signature over the same message and context never verifies.
        let pure = key
            .try_sign_with_context(&payload.message, payload.context, None)
            .unwrap()
            .to_bytes()
            .to_vec();
        assert!(!verify_slh_dsa_128s(&pk, &pure, &payload));
    }

    #[test]
    fn hash_slh_dsa_256s_round_trip() {
        let account = Address::repeat_byte(0x11);
        let payload = SlhDsaPayload::configurable_tx(&[0x76, 0x01, 0x02], account, 0);
        let key = signing_key_256s(7);
        let pk = public_key_256s(&key);
        let sig = sign_256s(&key, &payload);
        assert_eq!(pk.len(), SLH_DSA_256S_PUBLIC_KEY_LENGTH);
        assert_eq!(sig.len(), SLH_DSA_256S_SIGNATURE_LENGTH);
        assert!(verify_slh_dsa_256s(&pk, &sig, &payload));

        // Another role, the 128s prehash, or a tampered signature does not verify.
        let other_role = SlhDsaPayload {
            context: SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT,
            message: payload.message.clone(),
        };
        assert!(!verify_slh_dsa_256s(&pk, &sig, &other_role));
        assert!(!verify_slh_dsa_256s_message(
            &pk,
            &sig,
            &payload.hash_slh_dsa_message()
        ));
        let mut tampered = sig.clone();
        tampered[100] ^= 1;
        assert!(!verify_slh_dsa_256s(&pk, &tampered, &payload));
        assert!(derive_slh_dsa_256s_owner_id(&pk).is_some());
    }

    #[test]
    fn role_payloads_match_tip_1190() {
        let account = Address::repeat_byte(0x22);
        let tx = SlhDsaPayload::configurable_tx(&[0xaa; 5], account, 7);
        assert_eq!(tx.context, b"tempo:configurable-account:tx:v1");
        assert_eq!(
            tx.message,
            [&[0xaa; 5][..], account.as_slice(), &7u64.to_be_bytes()].concat()
        );
        let message = SlhDsaPayload::configurable_message(B256::repeat_byte(0xbb), account, 0);
        assert_eq!(message.context, b"tempo:configurable-account:message:v1");
        assert_eq!(
            message.message,
            [&[0xbb; 32][..], account.as_slice(), &[0u8; 8][..]].concat()
        );
    }

    #[test]
    fn message_format_matches_fips_205() {
        let payload = SlhDsaPayload::configurable_tx(&[0xab; 32], Address::ZERO, 0);
        let context = payload.context;
        let m = payload.hash_slh_dsa_message();
        assert_eq!(m[0], 0x01);
        assert_eq!(usize::from(m[1]), context.len());
        assert_eq!(&m[2..2 + context.len()], context);
        assert_eq!(&m[2 + context.len()..][..11], &OID_SHA256);
        assert_eq!(
            &m[2 + context.len() + 11..],
            Sha256::digest(&payload.message).as_slice()
        );
    }
}
