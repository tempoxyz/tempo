//! HashSLH-DSA-SHAKE-128s (FIPS 205 with a 64-byte SHAKE256 prehash) signatures
//! (TIP-1190, signature type `0x06`).
//!
//! Verification formats the HashSLH-DSA message `M'` (FIPS 205 Algorithm 25) here and checks it
//! with RustCrypto `slh-dsa`'s `slh_verify_internal` (Algorithm 20): the crate's public API is
//! pure-mode SLH-DSA only, which TIP-1190 never accepts.

use alloc::vec::Vec;
use alloy_primitives::{Address, B256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use slh_dsa::{Shake128s, Signature, VerifyingKey};

/// Public key length of SLH-DSA-SHAKE-128s: `PK.seed || PK.root`.
pub const SLH_DSA_128S_PUBLIC_KEY_LENGTH: usize = 32;

/// Signature length of SLH-DSA-SHAKE-128s.
pub const SLH_DSA_128S_SIGNATURE_LENGTH: usize = 7_856;

/// Domain prefix of the SLH-DSA-SHAKE-128s address derivation.
pub const SLH_DSA_128S_ADDRESS_DOMAIN: &[u8] = b"tempo:slh-dsa:shake-128s:address:v1";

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

/// FIPS 205 context of a direct SLH-DSA access key signing a Keychain V2 transaction (TIP-1190 §2).
pub const SLH_DSA_KEYCHAIN_TX_CONTEXT: &[u8] = b"tempo:keychain:tx:v1";

/// FIPS 205 context of an SLH-DSA owner approval of a configurable delegate signing a Keychain V2
/// transaction (TIP-1190 §2).
pub const SLH_DSA_CONFIGURABLE_KEYCHAIN_TX_CONTEXT: &[u8] =
    b"tempo:configurable-account:keychain:v1";

/// FIPS 205 context of an SLH-DSA root signing an inline key authorization (TIP-1190 §2).
pub const SLH_DSA_KEY_AUTH_CONTEXT: &[u8] = b"tempo:key-auth:v1";

/// FIPS 205 context of an SLH-DSA owner approval of a configurable account signing an inline key
/// authorization (TIP-1190 §2).
pub const SLH_DSA_CONFIGURABLE_KEY_AUTH_CONTEXT: &[u8] = b"tempo:configurable-account:key-auth:v1";

/// FIPS 205 context of a direct SLH-DSA access key checked by `verifyKeychain` and
/// `verifyKeychainAdmin` (TIP-1190 §2).
pub const SLH_DSA_KEYCHAIN_MESSAGE_CONTEXT: &[u8] = b"tempo:keychain:message:v1";

/// FIPS 205 context of an SLH-DSA owner approval of a configurable delegate checked by
/// `verifyKeychain` (TIP-1190 §2).
pub const SLH_DSA_CONFIGURABLE_KEYCHAIN_MESSAGE_CONTEXT: &[u8] =
    b"tempo:configurable-account:keychain-message:v1";

/// Keychain V2 envelope prefix that leads every keychain role's payload.
const KEYCHAIN_V2_PREFIX: u8 = 0x04;

/// DER-encoded OID of SHAKE256 (`2.16.840.1.101.3.4.2.12`), the HashSLH-DSA prehash.
const OID_SHAKE256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
];

/// Length of the HashSLH-DSA prehash `PH(X) = SHAKE256(X, 512)`.
const PREHASH_LENGTH: usize = 64;

/// The first `N` bytes of SHAKE256 over the concatenation of `parts`.
fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

/// The HashSLH-DSA message `M' = 0x01 || len(ctx) || ctx || OID || SHAKE256(X, 512)` of
/// FIPS 205 Algorithms 23 and 25 with TIP-1190's SHAKE256 prehash.
fn hash_slh_dsa_message(context: &[u8], message: &[u8]) -> Vec<u8> {
    let context_len = u8::try_from(context.len()).expect("TIP-1190 contexts are at most 255 bytes");
    let mut m = Vec::with_capacity(2 + context.len() + OID_SHAKE256.len() + PREHASH_LENGTH);
    m.push(0x01);
    m.push(context_len);
    m.extend_from_slice(context);
    m.extend_from_slice(&OID_SHAKE256);
    m.extend_from_slice(&shake256::<PREHASH_LENGTH>(&[message]));
    m
}

/// What an SLH-DSA owner signs for one TIP-1190 §3 role: the role's FIPS 205 context and its
/// message `X`, which HashSLH-DSA prehashes with SHAKE256.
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

    /// A direct access key signing a Keychain V2 transaction: `X = 0x04 || S || user_address`.
    pub fn keychain_tx(signing_bytes: &[u8], user_address: Address) -> Self {
        Self::keychain(SLH_DSA_KEYCHAIN_TX_CONTEXT, signing_bytes, user_address)
    }

    /// A configurable delegate signing a Keychain V2 transaction:
    /// `X = 0x04 || S || user_address || delegate_account || version`.
    pub fn configurable_keychain_tx(
        signing_bytes: &[u8],
        user_address: Address,
        delegate_account: Address,
        version: u64,
    ) -> Self {
        Self::configurable_keychain(
            SLH_DSA_CONFIGURABLE_KEYCHAIN_TX_CONTEXT,
            signing_bytes,
            user_address,
            delegate_account,
            version,
        )
    }

    /// A root signing an inline key authorization: `X = K`, the authorization's unsigned RLP.
    pub fn key_auth(authorization_rlp: &[u8]) -> Self {
        Self {
            context: SLH_DSA_KEY_AUTH_CONTEXT,
            message: authorization_rlp.to_vec(),
        }
    }

    /// A configurable account signing an inline key authorization:
    /// `X = K || account || version`.
    pub fn configurable_key_auth(authorization_rlp: &[u8], account: Address, version: u64) -> Self {
        Self::configurable(
            SLH_DSA_CONFIGURABLE_KEY_AUTH_CONTEXT,
            authorization_rlp,
            account,
            version,
        )
    }

    /// A direct access key for `verifyKeychain` / `verifyKeychainAdmin`:
    /// `X = 0x04 || hash || account`.
    pub fn keychain_message(hash: B256, account: Address) -> Self {
        Self::keychain(SLH_DSA_KEYCHAIN_MESSAGE_CONTEXT, hash.as_slice(), account)
    }

    /// A configurable delegate for `verifyKeychain`:
    /// `X = 0x04 || hash || account || delegate_account || version`.
    pub fn configurable_keychain_message(
        hash: B256,
        account: Address,
        delegate_account: Address,
        version: u64,
    ) -> Self {
        Self::configurable_keychain(
            SLH_DSA_CONFIGURABLE_KEYCHAIN_MESSAGE_CONTEXT,
            hash.as_slice(),
            account,
            delegate_account,
            version,
        )
    }

    fn keychain(context: &'static [u8], signed: &[u8], user_address: Address) -> Self {
        let mut message = Vec::with_capacity(1 + signed.len() + 20);
        message.push(KEYCHAIN_V2_PREFIX);
        message.extend_from_slice(signed);
        message.extend_from_slice(user_address.as_slice());
        Self { context, message }
    }

    fn configurable_keychain(
        context: &'static [u8],
        signed: &[u8],
        user_address: Address,
        delegate_account: Address,
        version: u64,
    ) -> Self {
        let mut payload = Self::keychain(context, signed, user_address);
        payload
            .message
            .extend_from_slice(delegate_account.as_slice());
        payload.message.extend_from_slice(&version.to_be_bytes());
        payload
    }

    fn configurable(context: &'static [u8], signed: &[u8], account: Address, version: u64) -> Self {
        let mut message = Vec::with_capacity(signed.len() + 20 + 8);
        message.extend_from_slice(signed);
        message.extend_from_slice(account.as_slice());
        message.extend_from_slice(&version.to_be_bytes());
        Self { context, message }
    }

    /// The HashSLH-DSA message `M' = 0x01 || len(ctx) || ctx || OID || SHAKE256(X, 512)` that an
    /// owner signs with `slh_sign_internal` (FIPS 205 Algorithm 23).
    pub fn hash_slh_dsa_message(&self) -> Vec<u8> {
        hash_slh_dsa_message(self.context, &self.message)
    }
}

/// Derives the 20-byte address of an SLH-DSA-SHAKE-128s public key:
/// `last20(SHAKE256("tempo:slh-dsa:shake-128s:address:v1" || public_key, 256))`.
pub fn derive_slh_dsa_128s_address(public_key: &B256) -> Address {
    Address::from_word(B256::from(shake256::<32>(&[
        SLH_DSA_128S_ADDRESS_DOMAIN,
        public_key.as_slice(),
    ])))
}

/// Whether `signature` is a HashSLH-DSA-SHAKE-128s signature (FIPS 205 Algorithm 25, SHAKE256
/// prehash) by `public_key` over `payload`.
pub fn verify_slh_dsa_128s(public_key: &B256, signature: &[u8], payload: &SlhDsaPayload) -> bool {
    verify_slh_dsa_128s_message(public_key, signature, &payload.hash_slh_dsa_message())
}

/// Whether `signature` is an SLH-DSA-SHAKE-128s signature by `public_key` over the already
/// formatted HashSLH-DSA message `hash_slh_dsa_message` ([`SlhDsaPayload::hash_slh_dsa_message`]).
///
/// Lets one signing role prehash its payload once and verify every approval against it.
pub fn verify_slh_dsa_128s_message(
    public_key: &B256,
    signature: &[u8],
    hash_slh_dsa_message: &[u8],
) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        VerifyingKey::<Shake128s>::try_from(public_key.as_slice()),
        Signature::<Shake128s>::try_from(signature),
    ) else {
        return false;
    };
    public_key
        .slh_verify_internal(&[hash_slh_dsa_message], &signature)
        .is_ok()
}

/// Deterministic SLH-DSA-SHAKE-128s keys and signatures for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod slh_dsa_test_utils {
    use super::*;
    use slh_dsa::SigningKey;

    /// A deterministic SLH-DSA-SHAKE-128s signing key derived from `seed`.
    pub fn signing_key(seed: u8) -> SigningKey<Shake128s> {
        SigningKey::slh_keygen_internal(&[seed; 16], &[seed ^ 0xff; 16], &[seed; 16])
    }

    /// The 32-byte public key of `key`.
    pub fn public_key(key: &SigningKey<Shake128s>) -> B256 {
        B256::from_slice(&key.as_ref().to_bytes())
    }

    /// The deterministic HashSLH-DSA signature of `payload` by `key`.
    pub fn sign(key: &SigningKey<Shake128s>, payload: &SlhDsaPayload) -> Vec<u8> {
        key.slh_sign_internal(&[&payload.hash_slh_dsa_message()], None)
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

    /// NIST ACVP `SLH-DSA-sigGen-FIPS205` tcId 230: deterministic HashSLH-DSA-SHAKE-128s with a
    /// SHAKE-256 prehash, as a "pk sk context message signature" hex line.
    #[test]
    fn hash_slh_dsa_matches_nist_acvp_vector() {
        let fields: Vec<Vec<u8>> =
            include_str!("fixtures/acvp_slh_dsa_shake_128s_shake256_prehash.txt")
                .split_whitespace()
                .map(|field| alloy_primitives::hex::decode(field).unwrap())
                .collect();
        let [pk, sk, context, message, expected] = &fields[..] else {
            panic!("expected five fields")
        };
        let m = hash_slh_dsa_message(context, message);

        // Signing reproduces NIST's signature, and it verifies.
        let key = slh_dsa::SigningKey::<Shake128s>::try_from(sk.as_slice()).unwrap();
        assert_eq!(
            key.slh_sign_internal(&[&m], None).to_bytes().to_vec(),
            *expected
        );
        let pk = B256::from_slice(pk);
        assert!(verify_slh_dsa_128s_message(&pk, expected, &m));

        // Another prehash OID, a double prehash or pure mode does not verify.
        let mut wrong_oid = m;
        wrong_oid[2 + context.len() + 10] = 0x01;
        assert!(!verify_slh_dsa_128s_message(&pk, expected, &wrong_oid));
        let double = hash_slh_dsa_message(context, &shake256::<PREHASH_LENGTH>(&[message]));
        assert!(!verify_slh_dsa_128s_message(&pk, expected, &double));
        let pure = [&[0x00, context.len() as u8][..], context, message].concat();
        assert!(!verify_slh_dsa_128s_message(&pk, expected, &pure));

        // TIP-1190 address of NIST's key, computed independently with Python's hashlib.
        assert_eq!(
            derive_slh_dsa_128s_address(&pk),
            alloy_primitives::address!("0xe199bcd38e0dfc05bd6fbeb18203974ef196aa7a")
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
        assert_eq!(&m[2 + context.len()..][..11], &OID_SHAKE256);
        assert_eq!(
            &m[2 + context.len() + 11..],
            shake256::<PREHASH_LENGTH>(&[&payload.message]).as_slice()
        );
    }
}
