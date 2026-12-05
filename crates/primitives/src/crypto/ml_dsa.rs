//! ML-DSA-87 (FIPS 204) signatures (TIP-1193, signature type `0x0a`).
//!
//! Signatures are pure-mode ML-DSA (FIPS 204 Algorithms 2 and 3, domain byte `0x00`) over the
//! 64-byte message `M = SHA-512(X)`, where `X` is a TIP-1190 role payload, under that role's
//! FIPS 204 context string ([`SlhDsaPayload::context`]). HashML-DSA is never accepted.

use super::SlhDsaPayload;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, B512, Keccak256};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update},
};

/// Public key length of ML-DSA-87: `pkEncode(rho, t1)`.
pub const ML_DSA_87_PUBLIC_KEY_LENGTH: usize = 2_592;

/// Signature length of ML-DSA-87.
pub const ML_DSA_87_SIGNATURE_LENGTH: usize = 4_627;

/// Domain prefix of the ML-DSA-87 address derivation.
pub const ML_DSA_87_ADDRESS_DOMAIN: &[u8] = b"tempo:ml-dsa-87:address:v1";

/// A TIP-1190 role payload prehashed once for each post-quantum scheme among one role's approvals:
/// every approval of a scheme verifies against the same message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedPayload {
    /// FIPS 204/205 context of the role.
    pub context: &'static [u8],
    /// HashSLH-DSA message `M'` ([`SlhDsaPayload::hash_slh_dsa_message`]), if the role has an
    /// SLH-DSA approval.
    pub slh_dsa: Option<Vec<u8>>,
    /// ML-DSA message `SHA-512(X)` ([`SlhDsaPayload::ml_dsa_message`]), if the role has an ML-DSA
    /// approval.
    pub ml_dsa: Option<B512>,
}

impl PreparedPayload {
    /// A key binding `inner_digest` to this role and its prehashed messages, so a quorum verified
    /// for one role never matches another role over the same digest.
    pub fn cache_key(&self, inner_digest: B256) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(inner_digest);
        hasher.update([
            u8::from(self.slh_dsa.is_some()),
            u8::from(self.ml_dsa.is_some()),
        ]);
        hasher.update(self.context);
        if let Some(message) = &self.slh_dsa {
            hasher.update(message);
        }
        if let Some(message) = &self.ml_dsa {
            hasher.update(message);
        }
        hasher.finalize()
    }
}

impl SlhDsaPayload {
    /// Prehashes this role payload once for SLH-DSA if `slh_dsa` and once for ML-DSA if `ml_dsa`.
    pub fn prepare(&self, slh_dsa: bool, ml_dsa: bool) -> PreparedPayload {
        PreparedPayload {
            context: self.context,
            slh_dsa: slh_dsa.then(|| self.hash_slh_dsa_message()),
            ml_dsa: ml_dsa.then(|| self.ml_dsa_message()),
        }
    }

    /// The ML-DSA-87 message `M = SHA-512(X)` of this role (TIP-1193), signed in pure mode under
    /// [`Self::context`].
    pub fn ml_dsa_message(&self) -> B512 {
        B512::from_slice(&Sha512::digest(&self.message))
    }
}

/// Derives the 20-byte address of an ML-DSA-87 public key:
/// `last20(SHAKE256("tempo:ml-dsa-87:address:v1" || public_key, 256))`.
pub fn derive_ml_dsa_87_address(public_key: &[u8]) -> Address {
    let mut digest = B256::ZERO;
    Shake256::default()
        .chain(ML_DSA_87_ADDRESS_DOMAIN)
        .chain(public_key)
        .finalize_xof_into(digest.as_mut_slice());
    Address::from_word(digest)
}

/// Whether `signature` is an ML-DSA-87 signature by `public_key` over the role payload `payload`
/// (TIP-1193).
pub fn verify_ml_dsa_87(public_key: &[u8], signature: &[u8], payload: &SlhDsaPayload) -> bool {
    verify_ml_dsa_87_message(
        public_key,
        signature,
        payload.context,
        &payload.ml_dsa_message(),
    )
}

/// Whether `signature` is a pure-mode ML-DSA-87 signature by `public_key` over the already
/// prehashed role message `message` ([`SlhDsaPayload::ml_dsa_message`]) under `context`.
///
/// Lets one signing role prehash its payload once and verify every approval against it.
pub fn verify_ml_dsa_87_message(
    public_key: &[u8],
    signature: &[u8],
    context: &[u8],
    message: &B512,
) -> bool {
    verify_pure(public_key, signature, context, message.as_slice())
}

/// FIPS 204 `ML-DSA.Verify` (Algorithm 3) of an encoded ML-DSA-87 `signature` over `message`.
fn verify_pure(public_key: &[u8], signature: &[u8], context: &[u8], message: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        EncodedVerifyingKey::<MlDsa87>::try_from(public_key),
        EncodedSignature::<MlDsa87>::try_from(signature),
    ) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public_key).verify_with_context(message, context, &signature)
}

/// Deterministic ML-DSA-87 keys and signatures for tests.
#[cfg(any(test, feature = "test-utils"))]
pub mod ml_dsa_test_utils {
    use super::*;
    use alloc::vec::Vec;
    use ml_dsa::{B32, SigningKey};

    /// A deterministic ML-DSA-87 signing key derived from `seed`.
    pub fn signing_key(seed: u8) -> SigningKey<MlDsa87> {
        SigningKey::from_seed(&B32::from([seed; 32]))
    }

    /// The 2,592-byte public key of `key`.
    pub fn public_key(key: &SigningKey<MlDsa87>) -> Vec<u8> {
        key.expanded_key().verifying_key().encode().to_vec()
    }

    /// The deterministic ML-DSA-87 signature of `payload` by `key`.
    pub fn sign(key: &SigningKey<MlDsa87>, payload: &SlhDsaPayload) -> Vec<u8> {
        key.expanded_key()
            .sign_deterministic(payload.ml_dsa_message().as_slice(), payload.context)
            .expect("TIP-1190 contexts are at most 255 bytes")
            .encode()
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{ml_dsa_test_utils::*, *};
    use crate::crypto::{
        SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT, SLH_DSA_MESSAGE_CONTEXT, SLH_DSA_TX_CONTEXT,
    };
    use alloy_primitives::{address, hex};
    use ml_dsa::{B32, ExpandedSigningKey, ExpandedSigningKeyBytes, SigningKey};
    use serde_json::Value;

    /// NIST ACVP ML-DSA-87 vectors (external interface, pure mode).
    const ACVP: &str = include_str!("../../tests/fixtures/acvp_ml_dsa_87.json");

    fn acvp(set: &str) -> Vec<Value> {
        serde_json::from_str::<Value>(ACVP).unwrap()[set]
            .as_array()
            .unwrap()
            .clone()
    }

    fn field(case: &Value, name: &str) -> Vec<u8> {
        hex::decode(case[name].as_str().unwrap()).unwrap()
    }

    #[test]
    fn acvp_sig_ver() {
        let cases = acvp("sigVer");
        assert!(cases.iter().any(|case| case["testPassed"] == true));
        assert!(cases.iter().any(|case| case["testPassed"] == false));
        for case in cases {
            assert_eq!(
                verify_pure(
                    &field(&case, "pk"),
                    &field(&case, "signature"),
                    &field(&case, "context"),
                    &field(&case, "message"),
                ),
                case["testPassed"].as_bool().unwrap(),
                "tcId {} ({})",
                case["tcId"],
                case["reason"]
            );
        }
    }

    #[test]
    fn acvp_key_gen() {
        for case in acvp("keyGen") {
            let key = SigningKey::<MlDsa87>::from_seed(
                &B32::try_from(&field(&case, "seed")[..]).unwrap(),
            );
            assert_eq!(
                key.expanded_key().verifying_key().encode().to_vec(),
                field(&case, "pk"),
                "tcId {}",
                case["tcId"]
            );
        }
    }

    /// Hedged `ML-DSA.Sign` framing as Tempo signers use it: `M' = 0x00 || len(ctx) || ctx || M`
    /// with fresh `rnd`.
    #[test]
    #[expect(
        deprecated,
        reason = "ACVP sigGen vectors carry the expanded key, not its seed"
    )]
    fn acvp_hedged_sig_gen() {
        for case in acvp("sigGenHedged") {
            let key = ExpandedSigningKey::<MlDsa87>::from_expanded(
                &ExpandedSigningKeyBytes::<MlDsa87>::try_from(&field(&case, "sk")[..]).unwrap(),
            );
            let context = field(&case, "context");
            let signature = key.sign_internal(
                &[
                    &[0x00, u8::try_from(context.len()).unwrap()],
                    &context,
                    &field(&case, "message"),
                ],
                &B32::try_from(&field(&case, "rnd")[..]).unwrap(),
            );
            assert_eq!(
                signature.encode().to_vec(),
                field(&case, "signature"),
                "tcId {}",
                case["tcId"]
            );
        }
    }

    /// Cross-implementation vector (RustCrypto, fips204, libcrux, ox/noble, dilithium-py): seed
    /// `0x42 * 32` signs `X = 0x00..=0xff` in the `tempo:tx:v1` role, deterministically.
    #[test]
    fn interop_vector_tx_role() {
        let key = signing_key(0x42);
        let pk = public_key(&key);
        let payload = SlhDsaPayload::tx(&(0..=255u8).collect::<Vec<_>>());
        assert_eq!(
            payload.ml_dsa_message(),
            B512::from(hex!(
                "1e7b80bc8edc552c8feeb2780e111477e5bc70465fac1a77b29b35980c3f0ce4a036a6c9462036824bd56801e62af7e9feba5c22ed8a5af877bf7de117dcac6d"
            ))
        );
        assert_eq!(
            sha2::Sha256::digest(&pk).as_slice(),
            hex!("45a9a541defc3959ee916f5fa0a692dd5fb2141256e8ae59d700cf1fea16aafa")
        );
        let signature = sign(&key, &payload);
        assert_eq!(
            sha2::Sha256::digest(&signature).as_slice(),
            hex!("55a5730d546fe0ccca99abad77e73a465edc01dfcacdb93f9fbd0cf397463970")
        );
        assert!(verify_ml_dsa_87(&pk, &signature, &payload));
        assert_eq!(
            derive_ml_dsa_87_address(&pk),
            address!("0x6420af2356bb55641b75a9dac5d21629c4b02f8e")
        );
        // ox's vector: seed `0x07 * 32`.
        assert_eq!(
            derive_ml_dsa_87_address(&public_key(&signing_key(0x07))),
            address!("0xde12ea8d985871cc98883b2765d1630c614132ff")
        );
    }

    #[test]
    fn lengths_match_fips_204() {
        let key = signing_key(1);
        let payload = SlhDsaPayload::configurable_tx(&[0x76], Address::ZERO, 0);
        assert_eq!(public_key(&key).len(), ML_DSA_87_PUBLIC_KEY_LENGTH);
        assert_eq!(sign(&key, &payload).len(), ML_DSA_87_SIGNATURE_LENGTH);
    }

    #[test]
    fn round_trip_binds_role_key_and_message() {
        let account = Address::repeat_byte(0x11);
        let payload = SlhDsaPayload::configurable_tx(&[0x76, 0x01, 0x02], account, 0);
        let key = signing_key(7);
        let pk = public_key(&key);
        let sig = sign(&key, &payload);
        assert!(verify_ml_dsa_87(&pk, &sig, &payload));

        // Another role, version, key or message does not verify, nor a malformed signature.
        let other_role = SlhDsaPayload {
            context: SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT,
            message: payload.message.clone(),
        };
        assert!(!verify_ml_dsa_87(&pk, &sig, &other_role));
        let other_version = SlhDsaPayload::configurable_tx(&[0x76, 0x01, 0x02], account, 1);
        assert!(!verify_ml_dsa_87(&pk, &sig, &other_version));
        assert!(!verify_ml_dsa_87(
            &public_key(&signing_key(8)),
            &sig,
            &payload
        ));
        let mut tampered = sig.clone();
        tampered[100] ^= 1;
        assert!(!verify_ml_dsa_87(&pk, &tampered, &payload));
        assert!(!verify_ml_dsa_87(&pk, &sig[1..], &payload));
        assert!(!verify_ml_dsa_87(&pk[1..], &sig, &payload));

        // Signing `X` itself rather than `SHA-512(X)` does not verify.
        let unhashed = key
            .expanded_key()
            .sign_deterministic(&payload.message, payload.context)
            .unwrap()
            .encode()
            .to_vec();
        assert!(!verify_ml_dsa_87(&pk, &unhashed, &payload));
    }

    #[test]
    fn hedged_signature_verifies() {
        let key = signing_key(3);
        let payload = SlhDsaPayload::message(B256::repeat_byte(0x42));
        // `ML-DSA.Sign` with fresh randomness: `M' = 0x00 || len(ctx) || ctx || M`.
        let hedged = key
            .expanded_key()
            .sign_internal(
                &[
                    &[0x00, payload.context.len() as u8],
                    payload.context,
                    payload.ml_dsa_message().as_slice(),
                ],
                &B32::from([0x5a; 32]),
            )
            .encode()
            .to_vec();
        assert_ne!(hedged, sign(&key, &payload));
        assert!(verify_ml_dsa_87(&public_key(&key), &hedged, &payload));
    }

    #[test]
    fn hash_ml_dsa_signature_never_verifies() {
        let key = signing_key(4);
        let payload = SlhDsaPayload::tx(b"\x76tx");
        // HashML-DSA framing (domain byte `0x01`) over the same message and context.
        let prehash = key
            .expanded_key()
            .sign_internal(
                &[
                    &[0x01, payload.context.len() as u8],
                    payload.context,
                    payload.ml_dsa_message().as_slice(),
                ],
                &B32::default(),
            )
            .encode()
            .to_vec();
        assert!(!verify_ml_dsa_87(&public_key(&key), &prehash, &payload));
    }

    #[test]
    fn role_messages_use_tip_1190_contexts() {
        let hash = B256::repeat_byte(0xbb);
        let message = SlhDsaPayload::message(hash);
        assert_eq!(message.context, SLH_DSA_MESSAGE_CONTEXT);
        assert_eq!(
            message.ml_dsa_message().as_slice(),
            Sha512::digest(hash).as_slice()
        );
        assert_eq!(SlhDsaPayload::tx(&[1]).context, SLH_DSA_TX_CONTEXT);
    }

    #[test]
    fn address_is_last_20_bytes_of_domain_separated_shake256() {
        let pk = public_key(&signing_key(9));
        let mut expected = [0u8; 32];
        Shake256::default()
            .chain(b"tempo:ml-dsa-87:address:v1")
            .chain(&pk)
            .finalize_xof_into(&mut expected);
        assert_eq!(derive_ml_dsa_87_address(&pk).as_slice(), &expected[12..]);
        assert_ne!(
            derive_ml_dsa_87_address(&pk),
            derive_ml_dsa_87_address(&public_key(&signing_key(10)))
        );
    }
}
