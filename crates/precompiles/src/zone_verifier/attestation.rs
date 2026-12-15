//! Gas-metered AWS Nitro and Google Confidential Space attestation verification for the Zone
//! verifier.

use tempo_confidential_space_attestation::{
    AwsLcRsa, ConfidentialSpaceAttestation, MAX_TOKEN_SIZE, parse_token,
    verify_parsed as verify_parsed_token,
};
use tempo_nitro_attestation::{
    AwsLcP384, MAX_DOCUMENT_SIZE, NitroAttestation, P384_FIXED_SIGNATURE_SIZE,
    P384_PUBLIC_KEY_SIZE, P384Verifier, SHA384_SIZE, Sha384Hasher, parse_attestation,
    verify_parsed,
};

use crate::storage::StorageCtx;
use tempo_primitives::crypto;

pub(super) const BASE_GAS: u64 = 40_000;
pub(super) const SIGNATURE_GAS: u64 = 150_000;

/// Parses and verifies a Nitro attestation against `root_der` at the given block timestamp.
/// Base gas is charged before parsing, and signature gas before cryptographic verification.
///
/// Returns `Ok(Some(_))` for a valid attestation, `Ok(None)` for validation failure.
pub(super) fn verify_attestation_with_root(
    document: &[u8],
    block_timestamp: u64,
    root_der: &[u8],
) -> crate::error::Result<Option<NitroAttestation>> {
    if document.len() > MAX_DOCUMENT_SIZE {
        return Ok(None);
    }

    StorageCtx.deduct_gas(BASE_GAS)?;
    let Ok(parsed) = parse_attestation(document) else {
        return Ok(None);
    };

    let verification_gas = u64::try_from(parsed.signature_count())
        .unwrap_or(u64::MAX)
        .saturating_mul(SIGNATURE_GAS);
    StorageCtx.deduct_gas(verification_gas)?;

    Ok(verify_parsed(parsed, block_timestamp, root_der, &Verifier).ok())
}

/// Parses and verifies a Confidential Space token against `root_der` at the given block timestamp.
/// Base gas is charged before parsing, and signature gas before cryptographic verification.
///
/// Returns `Ok(Some(_))` for a valid token, `Ok(None)` for validation failure.
pub(super) fn verify_confidential_space_with_root(
    token: &[u8],
    block_timestamp: u64,
    root_der: &[u8],
) -> crate::error::Result<Option<ConfidentialSpaceAttestation>> {
    if token.len() > MAX_TOKEN_SIZE {
        return Ok(None);
    }

    StorageCtx.deduct_gas(BASE_GAS)?;
    let Ok(parsed) = parse_token(token) else {
        return Ok(None);
    };

    let verification_gas = u64::try_from(parsed.signature_count())
        .unwrap_or(u64::MAX)
        .saturating_mul(SIGNATURE_GAS);
    StorageCtx.deduct_gas(verification_gas)?;

    Ok(verify_parsed_token(parsed, block_timestamp, root_der, &AwsLcRsa).ok())
}

/// The Nitro crate's P-384 verifier, through [`crypto`] so it also accepts mocks.
struct Verifier;

impl Sha384Hasher for Verifier {
    fn sha384(&self, input: &[u8]) -> [u8; SHA384_SIZE] {
        AwsLcP384.sha384(input)
    }
}

impl P384Verifier for Verifier {
    fn validate_public_key(&self, key: &[u8; P384_PUBLIC_KEY_SIZE]) -> bool {
        AwsLcP384.validate_public_key(key)
    }

    fn verify_der(
        &self,
        key: &[u8; P384_PUBLIC_KEY_SIZE],
        digest: &[u8; SHA384_SIZE],
        signature: &[u8],
    ) -> bool {
        crypto::verify_p384_der(key, digest, signature)
    }

    fn verify_fixed(
        &self,
        key: &[u8; P384_PUBLIC_KEY_SIZE],
        digest: &[u8; SHA384_SIZE],
        signature: &[u8; P384_FIXED_SIGNATURE_SIZE],
    ) -> bool {
        crypto::verify_p384_fixed(key, digest, signature)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::test_util::with_storage;

    use base64::Engine;
    use minicbor::Encoder;
    use p384::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};
    use std::{
        str::FromStr,
        time::{Duration, UNIX_EPOCH},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_nitro_attestation::AWS_NITRO_ROOT_DER;
    use x509_cert::{
        Certificate,
        builder::{Builder, CertificateBuilder, Profile},
        der::{Decode, Encode},
        name::Name,
        serial_number::SerialNumber,
        spki::SubjectPublicKeyInfoOwned,
        time::{Time, Validity},
    };

    pub(in crate::zone_verifier) const BLOCK_TIMESTAMP: u64 = 1_800_000_000;
    const PRODUCTION_FIXTURE_TIME: u64 = 1_767_472_867;
    const P384_HALF_ORDER: [u8; 48] = alloy::primitives::hex!(
        "7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9"
    );

    fn production_fixture() -> Vec<u8> {
        let encoded: String =
            include_str!("../../../nitro-attestation/testdata/aws_attestation_2026_01_03.b64")
                .split_whitespace()
                .collect();
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("valid fixture base64")
    }

    fn verify_production_document_at(document: &[u8], timestamp: u64) -> Option<NitroAttestation> {
        with_storage(TempoHardfork::T13, || {
            verify_attestation_with_root(document, timestamp, AWS_NITRO_ROOT_DER).unwrap()
        })
    }

    fn replace_unique(haystack: &mut [u8], needle: &[u8], replacement: &[u8]) {
        assert_eq!(needle.len(), replacement.len());
        let offsets = haystack
            .windows(needle.len())
            .enumerate()
            .filter_map(|(offset, candidate)| (candidate == needle).then_some(offset))
            .collect::<Vec<_>>();
        assert_eq!(offsets.len(), 1, "mutation target must occur exactly once");
        haystack[offsets[0]..offsets[0] + needle.len()].copy_from_slice(replacement);
    }

    fn mutate_leaf_certificate(document: &mut [u8], mutate: impl FnOnce(&mut Vec<u8>)) {
        let original = parse_attestation(document)
            .expect("production fixture parses")
            .certificate;
        let mut modified = original.clone();
        mutate(&mut modified);
        Certificate::from_der(&modified).expect("mutation must preserve certificate DER");
        replace_unique(document, &original, &modified);
    }

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 48]).unwrap()
    }

    fn validity() -> Validity {
        Validity {
            not_before: Time::try_from(UNIX_EPOCH + Duration::from_secs(1_700_000_000)).unwrap(),
            not_after: Time::try_from(UNIX_EPOCH + Duration::from_secs(1_900_000_000)).unwrap(),
        }
    }

    fn build_certificate(
        profile: Profile,
        serial: u32,
        subject: Name,
        subject_key: &SigningKey,
        issuer_key: &SigningKey,
    ) -> Vec<u8> {
        let spki = SubjectPublicKeyInfoOwned::from_key(*subject_key.verifying_key()).unwrap();
        CertificateBuilder::new(
            profile,
            SerialNumber::from(serial),
            validity(),
            subject,
            spki,
            issuer_key,
        )
        .unwrap()
        .build::<DerSignature>()
        .unwrap()
        .to_der()
        .unwrap()
    }

    pub(in crate::zone_verifier) fn fixture(
        user_data: &[u8; 32],
    ) -> (Vec<u8>, Vec<u8>, [[u8; 48]; 3]) {
        fixture_at(user_data, BLOCK_TIMESTAMP * 1_000)
    }

    pub(in crate::zone_verifier) fn fixture_at(
        user_data: &[u8; 32],
        attestation_timestamp: u64,
    ) -> (Vec<u8>, Vec<u8>, [[u8; 48]; 3]) {
        let root_key = signing_key(1);
        let intermediate_key = signing_key(2);
        let leaf_key = signing_key(3);
        let root_name = Name::from_str("CN=Test Nitro Root,O=Tempo,C=US").unwrap();
        let intermediate_name = Name::from_str("CN=Test Nitro Intermediate,O=Tempo,C=US").unwrap();
        let leaf_name = Name::from_str("CN=Test Nitro Leaf,O=Tempo,C=US").unwrap();
        let root = build_certificate(Profile::Root, 1, root_name.clone(), &root_key, &root_key);
        let intermediate = build_certificate(
            Profile::SubCA {
                issuer: root_name,
                path_len_constraint: Some(0),
            },
            2,
            intermediate_name.clone(),
            &intermediate_key,
            &root_key,
        );
        let leaf = build_certificate(
            Profile::Leaf {
                issuer: intermediate_name,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            3,
            leaf_name,
            &leaf_key,
            &intermediate_key,
        );
        let pcrs = [[0x10; 48], [0x11; 48], [0x12; 48]];

        let mut payload = Encoder::new(Vec::new());
        payload.map(9).unwrap();
        payload
            .str("module_id")
            .unwrap()
            .str("test-module")
            .unwrap();
        payload.str("digest").unwrap().str("SHA384").unwrap();
        payload
            .str("timestamp")
            .unwrap()
            .u64(attestation_timestamp)
            .unwrap();
        payload.str("pcrs").unwrap().map(3).unwrap();
        for (index, pcr) in pcrs.iter().enumerate() {
            payload.u8(index as u8).unwrap().bytes(pcr).unwrap();
        }
        payload.str("certificate").unwrap().bytes(&leaf).unwrap();
        payload.str("cabundle").unwrap().array(2).unwrap();
        payload.bytes(&root).unwrap().bytes(&intermediate).unwrap();
        payload.str("public_key").unwrap().null().unwrap();
        payload.str("user_data").unwrap().bytes(user_data).unwrap();
        payload.str("nonce").unwrap().null().unwrap();
        let payload = payload.into_writer();

        let mut protected = Encoder::new(Vec::new());
        protected.map(1).unwrap().i8(1).unwrap().i8(-35).unwrap();
        let protected = protected.into_writer();
        let mut structure = Encoder::new(Vec::new());
        structure.array(4).unwrap();
        structure.str("Signature1").unwrap();
        structure.bytes(&protected).unwrap();
        structure.bytes(&[]).unwrap();
        structure.bytes(&payload).unwrap();
        let signature: Signature = leaf_key.sign(&structure.into_writer());

        let mut cose = Encoder::new(Vec::new());
        cose.tag(minicbor::data::Tag::new(18)).unwrap();
        cose.array(4).unwrap();
        cose.bytes(&protected).unwrap();
        cose.map(0).unwrap();
        cose.bytes(&payload).unwrap();
        cose.bytes(signature.to_bytes().as_slice()).unwrap();
        (cose.into_writer(), root, pcrs)
    }

    pub(in crate::zone_verifier) const CONFIDENTIAL_SPACE_TEST_ROOT: &[u8] =
        include_bytes!("../../../confidential-space-attestation/testdata/root.der");

    /// A Confidential Space token from the attestation crate's test PKI, valid at BLOCK_TIMESTAMP.
    pub(in crate::zone_verifier) fn confidential_space_token(
        nonce: serde_json::Value,
        image_digest: &[u8; 32],
    ) -> Vec<u8> {
        use aws_lc_rs::{
            rand::SystemRandom,
            signature::{RSA_PKCS1_SHA256, RsaKeyPair},
        };
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

        let chain: [&[u8]; 3] = [
            include_bytes!("../../../confidential-space-attestation/testdata/leaf.der"),
            include_bytes!("../../../confidential-space-attestation/testdata/intermediate.der"),
            CONFIDENTIAL_SPACE_TEST_ROOT,
        ];
        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
            "x5c": chain.iter().map(|der| STANDARD.encode(der)).collect::<Vec<_>>(),
        });
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "nbf": BLOCK_TIMESTAMP,
            "exp": BLOCK_TIMESTAMP + 3_600,
            "eat_nonce": nonce,
            "secboot": true,
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "dbgstat": "disabled-since-boot",
            "submods": {
                "confidential_space": {"support_attributes": ["STABLE"]},
                "container": {
                    "image_digest": format!("sha256:{}", alloy::primitives::hex::encode(image_digest)),
                },
            },
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let key = RsaKeyPair::from_pkcs8(include_bytes!(
            "../../../confidential-space-attestation/testdata/leaf_key.pk8"
        ))
        .unwrap();
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)).into_bytes()
    }

    #[test]
    fn verifies_production_attestation_and_accepts_high_s() {
        let document = production_fixture();
        let parsed = parse_attestation(&document).expect("production fixture parses");
        assert!(parsed.signature[48..] > P384_HALF_ORDER[..]);
        assert_eq!(
            Sha256::digest(&parsed.certificate)[..],
            alloy::primitives::hex!(
                "37dbbf810aba51d3423c84f6999b6bd0fcf008d9af094ae419134647bd41aa07"
            )
        );

        with_storage(TempoHardfork::T13, || {
            let verified = verify_attestation_with_root(
                &document,
                PRODUCTION_FIXTURE_TIME,
                AWS_NITRO_ROOT_DER,
            )
            .unwrap()
            .unwrap();
            assert_eq!(verified.timestamp, 1_767_472_867_402);
            assert_eq!(verified.pcrs.len(), 16);
            assert!(verified.public_key.is_empty());
            assert!(verified.nonce.is_empty());
        });
    }

    #[test]
    fn production_leaf_validity_boundaries_are_inclusive() {
        let document = production_fixture();
        let parsed = parse_attestation(&document).unwrap();
        let leaf = Certificate::from_der(&parsed.certificate).unwrap();
        let not_before = leaf
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs();
        let not_after = leaf
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs();

        for timestamp in [not_before, not_after] {
            assert!(verify_production_document_at(&document, timestamp).is_some());
        }
        for timestamp in [not_before - 1, not_after + 1] {
            assert!(verify_production_document_at(&document, timestamp).is_none());
        }
    }

    #[test]
    fn rejects_wrong_curve_and_compressed_leaf_key() {
        const P384_OID_DER: [u8; 7] = alloy::primitives::hex!("06052b81040022");
        const P521_OID_DER: [u8; 7] = alloy::primitives::hex!("06052b81040023");
        const UNCOMPRESSED_KEY_HEADER: [u8; 4] = alloy::primitives::hex!("03620004");
        const COMPRESSED_KEY_HEADER: [u8; 4] = alloy::primitives::hex!("03620002");

        for (needle, replacement) in [
            (P384_OID_DER.as_slice(), P521_OID_DER.as_slice()),
            (
                UNCOMPRESSED_KEY_HEADER.as_slice(),
                COMPRESSED_KEY_HEADER.as_slice(),
            ),
        ] {
            let mut document = production_fixture();
            mutate_leaf_certificate(&mut document, |leaf| {
                replace_unique(leaf, needle, replacement);
            });
            assert!(verify_production_document_at(&document, PRODUCTION_FIXTURE_TIME).is_none());
        }
    }

    #[test]
    fn rejects_broken_issuer_and_unknown_critical_extension() {
        const CRITICAL_BASIC_CONSTRAINTS: [u8; 8] = alloy::primitives::hex!("0603551d130101ff");
        const CRITICAL_UNKNOWN_EXTENSION: [u8; 8] = alloy::primitives::hex!("0603551d7f0101ff");

        let mut broken_issuer = production_fixture();
        mutate_leaf_certificate(&mut broken_issuer, |leaf| {
            let certificate = Certificate::from_der(leaf).unwrap();
            let issuer = certificate.tbs_certificate.issuer.to_der().unwrap();
            let mut changed = issuer.clone();
            let character = changed
                .iter_mut()
                .rfind(|byte| byte.is_ascii_lowercase())
                .unwrap();
            *character = if *character == b'z' {
                b'y'
            } else {
                *character + 1
            };
            replace_unique(leaf, &issuer, &changed);
        });
        assert!(verify_production_document_at(&broken_issuer, PRODUCTION_FIXTURE_TIME).is_none());

        let mut unknown_critical = production_fixture();
        mutate_leaf_certificate(&mut unknown_critical, |leaf| {
            replace_unique(
                leaf,
                &CRITICAL_BASIC_CONSTRAINTS,
                &CRITICAL_UNKNOWN_EXTENSION,
            );
        });
        assert!(
            verify_production_document_at(&unknown_critical, PRODUCTION_FIXTURE_TIME).is_none()
        );
    }

    #[test]
    fn rejects_wrong_root_and_corrupt_signatures() {
        let mut wrong_root = production_fixture();
        let root = parse_attestation(&wrong_root).unwrap().cabundle[0].clone();
        let mut replacement = root.clone();
        *replacement.last_mut().unwrap() ^= 1;
        replace_unique(&mut wrong_root, &root, &replacement);
        assert!(verify_production_document_at(&wrong_root, PRODUCTION_FIXTURE_TIME).is_none());

        let mut corrupt_document = production_fixture();
        *corrupt_document.last_mut().unwrap() ^= 1;
        assert!(
            verify_production_document_at(&corrupt_document, PRODUCTION_FIXTURE_TIME).is_none()
        );

        let mut corrupt_leaf = production_fixture();
        mutate_leaf_certificate(&mut corrupt_leaf, |leaf| {
            *leaf.last_mut().unwrap() ^= 1;
        });
        assert!(verify_production_document_at(&corrupt_leaf, PRODUCTION_FIXTURE_TIME).is_none());
    }
}
