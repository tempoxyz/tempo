extern crate std;

use super::*;
use alloc::{format, string::ToString, vec};
use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use test_case::test_case;

/// Inside the validity of every test certificate.
const NOW: u64 = 1_800_000_000;
const ROOT: &[u8] = include_bytes!("../testdata/root.der");
const INTERMEDIATE: &[u8] = include_bytes!("../testdata/intermediate.der");
const LEAF: &[u8] = include_bytes!("../testdata/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../testdata/leaf_key.pk8");
const NONCE: &str = "1a703e80dd395e4720d1c88c877ed9f7d77c03052a985133b25cbf3e2b745b9d";
const DIGEST: &str = "sha256:313b8a83d3c8bfc9abcffee4f538424473e2705383a7e46f16d159faf0e5ef34";

fn claims() -> Value {
    json!({
        "aud": "tempo-zone-verifier",
        "iss": ISSUER,
        "iat": NOW,
        "nbf": NOW,
        "exp": NOW + 3_600,
        "eat_nonce": NONCE,
        "secboot": true,
        "hwmodel": "GCP_INTEL_TDX",
        "swname": SOFTWARE_NAME,
        "swversion": ["250301"],
        "dbgstat": DEBUG_DISABLED,
        "submods": {
            "confidential_space": {"support_attributes": ["LATEST", "STABLE", "USABLE"]},
            "container": {"image_digest": DIGEST, "restart_policy": "Never"},
        },
    })
}

fn header(chain: &[&[u8]]) -> Value {
    json!({
        "alg": "RS256",
        "kid": "test",
        "typ": "JWT",
        "x5c": chain.iter().map(|der| STANDARD.encode(der)).collect::<Vec<_>>(),
    })
}

fn sign(signing_input: &str) -> String {
    let key = RsaKeyPair::from_pkcs8(LEAF_KEY).unwrap();
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    URL_SAFE_NO_PAD.encode(signature)
}

fn token_from_json(header: &str, claims: &str) -> Vec<u8> {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    format!("{signing_input}.{}", sign(&signing_input)).into_bytes()
}

fn token_with(header: Value, claims: Value) -> Vec<u8> {
    token_from_json(&header.to_string(), &claims.to_string())
}

fn token() -> Vec<u8> {
    token_with(header(&[LEAF, INTERMEDIATE, ROOT]), claims())
}

fn verify(token: &[u8], timestamp: u64) -> Result<ConfidentialSpaceAttestation, Error> {
    verify_parsed(parse_token(token)?, timestamp, ROOT, &AwsLcRsa)
}

#[test]
fn pinned_root_matches_published_fingerprint() {
    assert_eq!(
        digest(&SHA256, CONFIDENTIAL_SPACE_ROOT_DER).as_ref(),
        hex_literal::hex!("148b293821bb0c6a317f413c8ba475814091cb22d49b9e3c94198db8e8f86c39")
    );
}

#[test]
fn verifies_token_and_returns_workload_fields() {
    let parsed = parse_token(&token()).unwrap();
    assert_eq!(parsed.signature_count(), 3);
    let attestation = verify_parsed(parsed, NOW, ROOT, &AwsLcRsa).unwrap();
    assert_eq!(attestation.image_digest, DIGEST);
    assert_eq!(attestation.nonces, vec![NONCE.to_string()]);
    assert_eq!(attestation.hw_model, "GCP_INTEL_TDX");
}

#[test]
fn nonce_array_is_normalized() {
    let mut claims = claims();
    claims["eat_nonce"] = json!([NONCE, "other-nonce"]);
    let attestation = verify(
        &token_with(header(&[LEAF, INTERMEDIATE, ROOT]), claims),
        NOW,
    )
    .unwrap();
    assert_eq!(
        attestation.nonces,
        vec![NONCE.to_string(), "other-nonce".to_string()]
    );
}

#[test]
fn rejects_wrong_root_and_skipped_intermediate() {
    assert_eq!(
        verify_parsed(
            parse_token(&token()).unwrap(),
            NOW,
            CONFIDENTIAL_SPACE_ROOT_DER,
            &AwsLcRsa
        ),
        Err(CertificateError::RootMismatch.into())
    );
    assert_eq!(
        verify(&token_with(header(&[LEAF, ROOT]), claims()), NOW),
        Err(CertificateError::BrokenIssuerLink { index: 0 }.into())
    );
    assert_eq!(
        verify(
            &token_with(header(&[INTERMEDIATE, LEAF, ROOT]), claims()),
            NOW
        ),
        Err(CertificateError::InvalidBasicConstraints { index: 0 }.into())
    );
}

#[test]
fn rejects_tampered_payload_and_signature() {
    let token = token();
    let text = core::str::from_utf8(&token).unwrap();
    let [header, _, signature]: [&str; 3] = text.split('.').collect::<Vec<_>>().try_into().unwrap();
    let mut changed = claims();
    changed["submods"]["container"]["image_digest"] = json!("sha256:00");
    let forged = format!(
        "{header}.{}.{signature}",
        URL_SAFE_NO_PAD.encode(changed.to_string())
    );
    assert_eq!(
        verify(forged.as_bytes(), NOW),
        Err(SignatureError::Token.into())
    );

    let mut flipped = token.clone();
    let last = flipped.len() - 2;
    flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
    assert!(verify(&flipped, NOW).is_err());
}

#[test]
fn rejects_expired_or_not_yet_valid_certificates() {
    let not_after = 1_800_000_000 + 20 * 365 * 86_400;
    assert!(matches!(
        verify(&token(), not_after),
        Err(
            Error::InvalidCertificate(CertificateError::InvalidValidity { .. })
                | Error::InvalidClaim(ClaimError::Validity)
        )
    ));
    assert!(matches!(
        verify(&token(), 1_700_000_000),
        Err(Error::InvalidCertificate(
            CertificateError::InvalidValidity { .. }
        ))
    ));
}

#[test_case(NOW - MAX_CLOCK_SKEW_SECS => true; "nbf at skew limit")]
#[test_case(NOW - MAX_CLOCK_SKEW_SECS - 1 => false; "nbf past skew limit")]
#[test_case(NOW + 3_600 => true; "at exp")]
#[test_case(NOW + 3_601 => false; "after exp")]
fn validity_window(timestamp: u64) -> bool {
    verify(&token(), timestamp).is_ok()
}

#[test_case("iss", json!("https://accounts.google.com") => ClaimError::Issuer)]
#[test_case("swname", json!("GCE") => ClaimError::SoftwareName)]
#[test_case("dbgstat", json!("enabled") => ClaimError::DebugStatus)]
#[test_case("secboot", json!(false) => ClaimError::SecureBoot)]
#[test_case("hwmodel", json!("GCP_SHIELDED_VM") => ClaimError::HwModel)]
fn rejects_non_production_claims(claim: &str, value: Value) -> ClaimError {
    let mut claims = claims();
    claims[claim] = value;
    match verify(
        &token_with(header(&[LEAF, INTERMEDIATE, ROOT]), claims),
        NOW,
    ) {
        Err(Error::InvalidClaim(error)) => error,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn rejects_image_without_stable_support() {
    let mut claims = claims();
    claims["submods"]["confidential_space"]["support_attributes"] = json!(["LATEST", "USABLE"]);
    assert_eq!(
        verify(
            &token_with(header(&[LEAF, INTERMEDIATE, ROOT]), claims),
            NOW
        ),
        Err(ClaimError::SupportAttributes.into())
    );
}

#[test]
fn rejects_unsupported_headers() {
    for (field, value, error) in [
        ("alg", json!("none"), FormatError::UnsupportedAlgorithm),
        ("alg", json!("ES256"), FormatError::UnsupportedAlgorithm),
        ("crit", json!(["exp"]), FormatError::CriticalHeader),
        (
            "x5c",
            json!([STANDARD.encode(ROOT)]),
            FormatError::InvalidChainLength,
        ),
    ] {
        let mut header = header(&[LEAF, INTERMEDIATE, ROOT]);
        header[field] = value;
        assert_eq!(
            parse_token(&token_with(header, claims())),
            Err(error),
            "{field}"
        );
    }
}

#[test]
fn rejects_non_canonical_serialization() {
    let token = token();
    let mut extra_segment = token.clone();
    extra_segment.extend_from_slice(b".AA");
    assert_eq!(
        parse_token(&extra_segment),
        Err(FormatError::InvalidCompactSerialization)
    );

    let mut padded = token;
    let dot = padded.iter().position(|byte| *byte == b'.').unwrap();
    padded.insert(dot, b'=');
    assert_eq!(parse_token(&padded), Err(FormatError::InvalidBase64));

    assert_eq!(
        parse_token(&vec![b'A'; MAX_TOKEN_SIZE + 1]),
        Err(FormatError::TokenTooLarge)
    );

    // A duplicate claim must not let a verifier and an observer read different values.
    let header = header(&[LEAF, INTERMEDIATE, ROOT]).to_string();
    let claims = claims().to_string();
    let duplicated = claims.replacen('{', "{\"iss\":\"https://evil.example\",", 1);
    assert_eq!(
        parse_token(&token_from_json(&header, &duplicated)),
        Err(FormatError::InvalidClaims)
    );
}
