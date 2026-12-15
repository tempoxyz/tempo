use crate::{CertificateError, RsaVerifier, SignatureError};
use alloc::vec::Vec;
use x509_cert::{
    Certificate, Version,
    der::{Decode, Encode, asn1::ObjectIdentifier},
    ext::pkix::{BasicConstraints, KeyUsage},
};

type Result<T> = core::result::Result<T, crate::Error>;

const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// DER `NULL`, the required RSA algorithm parameters.
const DER_NULL: [u8; 2] = [0x05, 0x00];

struct CheckedCertificate {
    /// PKCS#1 `RSAPublicKey` DER.
    public_key: Vec<u8>,
    tbs_der: Vec<u8>,
    signature: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    path_len_constraint: Option<usize>,
}

#[derive(Clone, Copy)]
enum CertificateRole {
    Ca,
    Leaf,
}

/// Validates an `x5c` chain (leaf first, root last) and returns the leaf's RSA public key.
pub(crate) fn validate_chain<V: RsaVerifier>(
    chain: &[Vec<u8>],
    timestamp: u64,
    pinned_root_der: &[u8],
    verifier: &V,
) -> Result<Vec<u8>> {
    if chain.last().map(Vec::as_slice) != Some(pinned_root_der) {
        return Err(CertificateError::RootMismatch.into());
    }

    let path = chain
        .iter()
        .enumerate()
        .map(|(index, der)| {
            let role = if index == 0 {
                CertificateRole::Leaf
            } else {
                CertificateRole::Ca
            };
            check_certificate(der, index, role, timestamp)
        })
        .collect::<Result<Vec<_>>>()?;

    // Compare the exact DER encoding of child issuer and parent subject at each edge.
    for child in 0..path.len() - 1 {
        if path[child].issuer_der != path[child + 1].subject_der {
            return Err(CertificateError::BrokenIssuerLink { index: child }.into());
        }
    }

    // RFC 5280 counts only non-self-issued intermediate CAs beneath a CA; the leaf is excluded.
    for ca in 1..path.len() {
        if let Some(constraint) = path[ca].path_len_constraint {
            let ca_below = path[1..ca]
                .iter()
                .filter(|certificate| certificate.subject_der != certificate.issuer_der)
                .count();
            if ca_below > constraint {
                return Err(CertificateError::InvalidPathLength { index: ca }.into());
            }
        }
    }

    // Root self-signature is intentionally not checked: trust comes from byte-identical pinning.
    for child in 0..path.len() - 1 {
        if !verifier.verify_pkcs1_sha256(
            &path[child + 1].public_key,
            &path[child].tbs_der,
            &path[child].signature,
        ) {
            return Err(SignatureError::Certificate { index: child }.into());
        }
    }

    Ok(path
        .into_iter()
        .next()
        .expect("chain is not empty")
        .public_key)
}

fn check_certificate(
    der: &[u8],
    index: usize,
    role: CertificateRole,
    timestamp: u64,
) -> Result<CheckedCertificate> {
    let invalid_der = || crate::Error::from(CertificateError::InvalidDer { index });
    let certificate = Certificate::from_der(der).map_err(|_| invalid_der())?;
    // `der` normalizes SET OF values while decoding. Consensus validation must reject BER-like
    // or otherwise non-canonical input instead of verifying a normalized re-encoding.
    if certificate.to_der().map_err(|_| invalid_der())? != der {
        return Err(invalid_der());
    }

    if certificate.tbs_certificate.version != Version::V3 {
        return Err(CertificateError::InvalidVersion { index }.into());
    }
    validate_signature_algorithm(&certificate, index)?;
    validate_validity(&certificate, index, timestamp)?;
    let path_len_constraint = validate_extensions(&certificate, index, role)?;
    let public_key = extract_public_key(&certificate, index)?;

    Ok(CheckedCertificate {
        public_key,
        tbs_der: certificate
            .tbs_certificate
            .to_der()
            .map_err(|_| invalid_der())?,
        signature: certificate
            .signature
            .as_bytes()
            .ok_or_else(invalid_der)?
            .to_vec(),
        issuer_der: certificate
            .tbs_certificate
            .issuer
            .to_der()
            .map_err(|_| invalid_der())?,
        subject_der: certificate
            .tbs_certificate
            .subject
            .to_der()
            .map_err(|_| invalid_der())?,
        path_len_constraint,
    })
}

fn is_der_null(parameters: Option<&x509_cert::der::Any>) -> bool {
    parameters
        .and_then(|parameters| parameters.to_der().ok())
        .is_some_and(|encoded| encoded == DER_NULL)
}

fn validate_signature_algorithm(certificate: &Certificate, index: usize) -> Result<()> {
    let outer = &certificate.signature_algorithm;
    let inner = &certificate.tbs_certificate.signature;
    if outer.oid != SHA256_WITH_RSA || !is_der_null(outer.parameters.as_ref()) || outer != inner {
        return Err(CertificateError::InvalidSignatureAlgorithm { index }.into());
    }
    Ok(())
}

fn validate_validity(certificate: &Certificate, index: usize, timestamp: u64) -> Result<()> {
    let validity = certificate.tbs_certificate.validity;
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    if timestamp < not_before || timestamp > not_after {
        return Err(CertificateError::InvalidValidity { index }.into());
    }
    Ok(())
}

fn validate_extensions(
    certificate: &Certificate,
    index: usize,
    role: CertificateRole,
) -> Result<Option<usize>> {
    let extensions = certificate
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or(&[]);

    for (position, extension) in extensions.iter().enumerate() {
        if extensions[..position]
            .iter()
            .any(|prior| prior.extn_id == extension.extn_id)
        {
            return Err(CertificateError::DuplicateExtension { index }.into());
        }
        if extension.critical
            && extension.extn_id != BASIC_CONSTRAINTS
            && extension.extn_id != KEY_USAGE
        {
            return Err(CertificateError::UnknownCriticalExtension { index }.into());
        }
    }

    let basic = certificate
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|_| CertificateError::InvalidBasicConstraints { index })?;
    let key_usage = certificate
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|_| CertificateError::InvalidKeyUsage { index })?;

    match role {
        CertificateRole::Ca => {
            let (_, basic) = basic.ok_or(CertificateError::InvalidBasicConstraints { index })?;
            if !basic.ca {
                return Err(CertificateError::InvalidBasicConstraints { index }.into());
            }
            if key_usage.is_some_and(|(_, usage)| !usage.key_cert_sign()) {
                return Err(CertificateError::InvalidKeyUsage { index }.into());
            }
            Ok(basic.path_len_constraint.map(usize::from))
        }
        CertificateRole::Leaf => {
            if basic.is_some_and(|(_, constraints)| {
                constraints.ca || constraints.path_len_constraint.is_some()
            }) {
                return Err(CertificateError::InvalidBasicConstraints { index }.into());
            }
            if key_usage.is_some_and(|(_, usage)| !usage.digital_signature()) {
                return Err(CertificateError::InvalidKeyUsage { index }.into());
            }
            Ok(None)
        }
    }
}

fn extract_public_key(certificate: &Certificate, index: usize) -> Result<Vec<u8>> {
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != RSA_ENCRYPTION || !is_der_null(spki.algorithm.parameters.as_ref()) {
        return Err(CertificateError::InvalidPublicKey { index }.into());
    }
    spki.subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| CertificateError::InvalidPublicKey { index }.into())
}
