use core::fmt;

/// Structural token errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    TokenTooLarge,
    InvalidCompactSerialization,
    InvalidBase64,
    InvalidHeader,
    UnsupportedAlgorithm,
    CriticalHeader,
    InvalidChainLength,
    InvalidClaims,
}

/// Certificate profile and chain errors. Index zero is the leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateError {
    RootMismatch,
    InvalidDer { index: usize },
    InvalidVersion { index: usize },
    InvalidSignatureAlgorithm { index: usize },
    InvalidPublicKey { index: usize },
    InvalidValidity { index: usize },
    BrokenIssuerLink { index: usize },
    DuplicateExtension { index: usize },
    UnknownCriticalExtension { index: usize },
    InvalidBasicConstraints { index: usize },
    InvalidKeyUsage { index: usize },
    InvalidPathLength { index: usize },
}

/// Certificate or token signature failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureError {
    /// Signature on a non-root certificate, by its `x5c` index (leaf is zero).
    Certificate { index: usize },
    /// JWT signature.
    Token,
}

/// Confidential Space production claim failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError {
    Issuer,
    Validity,
    SoftwareName,
    DebugStatus,
    SecureBoot,
    HwModel,
    SupportAttributes,
}

/// Categorized Confidential Space attestation validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidFormat(FormatError),
    InvalidCertificate(CertificateError),
    InvalidSignature(SignatureError),
    InvalidClaim(ClaimError),
}

impl From<FormatError> for Error {
    fn from(value: FormatError) -> Self {
        Self::InvalidFormat(value)
    }
}

impl From<CertificateError> for Error {
    fn from(value: CertificateError) -> Self {
        Self::InvalidCertificate(value)
    }
}

impl From<SignatureError> for Error {
    fn from(value: SignatureError) -> Self {
        Self::InvalidSignature(value)
    }
}

impl From<ClaimError> for Error {
    fn from(value: ClaimError) -> Self {
        Self::InvalidClaim(value)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(reason) => write!(f, "invalid token format: {reason:?}"),
            Self::InvalidCertificate(reason) => write!(f, "invalid certificate: {reason:?}"),
            Self::InvalidSignature(reason) => write!(f, "invalid signature: {reason:?}"),
            Self::InvalidClaim(reason) => write!(f, "invalid claim: {reason:?}"),
        }
    }
}
