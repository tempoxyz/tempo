//! Consensus-critical Google Confidential Space attestation validation.
//!
//! Verifies the PKI flavour of a Confidential Space attestation token: an RS256 JWT whose `x5c`
//! header carries the signing certificate chain, leaf first, ending in Google's Confidential Space
//! root. Trust comes from pinning that root byte for byte, so verification needs no network access
//! or rotating JWKS.
//!
//! Like `tempo-nitro-attestation`, this crate has no chain or EVM integration. Callers can parse
//! first, charge gas from [`ParsedToken::signature_count`], and only then call [`verify_parsed`].
//!
//! The optional `aws-lc` feature provides [`AwsLcRsa`] and requires `std`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod error;
mod jwt;
mod x509;

use alloc::{string::String, vec::Vec};

pub use error::{CertificateError, ClaimError, Error, FormatError, SignatureError};
pub use jwt::parse_token;

#[cfg(feature = "aws-lc")]
mod aws_lc;
#[cfg(feature = "aws-lc")]
pub use aws_lc::AwsLcRsa;

/// Maximum accepted size of the compact-serialized token.
pub const MAX_TOKEN_SIZE: usize = 16_384;
/// Maximum number of certificates in `x5c`, including the root.
pub const MAX_CHAIN_LENGTH: usize = 4;
/// Clock skew tolerated between the token issuer and the verifier, in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Issuer of every Confidential Space attestation token.
pub const ISSUER: &str = "https://confidentialcomputing.googleapis.com";
/// `swname` of a Confidential Space image.
pub const SOFTWARE_NAME: &str = "CONFIDENTIAL_SPACE";
/// `dbgstat` of a production (non-debug) Confidential Space image.
pub const DEBUG_DISABLED: &str = "disabled-since-boot";
/// `support_attributes` entry carried by images Google currently supports for production.
pub const STABLE_SUPPORT_ATTRIBUTE: &str = "STABLE";
/// Confidential VM hardware models accepted in `hwmodel`. `GCP_SHIELDED_VM` is not confidential.
pub const CONFIDENTIAL_HW_MODELS: &[&str] = &["GCP_AMD_SEV", "GCP_INTEL_TDX"];

/// Google Confidential Space root CA, in DER form.
///
/// Published at `https://confidentialcomputing.googleapis.com/.well-known/confidential_space_root.crt`.
/// SHA-256: `148b293821bb0c6a317f413c8ba475814091cb22d49b9e3c94198db8e8f86c39`.
pub const CONFIDENTIAL_SPACE_ROOT_DER: &[u8; 1548] = &hex_literal::hex!(
    "30820608308203f0a0030201020213601bd1cb983d69860c87bb494bba45c1a7cbea300d06092a864886f70d01010b050030818b310b3009060355040613025553311330110603550408130a43616c69666f726e6961311630140603550407130d4d6f756e7461696e205669657731133011060355040a130a476f6f676c65204c4c4331153013060355040b130c476f6f676c6520436c6f7564312330210603550403131a436f6e666964656e7469616c20537061636520526f6f74204341301e170d3234303131393232313035305a170d3334303131363232313034395a30818b310b3009060355040613025553311330110603550408130a43616c69666f726e6961311630140603550407130d4d6f756e7461696e205669657731133011060355040a130a476f6f676c65204c4c4331153013060355040b130c476f6f676c6520436c6f7564312330210603550403131a436f6e666964656e7469616c20537061636520526f6f7420434130820222300d06092a864886f70d01010105000382020f003082020a0282020100af46e65ab1ccc0aa13197b53831c9e8c14b5fc118555f9137bc623bd1a9b80e778b397d3b1829dcd5e293715b627fbb6dc22430c490a42afa2b48db4900994fa7793f93c94f90e93466232c7916ebbfdf97e06eede48c6f4a9109ad634bedce84d2bbb7b4886879b55dd992460863c28825291ba4dc21ab1786626bd45c13fa76314ebd1b2259a6a1d8c13a6536bdf1e3317eda7264f3a1b2c033feb06c123d67dc9aa634e15403ed93c311967faa0cdda0be62944f767909c0b32fba9ba2f10441c755c1697c3b4d55422dd9530258b05e38a510727e63b3be7ac5b9489eac3f42d411474027d327d18c1b86be63230301130e8e444d8fdf73e9db415609ccd41373d10ea451563e9c3f66315c37d0269dd7716141131573e60587ab31ecf42ca36d1a97ca6071e130c4c8de68f49bf57d7c26df87661b0549cc4b64b0776d18488322fc78866aa3a9194a9731e415c3ba611934b74182bc64ceb9b02fd08484335ddb222c3805062b559e522ede522fe82ba21ef5de489051951c50f15bbeb7a27b841765d1eb5604a02ef55b62e3a69fe5c8c2d3776ca641d1dcc01419cacb5844e44349ac4002af200970c9044bb90388e43ea917ee9a7f535b97ebd1eec2c26c359d32a9b513d5fa2b214a77a7b7ae713d3b8764149a77e56bd1da0a880245286be56ad4c5cb1581b88a66a764a1f48a0ac86e56dac110abdc6af6e055d0203010001a3633061300e0603551d0f0101ff040403020106300f0603551d130101ff040530030101ff301d0603551d0e0416041417e7c1384e93875b27a4abaf21be92f3f9ad3cbe301f0603551d2304183016801417e7c1384e93875b27a4abaf21be92f3f9ad3cbe300d06092a864886f70d01010b050003820201006b42b95e5e1f159c7dfca52bd18fba6683e988dd72cefa28305ede6932e48b4122b10e799ab7cf8ef333875b2991e116ea2ae3201a3b53320299c6d30f702102c10e7748a2fb64c3a8fdffae1aa8f5a935aa01e4c07449a842502808f370f1f5246a1a68cf23f31331fc032dd139105f60166548a07eb66271b669afec73a9bff3020af16b5325acc4235ebff063c6e19521c13e9a4772061a71013cc6cc7795594341f055b1c12962b753291a482c67120f2e68dc7fae135a396b96b68b38a8bd34758c8657b6578387e902aef6e3841482459502d55c53648f0630dddf43851c04a77a70c747341d3ad1dac4ba786b859a6378dbd95e929f72df13ccd2cba19ebf198d08e2165b7c673c5f2bc0acf800110fa8409edfbcf3bb75b59f364016d76484f04d9e5598908bac4ccb54fbcbfa10f2a9188211a61a5a0e1b463c942e92910d39f936ef6f257a73f27117e3c7003de94296ab474a642e393300442bd267827f1070f9a93e6c7ba523244b1117d95a2cd8935a36608a25dd95697cfc33a176731b1c45d87d4db0180231841231359cb507d981c34bc63bc58345203485689025a8670251bce31a1af01c68f8be84def59be59a782b700fe9b52b8189dbec9d10f090d3cba3009dd0dab161848b34bec6ae860214fc68069afefbee2fb026976a56ecf22271754d843ea1b8301e3158a620bb24f90a726e971482e424f5"
);

/// A structurally valid token, before X.509, signature or claim validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedToken {
    /// Exact `header.payload` bytes covered by the signature.
    pub signing_input: Vec<u8>,
    /// RS256 signature bytes.
    pub signature: Vec<u8>,
    /// DER certificates from `x5c`, leaf first, root last.
    pub chain: Vec<Vec<u8>>,
    /// Decoded claims.
    pub claims: Claims,
}

impl ParsedToken {
    /// Number of RSA verifications required for this token.
    ///
    /// The root is pinned and is not self-verified. Every other certificate plus the token
    /// signature is verified, giving `chain.len()` operations.
    pub fn signature_count(&self) -> usize {
        self.chain.len()
    }
}

/// Claims read from the token payload. Unknown claims are ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub issuer: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub secure_boot: bool,
    pub hw_model: String,
    pub software_name: String,
    pub debug_status: String,
    pub support_attributes: Vec<String>,
    /// `submods.container.image_digest`, such as `sha256:<hex>`.
    pub image_digest: String,
    /// `eat_nonce`, normalized to a list.
    pub nonces: Vec<String>,
}

/// Validated fields returned to an onchain caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialSpaceAttestation {
    /// `submods.container.image_digest` of the workload that requested the token.
    pub image_digest: String,
    /// `eat_nonce` values bound into the token by the workload.
    pub nonces: Vec<String>,
    /// Confidential VM hardware model.
    pub hw_model: String,
}

/// Backend used for RSA PKCS#1 v1.5 SHA-256 verification.
pub trait RsaVerifier {
    /// Verifies `signature` over `message` with a PKCS#1 `RSAPublicKey` DER key.
    /// Must reject keys smaller than 2048 bits.
    fn verify_pkcs1_sha256(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Validates the chain against `pinned_root_der`, the token signature, and the Confidential Space
/// production claims at `timestamp` (seconds since the Unix epoch).
///
/// Image and nonce policy are left to the caller.
pub fn verify_parsed<V: RsaVerifier>(
    parsed: ParsedToken,
    timestamp: u64,
    pinned_root_der: &[u8],
    verifier: &V,
) -> Result<ConfidentialSpaceAttestation, Error> {
    let leaf_key = x509::validate_chain(&parsed.chain, timestamp, pinned_root_der, verifier)?;
    if !verifier.verify_pkcs1_sha256(&leaf_key, &parsed.signing_input, &parsed.signature) {
        return Err(SignatureError::Token.into());
    }

    let claims = parsed.claims;
    if claims.issuer != ISSUER {
        return Err(ClaimError::Issuer.into());
    }
    if claims.not_before > timestamp.saturating_add(MAX_CLOCK_SKEW_SECS)
        || claims.expires_at < timestamp
    {
        return Err(ClaimError::Validity.into());
    }
    if claims.software_name != SOFTWARE_NAME {
        return Err(ClaimError::SoftwareName.into());
    }
    if claims.debug_status != DEBUG_DISABLED {
        return Err(ClaimError::DebugStatus.into());
    }
    if !claims.secure_boot {
        return Err(ClaimError::SecureBoot.into());
    }
    if !CONFIDENTIAL_HW_MODELS.contains(&claims.hw_model.as_str()) {
        return Err(ClaimError::HwModel.into());
    }
    if !claims
        .support_attributes
        .iter()
        .any(|attribute| attribute == STABLE_SUPPORT_ATTRIBUTE)
    {
        return Err(ClaimError::SupportAttributes.into());
    }

    Ok(ConfidentialSpaceAttestation {
        image_digest: claims.image_digest,
        nonces: claims.nonces,
        hw_model: claims.hw_model,
    })
}

#[cfg(test)]
mod tests;
