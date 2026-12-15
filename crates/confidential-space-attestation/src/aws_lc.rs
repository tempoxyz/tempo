//! AWS-LC backend for Confidential Space token verification.

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

use crate::RsaVerifier;

/// AWS-LC backend for RS256 verification with 2048- to 8192-bit keys.
pub struct AwsLcRsa;

impl RsaVerifier for AwsLcRsa {
    fn verify_pkcs1_sha256(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key)
            .verify(message, signature)
            .is_ok()
    }
}
