//! Gas schedule of signature verification and keccak hashing.

/// Gas cost for secp256k1 signature verification.
pub const SECP256K1_VERIFY_GAS: u64 = 3_000;

/// Gas cost for P256 signature verification.
pub const P256_VERIFY_GAS: u64 = 8_000;

/// Gas cost for WebAuthn signature verification.
pub const WEBAUTHN_VERIFY_GAS: u64 = 8_000;

/// Gas cost for SLH-DSA-SHAKE-128s (`0x06`) owner approval verification, excluding the calldata
/// cost of its encoding (TIP-1190).
pub const SLH_DSA_128S_VERIFY_GAS: u64 = 128_000;

/// Gas cost for ML-DSA-65 (`0x0a`) signature verification, excluding the calldata cost of its
/// encoding (TIP-1193).
pub const ML_DSA_65_VERIFY_GAS: u64 = 40_000;
/// Gas a keychain signature adds to its inner signature's verification for validating the access
/// key: a cold SLOAD plus 900 for processing.
pub const KEYCHAIN_VALIDATION_GAS: u64 = 2_100 + 900;

/// Base gas of one `KECCAK256`.
const KECCAK256_BASE_GAS: u64 = 30;

/// Gas per 32-byte word hashed by `KECCAK256`.
const KECCAK256_WORD_GAS: u64 = 6;

/// Gas for one `KECCAK256` over `len` bytes of input.
///
/// Returns `None` if the cost overflows `u64`.
pub fn keccak_gas(len: usize) -> Option<u64> {
    let num_words = u64::try_from(len.div_ceil(32)).ok()?;
    KECCAK256_WORD_GAS
        .checked_mul(num_words)?
        .checked_add(KECCAK256_BASE_GAS)
}
