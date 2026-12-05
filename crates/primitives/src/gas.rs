//! Gas schedule of signature verification and keccak hashing.

/// Gas cost for secp256k1 signature verification.
pub const SECP256K1_VERIFY_GAS: u64 = 3_000;

/// Gas cost for P256 signature verification.
pub const P256_VERIFY_GAS: u64 = 8_000;

/// Gas cost for WebAuthn signature verification.
pub const WEBAUTHN_VERIFY_GAS: u64 = 8_000;

/// Gas cost for SLH-DSA-SHAKE-128s (`0x06`) owner approval verification, excluding the calldata
/// cost of its encoding (TIP-1190).
pub const SLH_DSA_128S_VERIFY_GAS: u64 = 400_000;

/// Gas cost for ML-DSA-87 (`0x0a`) signature verification, excluding the calldata cost of its
/// encoding (TIP-1193).
///
/// Provisional: TIP-1193 sets 150,000 for an accelerated verifier and about 450,000 for a portable
/// one such as RustCrypto `ml-dsa`, and leaves it unscheduled until a verifier is pinned.
// TODO: settle once TIP-1193 pins the production verifier.
pub const ML_DSA_87_VERIFY_GAS: u64 = 150_000;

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
