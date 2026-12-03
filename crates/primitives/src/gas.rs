//! Gas schedule of signature verification and keccak hashing.

/// Gas cost for secp256k1 signature verification.
pub const SECP256K1_VERIFY_GAS: u64 = 3_000;

/// Gas cost for P256 signature verification.
pub const P256_VERIFY_GAS: u64 = 8_000;

/// Gas cost for WebAuthn signature verification.
pub const WEBAUTHN_VERIFY_GAS: u64 = 8_000;

/// Gas cost for SLH-DSA-SHA2-128s (`0x06`) signature verification, excluding its calldata.
///
/// TIP-1190's provisional price: the 0.183 ms accelerated verification median at 1 gas per ns.
pub const SLH_DSA_128S_VERIFY_GAS: u64 = 200_000;

/// Gas cost for SLH-DSA-SHAKE-256s (`0x07`) signature verification, excluding its calldata.
///
/// TIP-1190's provisional price: the 0.986 ms accelerated verification median at 1 gas per ns.
pub const SLH_DSA_256S_VERIFY_GAS: u64 = 1_000_000;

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
