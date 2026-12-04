//! Retirement-aware `ecrecover` (precompile `0x01`), active from T15.

use crate::{ECRECOVER_GAS, error::Result, storage::StorageCtx};
use alloy::primitives::{Address, B256, Bytes, address};
use evm2::{precompiles::crypto, utils::right_pad};

/// Address of the `ecrecover` precompile.
pub const ECRECOVER_ADDRESS: Address = address!("0x0000000000000000000000000000000000000001");

/// Runs `ecrecover` with EIP-8151 semantics inside a storage context.
///
/// Charges [`ECRECOVER_GAS`] and recovers like the Ethereum precompile. When recovery yields an
/// address, also charges its account access (cold 2,600, warm 100) before reading its code, and
/// returns empty output, as for a failed recovery, when the address is retired
/// ([`StorageCtx::is_retired`]).
///
/// The result depends on state, so it must never be served from a cache keyed by input.
pub fn run(input: &[u8]) -> Result<Bytes> {
    let storage = StorageCtx;
    storage.deduct_gas(ECRECOVER_GAS)?;

    let input = right_pad::<128>(input);
    // `v` must be a 32-byte big-endian integer equal to 27 or 28.
    if !(input[32..63].iter().all(|&b| b == 0) && matches!(input[63], 27 | 28)) {
        return Ok(Bytes::new());
    }
    let (msg, rest) = input.split_first_chunk::<32>().expect("input is 128 bytes");
    let sig = rest.last_chunk::<64>().expect("input is 128 bytes");
    let Ok(word) = crypto().secp256k1_ecrecover(sig, input[63] - 27, msg) else {
        return Ok(Bytes::new());
    };

    let recovered = Address::from_word(B256::from(word));
    if storage.is_retired(recovered)? {
        return Ok(Bytes::new());
    }
    Ok(Bytes::from(word))
}
