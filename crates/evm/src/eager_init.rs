//! Eager initialization of evm2's lazily built globals for fuzz and DST builds.
//!
//! evm2 builds its base precompile maps and several crypto tables on first use. Under
//! coverage-guided fuzzing, the first input to reach one of them gets extra edges that later inputs
//! never see, so the same input replays with different coverage. Building them when the library
//! loads, before any input runs, keeps coverage a function of the input alone.

use crate::TempoEvmTypes;
use alloy_primitives::hex;
use evm2::{
    BaseEvmTypes, Precompiles, SpecId,
    precompiles::{Crypto, DefaultCrypto},
};

/// One spec per slot of evm2's base precompile cache.
const BASE_SPECS: [SpecId; 7] = [
    SpecId::FRONTIER,
    SpecId::BYZANTIUM,
    SpecId::ISTANBUL,
    SpecId::BERLIN,
    SpecId::CANCUN,
    SpecId::PRAGUE,
    SpecId::OSAKA,
];

#[used]
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    unsafe(link_section = ".init_array")
)]
#[cfg_attr(
    target_vendor = "apple",
    unsafe(link_section = "__DATA,__mod_init_func")
)]
static INIT: extern "C" fn() = {
    extern "C" fn init() {
        warm_up();
    }
    init
};

/// Fills every base precompile cache slot and runs each crypto backend once on valid input.
///
/// Calls [`DefaultCrypto`] directly so the global provider stays uninstalled for the harness to set.
pub(crate) fn warm_up() {
    for spec in BASE_SPECS {
        let _ = Precompiles::<TempoEvmTypes>::base(spec);
        let _ = Precompiles::<BaseEvmTypes>::base(spec);
    }

    let crypto = DefaultCrypto::new();
    let _ = crypto.sha256(&[]);
    let _ = crypto.ripemd160(&[]);
    let _ = crypto.modexp(&[2], &[3], &[5]);
    crypto.blake2_compress(12, &mut [0; 8], &[0; 16], &[0; 2], true);

    let _ = crypto.bn254_g1_add(&[0; 64], &[0; 64]);
    let _ = crypto.bn254_g1_mul(&[0; 64], &[0; 32]);
    let _ = crypto.bn254_pairing_check(&[(&[0; 64], &[0; 128])]);

    let _ = crypto.secp256k1_ecrecover(&ECRECOVER_SIG, 1, &ECRECOVER_MSG);
    let _ = crypto.secp256r1_verify_signature(&P256_MSG, &P256_SIG, &P256_PK);

    // The point at infinity commits to the zero polynomial, which evaluates to 0 everywhere.
    let _ = crypto.verify_kzg_proof(&[0; 32], &[0; 32], &G1_INFINITY, &G1_INFINITY);

    let g1 = ([0; 48], [0; 48]);
    let g2 = ([0; 48], [0; 48], [0; 48], [0; 48]);
    let _ = crypto.bls12_381_g1_add(g1, g1);
    let _ = crypto.bls12_381_g2_add(g2, g2);
    let _ = crypto.bls12_381_pairing_check(&[(g1, g2)]);
    let _ = crypto.bls12_381_fp_to_g1(&[0; 48]);
    let _ = crypto.bls12_381_fp2_to_g2(([0; 48], [0; 48]));
}

/// Compressed BLS12-381 G1 point at infinity.
const G1_INFINITY: [u8; 48] = {
    let mut point = [0; 48];
    point[0] = 0xc0;
    point
};

const ECRECOVER_MSG: [u8; 32] =
    hex!("456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3");
const ECRECOVER_SIG: [u8; 64] = hex!(
    "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608"
    "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
);

const P256_MSG: [u8; 32] = hex!("8d6546721a1d106cf8d27f7326ebae7e83c1592aeb7479b8f7ec9d8d700d464f");
const P256_SIG: [u8; 64] = hex!(
    "c3a8544290275003e96a00c562d6784df98c65e75a2f2e1beb90fa0d56c34aed"
    "42f365eed4000dcc476824ad7f5d4303d58dad2ea9ae6998f27f5a6c52102f4a"
);
const P256_PK: [u8; 64] = hex!(
    "9fad84aeae08bbef7f010014d82cef6a09de2b0cf871b5ce0c4f1d13a59a5934"
    "07cb45769f1070e2c2470fe5b1bfe63133c0b0cdc64ea4bf3791a8ec2a07fd4f"
);

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    /// Each input must pass its backend's checks, or the call returns before the lazy state.
    #[test]
    fn warm_up_inputs_are_valid() {
        let crypto = DefaultCrypto::new();
        let signer = crypto
            .secp256k1_ecrecover(&ECRECOVER_SIG, 1, &ECRECOVER_MSG)
            .unwrap();
        assert_eq!(
            signer[12..],
            address!("7156526fbd7a3c72969b54f64e42c10fbb768c8a")
        );
        assert!(crypto.secp256r1_verify_signature(&P256_MSG, &P256_SIG, &P256_PK));
        crypto
            .verify_kzg_proof(&[0; 32], &[0; 32], &G1_INFINITY, &G1_INFINITY)
            .unwrap();
        assert!(
            crypto
                .bn254_pairing_check(&[(&[0; 64], &[0; 128])])
                .unwrap()
        );
        let g1 = ([0; 48], [0; 48]);
        let g2 = ([0; 48], [0; 48], [0; 48], [0; 48]);
        assert!(crypto.bls12_381_pairing_check(&[(g1, g2)]).unwrap());
        warm_up();
    }
}
