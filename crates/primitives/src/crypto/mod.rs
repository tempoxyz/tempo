//! Tempo's own signature checks. Under `mock-crypto` they also accept mock signatures once
//! `mock::install` ran.

mod ed25519;
mod ml_dsa;
mod p256;
#[cfg(feature = "std")]
mod p384;
mod slh_dsa;
mod webauthn;

pub use ed25519::verify_ed25519;
#[cfg(any(test, feature = "test-utils"))]
pub use ml_dsa::ml_dsa_test_utils;
pub use ml_dsa::{
    ML_DSA_87_ADDRESS_DOMAIN, ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH,
    PreparedPayload, derive_ml_dsa_87_address, verify_ml_dsa_87, verify_ml_dsa_87_message,
};
pub use p256::{P256_ORDER, P256N_HALF, derive_p256_address, normalize_p256_s, verify_p256};
#[cfg(feature = "std")]
pub use p384::{verify_p384_der, verify_p384_fixed};
#[cfg(any(test, feature = "test-utils"))]
pub use slh_dsa::slh_dsa_test_utils;
pub use slh_dsa::{
    SLH_DSA_128S_ADDRESS_DOMAIN, SLH_DSA_128S_PUBLIC_KEY_LENGTH, SLH_DSA_128S_SIGNATURE_LENGTH,
    SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT, SLH_DSA_CONFIGURABLE_TX_CONTEXT, SLH_DSA_MESSAGE_CONTEXT,
    SLH_DSA_TX_CONTEXT, SlhDsaPayload, derive_slh_dsa_128s_address, verify_slh_dsa_128s,
    verify_slh_dsa_128s_message,
};
pub use webauthn::verify_webauthn;

#[cfg(feature = "mock-crypto")]
pub mod mock;
