//! Tempo chainspec implementation.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(all(not(test), feature = "reth"), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "evm")]
extern crate alloc;

#[cfg(feature = "reth")]
mod bootnodes;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "reth")]
mod network_identity;
#[cfg(feature = "reth")]
pub mod spec;

/// The genesis types used by the chain spec.
pub use alloy_genesis;

#[cfg(feature = "reth")]
pub use network_identity::NetworkIdentity;
#[cfg(feature = "reth")]
pub use spec::{TempoChainSpec, TempoConsensusSpec, TempoHardforks};

#[cfg(feature = "evm")]
pub use tempo_hardfork::gas_params;
#[cfg(feature = "evm")]
mod native_account;
#[cfg(feature = "evm")]
pub use native_account::is_valid_native_account;
#[cfg(feature = "evm")]
pub mod zone_verifier;

pub use tempo_hardfork::{TempoHardfork, constants};

/// Chains that allow opt-in benchmark rules. The default dev chain also uses 1337.
pub const BENCHMARK_CHAIN_IDS: [u64; 2] = [1337, 42429];

/// Backwards-compatible hardfork import path.
pub mod hardfork {
    pub use tempo_hardfork::TempoHardfork;

    #[cfg(feature = "reth")]
    pub use crate::spec::TempoHardforks;
}
