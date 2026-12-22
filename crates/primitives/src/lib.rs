//! Tempo primitive types

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg), allow(unexpected_cfgs))]

pub use alloy_consensus::Header;

mod address;
pub use address::{MasterId, TempoAddressExt, UserTag, is_tip20_prefix};
pub mod crypto;
pub mod ed25519;
pub mod gas;

#[cfg(feature = "evm")]
mod block;
#[cfg(feature = "evm")]
pub use block::{TempoBlockEnv, TempoBlockExt};

pub mod transaction;
pub use transaction::{
    AASigned, MAX_WEBAUTHN_SIGNATURE_LENGTH, P256_SIGNATURE_LENGTH, SECP256K1_SIGNATURE_LENGTH,
    SignatureType, TEMPO_GAS_PRICE_SCALING_FACTOR, TEMPO_TX_TYPE_ID, TempoSignature,
    TempoTransaction, TempoTxEnvelope, TempoTxType, derive_p256_address,
};

mod header;
pub use header::{TempoConsensusContext, TempoHeader};

pub mod subblock;
pub use subblock::{SubBlockMetadata, SubBlockVersion};

extern crate alloc;

pub mod account;

#[cfg(feature = "test-utils")]
pub mod test_utils;

use once_cell as _;
// ML-DSA verifies with aws-lc under `std`; `ml-dsa` is the no_std fallback and signs in tests.
#[cfg(all(feature = "std", not(feature = "test-utils")))]
use ml_dsa as _;
// TODO: Remove this import and feature-only dependency after updating Reth's feature forwarding.
#[cfg(feature = "rpc")]
use reth_evm as _;

/// Tempo block.
pub type Block = alloy_consensus::Block<TempoTxEnvelope, TempoHeader>;

/// Tempo block body.
pub type BlockBody = alloy_consensus::BlockBody<TempoTxEnvelope, TempoHeader>;

#[cfg(feature = "reth")]
mod reth_compat;

/// Tempo receipt.
/// Implements reth trait bounds when the `reth` feature is enabled.
#[cfg(feature = "reth")]
pub use reth_compat::TempoReceipt;
#[cfg(not(feature = "reth"))]
pub type TempoReceipt<L = alloy_primitives::Log> = alloy_consensus::EthereumReceipt<TempoTxType, L>;

/// Marker type for Tempo node primitives.
/// Implements [`reth_primitives_traits::NodePrimitives`] when the `reth` feature is enabled.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct TempoPrimitives;

/// Kind of Tempo EVM, which fixes the protocol rules that differ between Tempo L1 and its zones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TempoEvmKind {
    /// Tempo L1, including its mainnet, testnets, and devnets.
    #[default]
    L1,
    /// A Tempo zone.
    Zone,
}
