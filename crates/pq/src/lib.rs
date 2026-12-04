//! Post-quantum hybrid cryptography for Tempo's consensus stack.
//!
//! Each piece pairs a classical primitive with a post-quantum one and requires both, so a
//! forgery or a decryption needs a break of each:
//!
//! - [`scheme`]: simplex votes and certificates, a BLS12-381 threshold signature and ML-DSA-65
//!   signatures.
//! - [`handshake`]: p2p handshakes, commonware's SAKE over X25519 + ML-KEM-768 ([`kem`]),
//!   authenticated by Ed25519 + ML-DSA-65 signatures ([`hybrid`]).
//!
//! The post-quantum primitives are commonware's ML-DSA and ML-KEM on aws-lc
//! (commonwarexyz/monorepo#5924); this crate only pairs them with the classical ones.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

pub mod handshake;
pub mod hybrid;
pub mod kem;
pub mod scheme;
