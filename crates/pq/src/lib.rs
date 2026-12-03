//! Post-quantum hybrid cryptography for Tempo's consensus stack.
//!
//! Each piece pairs a classical primitive with a post-quantum one and requires both, so a
//! forgery or a decryption needs a break of each:
//!
//! - [`scheme`]: simplex votes and certificates, a BLS12-381 threshold signature and SLH-DSA-SHA2-128f
//!   signatures.
//! - [`handshake`]: p2p handshakes, X25519 + ML-KEM-768 key exchange ([`kem`]) authenticated by
//!   Ed25519 + SLH-DSA-SHA2-128f signatures ([`hybrid`]).

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

pub mod falcon;
pub mod handshake;
pub mod hybrid;
pub mod kem;
pub mod scheme;
pub mod slhdsa;
