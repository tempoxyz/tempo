//! Post-quantum hybrid cryptography for Tempo's consensus stack.
//!
//! Each piece pairs a classical primitive with a post-quantum one and requires both, so a
//! forgery or a decryption needs a break of each.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

pub mod falcon;
pub mod handshake;
pub mod hybrid;
pub mod kem;
