//! Post-quantum signing for Tempo's Simplex consensus (prototype).
//!
//! Tempo's production consensus certifies blocks with a BLS12-381 threshold
//! VRF scheme set up by a per-epoch DKG. Every public-key primitive in that
//! path (BLS12-381 pairings, Ed25519 validator identities) is broken by a
//! large enough quantum computer. This crate is a hash-based-only
//! alternative built on SLH-DSA (FIPS 205):
//!
//! - [`slh_dsa`]: SLH-DSA keys and signatures implementing Commonware's
//!   [`commonware_cryptography::Signer`]/[`commonware_cryptography::PublicKey`]
//!   traits, generic over the parameter set ([`Sha2_128f`] for fast signing,
//!   [`Sha2_128s`] for small signatures).
//! - [`scheme`]: an attributable certificate scheme for Simplex: a
//!   certificate is a signer bitmap plus one SLH-DSA signature per signer.
//! - [`validators`]: a static validator set and its SHA-256 Merkle
//!   commitment, which replaces the BLS network identity.
//!
//! Without a threshold VRF there is no per-round randomness, so leaders are
//! elected with Simplex's [`commonware_consensus::simplex::elector::RoundRobin`].

pub mod devnet;
pub mod scheme;
pub mod slh_dsa;
pub mod validators;

pub use scheme::{Certificate, Scheme};
pub use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s};
pub use validators::ValidatorSet;

/// The parameter set used for consensus votes: SLH-DSA-SHA2-128f signs an
/// order of magnitude faster than 128s, at about twice the signature size.
pub type VoteParameterSet = Sha2_128f;
