//! CL-driven follow mode for Tempo nodes.
//!
//! This module provides a follow implementation that syncs from an upstream
//! node (validator or another follower).
//!
//! Follow mode verifies certificates against the BLS network identity, so it
//! is not built with SLH-DSA consensus (feature `pq-consensus`); only the
//! upstream client is.

#[cfg(not(feature = "pq-consensus"))]
mod driver;
#[cfg(not(feature = "pq-consensus"))]
pub mod engine;
#[cfg(not(feature = "pq-consensus"))]
pub(crate) mod executor;
#[cfg(not(feature = "pq-consensus"))]
mod resolver;
#[cfg(not(feature = "pq-consensus"))]
mod stubs;
#[cfg(test)]
pub(crate) mod test_utils;
pub mod upstream;

#[cfg(not(feature = "pq-consensus"))]
pub use engine::Config;
