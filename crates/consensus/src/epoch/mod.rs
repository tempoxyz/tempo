//! Epoch logic used by tempo.
//!
//! All logic is written with the assumption that there are at least 3 heights
//! per epoch. Having less heights per epoch will not immediately break the
//! logic, but it might lead to strange behavior and is not supported.
//!
//! Note that either way, 3 blocks per epoch is a highly unreasonable number.

pub(crate) mod manager;
#[cfg(not(feature = "pq-consensus"))]
mod scheme_provider;
#[cfg(feature = "pq-consensus")]
mod static_scheme_provider;

#[cfg(not(feature = "pq-consensus"))]
pub(crate) use scheme_provider::SchemeProvider;
#[cfg(feature = "pq-consensus")]
pub(crate) use static_scheme_provider::SchemeProvider;
