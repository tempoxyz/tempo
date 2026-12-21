//! Footprint index: which tracked transactions read which state keys.
//!
//! A footprint is the list of keys a transaction's validation read. The index answers "which
//! tracked transactions read any of these keys" by visiting only the transactions listed under
//! them, and is proved equal to a naive tracker that scans every transaction.
//!
//! Start with [spec]: it defines that naive tracker. Verify with ./verify.sh. A normal build
//! erases the contracts and proofs.

// Parameters read only by erased proof code look unused to rustc.
#![allow(unused_variables)]
#![allow(
    clippy::len_without_is_empty,
    clippy::len_zero,
    clippy::manual_unwrap_or_default,
    clippy::new_without_default,
    clippy::ptr_arg,
    reason = "the forms Verus has specifications for"
)]

mod by_key;
mod footprints;
#[cfg(verus_keep_ghost)]
mod lemmas;
pub mod spec;

pub use footprints::FootprintIndex;
pub use spec::{Key, TxId};
