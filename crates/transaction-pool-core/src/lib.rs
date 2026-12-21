//! Footprint-indexed transaction pool core, verified against a naive pool.
//!
//! Spec: the pool is the set of submitted transactions that pass validate(tx, tip).
//! Implementation: each transaction carries the reads its validation made (its footprint);
//! an index maps each state key to the transactions that read it; a block only re-checks the
//! transactions indexed under the keys it changed.
//!
//! Verify with ./verify.sh. A normal build erases the contracts and proofs.
//!
//! Start with [spec]: it defines the naive pool the implementation is proved against.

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

mod example;
mod index;
#[cfg(verus_keep_ghost)]
mod lemmas;
mod pool;
mod recorder;
pub mod spec;
mod state;

pub use example::{FeeTx, FeeValidator};
pub use pool::Pool;
pub use recorder::Recorder;
pub use spec::*;
pub use state::MapState;
