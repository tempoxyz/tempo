//! The specification of the pool. Together with trusted.rs next to this directory, which lists what
//! is taken for granted, it is all there is to review here. Everything else in the crate is
//! implementation and proof, which Verus checks against it.
//!
//! - rules: what the pool is and what each operation does to it. Start here.
//! - examples: the rules applied to small pools.
//! - properties: what is proved about the rules.
//! - results: what the operations take and return.
//! - interface: the types to use, with the contract of each operation.

#[cfg(verus_keep_ghost)]
pub mod examples;
pub mod interface;
#[cfg(verus_keep_ghost)]
pub mod properties;
pub mod results;
pub mod rules;

pub use interface::*;
pub use results::*;
pub use rules::*;
