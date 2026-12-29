//! The specification of the pool, which is all there is to review. Everything outside this
//! directory is implementation and proof, checked by Verus against what is here.
//!
//! - rules: what the pool is and what each operation does to it. Start here.
//! - examples: the rules applied to small pools.
//! - properties: what is proved about the rules.
//! - results: what the operations return.
//! - interface: the types to use, with the contract of each operation.
//! - trusted: what Verus takes for granted.

#[cfg(verus_keep_ghost)]
pub mod examples;
pub mod interface;
#[cfg(verus_keep_ghost)]
pub mod properties;
pub mod results;
pub mod rules;
#[cfg_attr(verus_keep_ghost, verus::trusted)]
pub mod trusted;

pub use interface::*;
pub use results::*;
pub use rules::*;
