//! The 2D nonce transaction pool: which transactions are pending, which one is evicted next, which
//! are turned away, and which one a block builder gets next.
//!
//! Read [spec]. It defines the pool as a plain map of transactions and says what each operation
//! does to it. [PoolCore] is the indexed implementation, which Verus proves equal to it. Verify
//! with ./verify.sh. A normal build erases the contracts and proofs.

// What only erased proof code reads looks unused to rustc.
#![allow(dead_code, unused_variables)]
#![allow(
    clippy::complexity,
    clippy::style,
    reason = "the forms Verus has specifications for"
)]

mod authorities;
mod best;
mod index;
mod lane;
#[cfg(verus_keep_ghost)]
mod lemmas;
mod moves;
mod pool;
mod pool_core;
pub mod spec;
mod subpool;
#[cfg_attr(verus_keep_ghost, verus::trusted)]
mod trusted;

pub use pool_core::{Best, PoolCore};
pub use spec::{
    Added, BestOperations, Change, Limit, Limits, NonceId, PoolOperations, PoolTx, Reject, Removed,
    Stored, SubPoolLimit, Tx, TxKey, Updated,
};

impl<T> std::fmt::Debug for PoolCore<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolCore").finish_non_exhaustive()
    }
}

impl<T> std::fmt::Debug for Best<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Best").finish_non_exhaustive()
    }
}
