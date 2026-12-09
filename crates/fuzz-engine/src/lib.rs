//! Tempo's stateless block executor, which fuzzing and replay harnesses build on.
//!
//! An input is a chain, a pre-state and blocks ([`tempo_fuzz_types`]). [`run`] executes the blocks
//! on an in-memory state and reports receipts, the resulting state, what changed, and which protocol
//! invariants broke. A panic inside the executor aborts the process: the node would crash on the
//! same block.
//!
//! The chain is an [`Engine`]: [`Tempo`] for Tempo L1, which `tempo-fuzz-harness` loads as a
//! cdylib, or a chain built on Tempo's EVM, such as a zone, which implements [`Engine`] and gets the
//! same inputs, outcomes and invariants. Each harness exports the shared C ABI with [`ffi`].

mod anchor;
mod chain;
pub mod crypto;
mod engine;
mod execute;
pub mod ffi;
mod invariants;
mod rejection;
mod state;
mod step;
mod trace;

pub use anchor::Anchor;
pub use chain::chain_spec_on;
pub use engine::{BlockConsensus, Chain, Engine, EvmConfig, Tempo, dev_genesis, set_genesis};
pub use execute::{execute_anchored, run};
pub use invariants::{infos as invariant_infos, observed};
pub use rejection::Rejection;
pub use state::GenesisState;
pub use step::StepState;
pub use tempo_invariants::Area;
pub use trace::CallState;

#[cfg(test)]
mod tests;
