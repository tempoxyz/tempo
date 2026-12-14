//! Deterministic simulation scenarios for driving consensus actors from fuzzer input.
//!
//! Each scenario runs an actor in the deterministic runtime against stateful fakes of its
//! peers. Built without the runtime's `external` feature, the runtime is a pure simulator: one
//! thread, task order drawn from the input, and idle simulated time skipped.

pub mod executor;
