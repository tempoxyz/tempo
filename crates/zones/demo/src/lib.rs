//! Local demo of TIP-1126: one stock and one deposit token on Tempo and in a private zone.
//!
//! [`Demo`] holds only URLs, keys and addresses. Each step of the story sends real transactions,
//! reads the results back and compares them with exact numbers.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]

pub mod amount;
pub mod app;
pub mod board;
pub mod cast;
pub mod collect;
pub mod demo;
pub mod nodes;
pub mod server;
pub mod setup;
pub mod state;
pub mod steps;
pub mod story;
pub mod wallet;
pub mod zone;

pub use demo::{Demo, Endpoints};
