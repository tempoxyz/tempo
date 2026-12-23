//! The types from other crates that the core uses. Verus takes their definitions from here.

use alloy_primitives::{Address, FixedBytes};
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
pub struct ExFixedBytes<const N: usize>(FixedBytes<N>);

#[verifier::external_type_specification]
pub struct ExAddress(Address);

} // verus!
