//! The types that the core uses from outside Verus: those of other crates, and NonceId for its
//! derived Eq and Hash. Verus takes their definitions from here.

use crate::spec::NonceId;
use alloy_primitives::{Address, FixedBytes};
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
pub struct ExFixedBytes<const N: usize>(FixedBytes<N>);

#[verifier::external_type_specification]
pub struct ExAddress(Address);

#[verifier::external_type_specification]
pub struct ExNonceId(NonceId);

} // verus!
