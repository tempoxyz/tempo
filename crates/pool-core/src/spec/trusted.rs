//! The types that the core uses from outside Verus: those of other crates, and NonceId for its
//! derived Eq and Hash. Verus takes their definitions from here.

use crate::spec::NonceId;
use alloy_primitives::{Address, FixedBytes};
#[cfg(verus_keep_ghost)]
use std::hash::Hash;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{laws_eq::obeys_concrete_eq, std_specs::hash::obeys_key_model};

verus! {

#[verifier::external_type_specification]
pub struct ExFixedBytes<const N: usize>(FixedBytes<N>);

#[verifier::external_type_specification]
pub struct ExAddress(Address);

#[verifier::external_type_specification]
pub struct ExNonceId(NonceId);

/// Hash and Eq of the type behave, which Verus can't check for a type defined elsewhere.
pub open spec fn is_lawful_key<K: Eq + Hash>() -> bool {
    &&& obeys_key_model::<K>()
    &&& obeys_concrete_eq::<K>()
}

} // verus!
