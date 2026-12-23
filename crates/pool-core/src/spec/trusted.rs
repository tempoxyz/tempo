//! What Verus takes for granted: the types that the core uses from other crates, and that hashing
//! works. Verus rejects an assumption anywhere else.

use crate::spec::NonceId;
use alloy_primitives::{
    Address, B256, FixedBytes,
    map::{DefaultHashBuilder, DefaultHasher, FbBuildHasher, FbHasher},
};
use std::hash::Hash;
use vstd::{
    laws_eq::obeys_concrete_eq,
    prelude::*,
    std_specs::hash::{builds_valid_hashers, obeys_key_model},
};

verus! {

#[verifier::external_type_specification]
pub struct ExFixedBytes<const N: usize>(FixedBytes<N>);

#[verifier::external_type_specification]
pub struct ExAddress(Address);

#[verifier::external_type_specification]
pub struct ExNonceId(NonceId);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDefaultHashBuilder(DefaultHashBuilder);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFbBuildHasher<const N: usize>(FbBuildHasher<N>);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDefaultHasher(DefaultHasher);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFbHasher<const N: usize>(FbHasher<N>);

/// The keys of the core's hash maps have a lawful Eq and Hash, and the hashers give equal keys the
/// same hash. Verus can't look into the types of other crates or into a derived Hash.
pub axiom fn hashing_works()
    ensures
        keys_are_lawful(),
;

pub open spec fn keys_are_lawful() -> bool {
    &&& is_lawful_key::<NonceId>()
    &&& is_lawful_key::<Address>()
    &&& is_lawful_key::<B256>()
    &&& builds_valid_hashers::<DefaultHashBuilder>()
    &&& builds_valid_hashers::<FbBuildHasher<20>>()
    &&& builds_valid_hashers::<FbBuildHasher<32>>()
}

pub open spec fn is_lawful_key<K: Eq + Hash>() -> bool {
    &&& obeys_key_model::<K>()
    &&& obeys_concrete_eq::<K>()
}

} // verus!
