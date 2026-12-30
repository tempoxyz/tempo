//! What the proof takes for granted.
//!
//! In this crate, that is only what this file has: the types that the core uses from other crates,
//! that hashing works, what BTreeMap::pop_first does, and that prefetch changes nothing. Verus
//! rejects an assumption anywhere else.
//!
//! Outside of this crate:
//! - The caller fills in each [Tx](crate::Tx) with what the transaction really has.
//! - The caller meets what an operation requires. Only [Best::add](crate::Best) requires anything.
//! - Verus, its solver and the Rust compiler are right, and so is what vstd says about the standard
//!   library, such as HashMap and BTreeMap.

#[cfg(verus_keep_ghost)]
use crate::spec::NonceId;
#[cfg(verus_keep_ghost)]
use alloy_primitives::{
    Address, B256, FixedBytes,
    map::{DefaultHashBuilder, DefaultHasher, FbBuildHasher, FbHasher},
};
#[cfg(verus_keep_ghost)]
use std::hash::Hash;
use std::{collections::BTreeMap, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::obeys_cmp,
    laws_eq::obeys_concrete_eq,
    std_specs::{
        btree::btree_map_wf,
        cmp::OrdSpec,
        hash::{builds_valid_hashers, obeys_key_model},
    },
};

verus! {

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
pub struct ExFixedBytes<const N: usize>(FixedBytes<N>);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
pub struct ExAddress(Address);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
pub struct ExNonceId(NonceId);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDefaultHashBuilder(DefaultHashBuilder);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFbBuildHasher<const N: usize>(FbBuildHasher<N>);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDefaultHasher(DefaultHasher);

#[cfg(verus_keep_ghost)]
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFbHasher<const N: usize>(FbHasher<N>);

/// The keys of the core's hash maps have a lawful Eq and Hash, and the hashers give equal keys the
/// same hash. Verus can't look into the types of other crates or into a derived Hash.
pub axiom fn hashing_works()
    ensures
        keys_are_lawful(),
;

/// BTreeMap::pop_first takes out the entry with the lowest key. vstd has specifications of the other
/// functions of BTreeMap that the core uses, but not of this one.
#[verifier::external_body]
pub(crate) fn pop_first<Key: Ord, Value>(map: &mut BTreeMap<Key, Value>) -> (popped: Option<(Key, Value)>)
    ensures
        btree_map_wf(old(map)) ==> btree_map_wf(final(map)),
        obeys_cmp::<Key>() && btree_map_wf(old(map)) ==> match popped {
            Some((key, value)) => {
                &&& old(map)@.contains_key(key) && old(map)@[key] == value
                &&& forall|other: Key| #[trigger] old(map)@.contains_key(other) && other != key ==> key.cmp_spec(&other) is Less
                &&& final(map)@ == old(map)@.remove(key)
            },
            None => old(map)@ == Map::<Key, Value>::empty() && final(map)@ == old(map)@,
        },
{
    map.pop_first()
}

/// Starts loading the value into the CPU cache, for when it is read soon. Changes nothing, so there is
/// nothing to know about it.
#[verifier::external_body]
#[inline]
pub(crate) fn prefetch<T>(value: &Arc<T>) {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        // The reference count is right before the value.
        let start = Arc::as_ptr(value).cast::<i8>().wrapping_sub(16);
        for offset in (0..size_of::<T>() + 16).step_by(64) {
            // SAFETY: Every x86-64 CPU has this instruction, and it accepts any address.
            unsafe { _mm_prefetch::<_MM_HINT_T0>(start.wrapping_add(offset)) };
        }
    }
}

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
