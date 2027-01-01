//! The interface between the consensus layer and the execution layer.
//!
//! [`Inner`] implements [`commonware_consensus::Application`]. At startup the
//! engine wraps it in commonware's deferred marshal wrapper, [`Application`],
//! which every epoch's simplex engine uses as its automaton, relay and reporter;
//! marshal reports finalized blocks to the proposal estimator. The wrapper fetches
//! parents, re-proposes epoch boundary blocks, checks epoch membership and parent
//! linkage, persists verified blocks, broadcasts proposals, and gates finalize
//! votes on durability. [`Inner`] builds blocks through the executor and checks
//! proposals before this node votes for them.

mod r#impl;
mod parent_state;

pub(super) use r#impl::Config;
pub(crate) use r#impl::Inner;
pub(super) use parent_state::TempoParentState;

use commonware_consensus::{
    simplex::scheme::bls12381_threshold::vrf::CertificateVerifier, types::FixedEpocher,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, ed25519::PublicKey};

use crate::consensus::block::Block;

/// Tempo's application driven by simplex consensus.
///
/// The glue between the consensus and execution layers. Blocks are verified
/// with commonware's [`Deferred`](commonware_consensus::simplex::marshal::standard::Deferred) wrapper.
pub(crate) type Application<TContext> = commonware_consensus::simplex::marshal::standard::Deferred<
    TContext,
    CertificateVerifier<MinSig>,
    Inner,
    Block,
    FixedEpocher,
    PublicKey,
>;
