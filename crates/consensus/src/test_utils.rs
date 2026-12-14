//! Shared test fixtures.
//!
//! Threshold certificates need a dealt DKG output, which is expensive to
//! reproduce and easy to get subtly wrong. Both the follower driver and the
//! `tempo/1` actor need one, so it lives here rather than in either.

use std::iter::repeat_with;

use commonware_consensus::{
    simplex::{
        scheme::bls12381_threshold::vrf::Scheme,
        types::{Finalization, Finalize, Proposal},
    },
    types::Epoch,
};
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        dkg::feldman_desmedt as dkg,
        primitives::{sharing::Mode, variant::MinSig},
    },
    ed25519::{PrivateKey, PublicKey},
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TryFromIterator as _, ordered};
use rand_core::CryptoRng;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;

use crate::consensus::Digest;

/// A dealt DKG output together with signers able to form a quorum over it.
pub(crate) struct DkgFixture {
    pub(crate) outcome: OnchainDkgOutcome,
    pub(crate) schemes: Vec<Scheme<PublicKey, MinSig>>,
}

pub(crate) fn dkg_fixture(rng: &mut impl CryptoRng, epoch: Epoch) -> DkgFixture {
    let player_keys = repeat_with(|| PrivateKey::random(&mut *rng))
        .take(4)
        .collect::<Vec<_>>();
    let players = ordered::Set::try_from_iter(
        player_keys
            .iter()
            .map(|private_key| private_key.public_key()),
    )
    .expect("test players should be unique");

    dkg_for_players(rng, epoch, players)
}

/// Deal a new threshold key without changing the validator set.
pub(crate) fn dkg_for_players(
    rng: &mut impl CryptoRng,
    epoch: Epoch,
    players: ordered::Set<PublicKey>,
) -> DkgFixture {
    let (output, shares) =
        dkg::deal::<_, _, N3f1>(&mut *rng, Mode::NonZeroCounter, players).expect("test DKG");

    let schemes = shares
        .into_iter()
        .map(|(_, share)| {
            Scheme::signer(
                crate::config::NAMESPACE,
                output.players().clone(),
                output.public().clone(),
                share,
            )
            .expect("test share should match the public polynomial")
        })
        .collect();

    let outcome = OnchainDkgOutcome {
        epoch: epoch.get(),
        next_players: output.players().clone(),
        output,
        is_next_full_dkg: false,
    };

    DkgFixture { outcome, schemes }
}

/// Builds a finalization certificate over an arbitrary payload.
#[cfg(test)]
pub(crate) fn make_certificate(
    payload: Digest,
    epoch: Epoch,
    view: u64,
    schemes: &[Scheme<PublicKey, MinSig>],
) -> Finalization<Scheme<PublicKey, MinSig>, Digest> {
    sign_finalization(
        Proposal::new(
            (epoch, commonware_consensus::types::View::new(view)).into(),
            commonware_consensus::types::View::zero(),
            payload,
        ),
        schemes,
    )
}

/// Sign a proposal including its actual parent view, as required for a marshal backfill.
pub(crate) fn sign_finalization(
    proposal: Proposal<Digest>,
    schemes: &[Scheme<PublicKey, MinSig>],
) -> Finalization<Scheme<PublicKey, MinSig>, Digest> {
    let votes = schemes
        .iter()
        .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("signer should sign"))
        .collect::<Vec<_>>();

    Finalization::from_finalizes(
        &schemes[0],
        commonware_utils::non_empty![@&votes],
        &Sequential,
    )
    .expect("all test signers form a quorum")
}
