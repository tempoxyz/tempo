//! Shared test fixtures.
//!
//! Threshold certificates need a dealt DKG output, which is expensive to
//! reproduce and easy to get subtly wrong. Both the follower driver and the
//! `tempo/1` actor need one, so it lives here rather than in either.

use std::iter::repeat_with;

use commonware_consensus::{
    simplex::types::{Finalization, Finalize, Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Signer as _,
    bls12381::{dkg::feldman_desmedt as dkg, primitives::sharing::Mode},
    ed25519::PrivateKey,
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TryFromIterator as _, ordered};
use rand_core::CryptoRng;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_pq::scheme::{FalconKeys, FalconPrivateKey, Scheme};

use crate::consensus::Digest;

/// A dealt DKG output together with signers able to form a quorum over it.
pub(crate) struct DkgFixture {
    pub(crate) outcome: OnchainDkgOutcome,
    pub(crate) schemes: Vec<Scheme>,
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

    let (output, shares) =
        dkg::deal::<_, _, N3f1>(&mut *rng, Mode::NonZeroCounter, players).expect("test DKG");

    // Every player registers a Falcon-512 key, so the fixture's signers produce
    // hybrid (BLS threshold + Falcon) certificates.
    let falcon_signers = ordered::Map::try_from_iter(
        output
            .players()
            .iter()
            .map(|player| (player.clone(), FalconPrivateKey::random(&mut *rng))),
    )
    .expect("test players should be unique");
    let pq_keys = FalconKeys::try_from_iter(
        falcon_signers
            .iter_pairs()
            .map(|(player, key)| (player.clone(), key.public_key())),
    )
    .expect("test players should be unique");

    let schemes = shares
        .iter_pairs()
        .map(|(player, share)| {
            Scheme::signer(
                crate::config::NAMESPACE,
                output.players().clone(),
                output.public().clone(),
                share.clone(),
                pq_keys.clone(),
                falcon_signers
                    .get_value(player)
                    .expect("every player has a falcon key")
                    .clone(),
            )
            .expect("test share and falcon key should match the committee")
        })
        .collect();

    let outcome = OnchainDkgOutcome {
        epoch: epoch.get(),
        next_players: output.players().clone(),
        output,
        is_next_full_dkg: false,
        pq_keys,
    };

    DkgFixture { outcome, schemes }
}

/// Builds a finalization certificate over an arbitrary payload.
pub(crate) fn make_certificate(
    payload: Digest,
    epoch: Epoch,
    view: u64,
    schemes: &[Scheme],
) -> Finalization<Scheme, Digest> {
    let proposal = Proposal::new(Round::new(epoch, View::new(view)), View::zero(), payload);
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
