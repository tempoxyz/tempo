//! Shared test fixtures.
//!
//! Threshold certificates need a dealt DKG output, which is expensive to
//! reproduce and easy to get subtly wrong. Both the follower driver and the
//! `tempo/1` actor need one, so it lives here rather than in either.

use std::{iter::repeat_with, sync::LazyLock};

use commonware_codec::Encode as _;
use commonware_consensus::{
    simplex::types::{Finalization, Finalize, Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Signer as _,
    bls12381::{dkg::feldman_desmedt as dkg, primitives::sharing::Mode},
    ed25519::{PrivateKey, PublicKey},
    ml_dsa::{self, MlDsa65},
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TryFromIterator as _, ordered};
use rand::{SeedableRng as _, rngs::StdRng};
use rand_core::CryptoRng;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;

use crate::{alias::ConsensusScheme, consensus::Digest};

/// Derives a deterministic ML-DSA-65 private key from an Ed25519 public key for unit tests.
pub(crate) fn ml_dsa_key_for_ed25519(pk: &PublicKey) -> ml_dsa::PrivateKey<MlDsa65> {
    let seed = alloy_primitives::keccak256(pk.encode());
    let mut rng = StdRng::from_seed(seed.0);
    ml_dsa::PrivateKey::<MlDsa65>::random(&mut rng)
}

/// Resolves deterministic ML-DSA-65 public keys for a set of Ed25519 public keys.
pub(crate) fn pq_participants_for(
    players: &ordered::Set<PublicKey>,
) -> ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>> {
    ordered::BiMap::try_from_iter(
        players
            .iter()
            .map(|pk| (pk.clone(), ml_dsa_key_for_ed25519(pk).public_key())),
    )
    .expect("test players should have unique ML-DSA-65 keys")
}

/// A dealt DKG output together with signers able to form a quorum over it.
pub(crate) struct DkgFixture {
    pub(crate) outcome: OnchainDkgOutcome,
    pub(crate) participants: ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>,
    pub(crate) schemes: Vec<ConsensusScheme>,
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

    let (output, _shares) =
        dkg::deal::<_, _, N3f1>(&mut *rng, Mode::NonZeroCounter, players).expect("test DKG");

    let participants = pq_participants_for(output.players());
    let schemes = output
        .players()
        .iter()
        .map(|ed_pk| {
            ConsensusScheme::signer(
                crate::config::NAMESPACE,
                participants.clone(),
                ml_dsa_key_for_ed25519(ed_pk),
            )
            .expect("test ML-DSA-65 key should be in participant set")
        })
        .collect();

    let outcome = OnchainDkgOutcome {
        epoch: epoch.get(),
        next_players: output.players().clone(),
        output,
        is_next_full_dkg: false,
    };

    DkgFixture {
        outcome,
        participants,
        schemes,
    }
}

/// Builds a finalization certificate over an arbitrary payload.
pub(crate) fn make_certificate(
    payload: Digest,
    epoch: Epoch,
    view: u64,
    schemes: &[ConsensusScheme],
) -> Finalization<ConsensusScheme, Digest> {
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

/// Builds a dummy ML-DSA-65 finalization certificate for tests that do not verify signatures.
pub(crate) fn make_dummy_certificate(
    payload: Digest,
    epoch: Epoch,
    view: u64,
) -> Finalization<ConsensusScheme, Digest> {
    static DUMMY_SCHEMES: LazyLock<Vec<ConsensusScheme>> = LazyLock::new(|| {
        let mut rng = StdRng::seed_from_u64(0x5EED_D00D);
        dkg_fixture(&mut rng, Epoch::zero()).schemes
    });
    make_certificate(payload, epoch, view, &DUMMY_SCHEMES)
}
