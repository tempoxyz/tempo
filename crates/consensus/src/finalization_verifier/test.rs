use alloy_consensus::{BlockHeader as _, Header};
use commonware_consensus::types::{Epoch, FixedEpocher};
use commonware_macros::test_traced;
use commonware_runtime::{Runner as _, deterministic};
use reth_node_core::primitives::SealedBlock;
use tempo_chainspec::NetworkIdentity;
use tempo_primitives::{Block as TempoBlock, BlockBody, TempoHeader};

use super::{Error, FinalizationVerifier};
use crate::{
    follow::test_utils::{
        EPOCH_LENGTH, dkg_fixture, make_block, make_certified_block, make_finalization,
    },
    validators::PqKeyProvider,
};

#[test_traced]
fn tracks_boundary_identity() {
    deterministic::Runner::default().start(|mut context| async move {
        let current = dkg_fixture(&mut context, Epoch::zero());
        let next = dkg_fixture(&mut context, Epoch::new(1));
        let verifier = FinalizationVerifier::new(
            NetworkIdentity {
                from_epoch: 0,
                identity: *current.outcome.network_identity(),
            },
            FixedEpocher::new(EPOCH_LENGTH),
        )
        .with_pq_key_provider(PqKeyProvider::deterministic());
        let genesis = make_block(0, Some(&current.outcome));
        verifier
            .decode_dkg_outcome_and_register_boundary(genesis.header().extra_data().as_ref())
            .expect("genesis should install epoch 0 scheme");

        let boundary = make_block(EPOCH_LENGTH.get() - 1, Some(&next.outcome));
        let finalization = make_finalization(&boundary, Epoch::zero(), &current.schemes);
        let certified = make_certified_block(boundary.clone(), &finalization);
        verifier
            .decode_and_verify(&mut context, &certified)
            .expect("current identity should verify the boundary");

        verifier
            .decode_dkg_outcome_and_register_boundary(boundary.header().extra_data().as_ref())
            .expect("boundary should install the next identity");

        let block = make_block(EPOCH_LENGTH.get(), None);
        let finalization = make_finalization(&block, Epoch::new(1), &next.schemes);
        let certified = make_certified_block(block, &finalization);
        verifier
            .decode_and_verify(&mut context, &certified)
            .expect("installed identity should verify the next epoch");
    });
}

#[test_traced]
fn rejects_epoch_mismatching_block_height() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let verifier = FinalizationVerifier::new(
            NetworkIdentity {
                from_epoch: 0,
                identity: *fixture.outcome.network_identity(),
            },
            FixedEpocher::new(EPOCH_LENGTH),
        )
        .with_pq_key_provider(PqKeyProvider::deterministic());

        let block = make_block(EPOCH_LENGTH.get(), None);
        let finalization = make_finalization(&block, Epoch::zero(), &fixture.schemes);
        let certified = make_certified_block(block, &finalization);
        assert!(matches!(
            verifier.decode_and_verify(&mut context, &certified),
            Err(Error::EpochMismatch {
                height,
                expected: 1,
                actual: 0,
            }) if height == EPOCH_LENGTH.get()
        ));
    });
}

#[test_traced]
fn rejects_block_body_that_does_not_match_header() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let verifier = FinalizationVerifier::new(
            NetworkIdentity {
                from_epoch: 0,
                identity: *fixture.outcome.network_identity(),
            },
            FixedEpocher::new(EPOCH_LENGTH),
        );

        let block = make_block(1, None);
        let finalization = make_finalization(&block, Epoch::zero(), &fixture.schemes);
        let mut certified = make_certified_block(block, &finalization);
        let hash = certified.block.hash();
        certified.block = SealedBlock::new_unchecked(
            TempoBlock {
                header: TempoHeader {
                    inner: Header {
                        number: 1,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                body: BlockBody {
                    withdrawals: Some(Default::default()),
                    ..Default::default()
                },
            },
            hash,
        )
        .into();

        assert!(matches!(
            verifier.decode_and_verify(&mut context, &certified),
            Err(Error::BlockBodyMismatch(_))
        ));
    });
}

#[test_traced]
fn rejects_unrepresentable_height_before_verifying() {
    deterministic::Runner::default().start(|mut context| async move {
        let trusted = dkg_fixture(&mut context, Epoch::zero());
        let untrusted = dkg_fixture(&mut context, Epoch::new(7));
        let verifier = FinalizationVerifier::new(
            NetworkIdentity {
                from_epoch: 0,
                identity: *trusted.outcome.network_identity(),
            },
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // A block in the final partial epoch, certified with keys the verifier does not trust.
        let block = make_block(u64::MAX, None);
        let finalization = make_finalization(&block, Epoch::new(7), &untrusted.schemes);
        let certified = make_certified_block(block, &finalization);
        assert!(matches!(
            verifier.decode_and_verify(&mut context, &certified),
            Err(Error::HeightOutOfRange { height }) if height == u64::MAX
        ));
    });
}

#[test_traced]
fn advanced_identity_retires_the_previous_fallback() {
    deterministic::Runner::default().start(|mut context| async move {
        let retired = dkg_fixture(&mut context, Epoch::zero());
        let rotated = dkg_fixture(&mut context, Epoch::new(1));
        let mut verifier = FinalizationVerifier::new(
            NetworkIdentity {
                from_epoch: 0,
                identity: *retired.outcome.network_identity(),
            },
            FixedEpocher::new(EPOCH_LENGTH),
        )
        .with_pq_key_provider(PqKeyProvider::deterministic());

        assert!(verifier.advance_network_identity(NetworkIdentity {
            from_epoch: 1,
            identity: *rotated.outcome.network_identity(),
        }));
        // An older boundary must not reinstate the retired identity.
        assert!(!verifier.advance_network_identity(NetworkIdentity {
            from_epoch: 0,
            identity: *retired.outcome.network_identity(),
        }));
        // A later boundary that keeps the key (a reshare) must not move the fallback forward.
        assert!(!verifier.advance_network_identity(NetworkIdentity {
            from_epoch: 2,
            identity: *rotated.outcome.network_identity(),
        }));
        assert_eq!(verifier.network_identity().from_epoch, 1);

        // Epoch 2 has no registered ML-DSA-65 scheme yet.
        let height = 2 * EPOCH_LENGTH.get();
        let block = make_block(height, None);
        let forged = make_finalization(&block, Epoch::new(2), &retired.schemes);
        let forged = make_certified_block(block.clone(), &forged);
        assert!(matches!(
            verifier.decode_and_verify(&mut context, &forged),
            Err(Error::CertificateVerification(
                super::CertificateVerificationError::FallbackVerificationFailed
            ))
        ));

        let mut epoch2_outcome = rotated.outcome.clone();
        epoch2_outcome.epoch = 2;
        let boundary = make_block(2 * EPOCH_LENGTH.get() - 1, Some(&epoch2_outcome));
        verifier
            .decode_dkg_outcome_and_register_boundary(boundary.header().extra_data().as_ref())
            .expect("epoch 2 boundary should install rotated ML-DSA-65 scheme");
        let finalization = make_finalization(&block, Epoch::new(2), &rotated.schemes);
        verifier
            .decode_and_verify(&mut context, &make_certified_block(block, &finalization))
            .expect("the rotated identity should verify a later epoch");
    });
}
