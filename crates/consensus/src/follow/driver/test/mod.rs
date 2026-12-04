//! Standalone follower driver actor tests.

use std::time::Duration;

use commonware_consensus::{
    Reporter as _,
    marshal::Update,
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::certificate::Provider as _;
use commonware_macros::test_traced;
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use tempo_chainspec::NetworkIdentity;
use tempo_node::rpc::consensus::Event;

use super::{Config, try_init};
use crate::{
    epoch::SchemeProvider,
    follow::test_utils::{
        DkgFixture, EPOCH_LENGTH, StubExecutionProvider, StubMarshal, dkg_fixture, make_block,
        make_certified_block, make_finalization,
    },
    gossip::{CertificateError, CertificateMailbox as _},
};

const WAIT_ATTEMPTS: usize = 100;

async fn wait_until<T: commonware_runtime::Clock>(context: &T, mut cond: impl FnMut() -> bool) {
    for _ in 0..WAIT_ATTEMPTS {
        if cond() {
            return;
        }
        context.sleep(Duration::from_millis(1)).await;
    }
    assert!(cond(), "condition was not met before the test deadline");
}

#[test_traced]
fn startup_uses_previous_execution_boundary() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let finalized_height = Height::new(EPOCH_LENGTH.get() + EPOCH_LENGTH.get() / 2);
        let expected_boundary = strategy
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");

        let fixture = dkg_fixture(&mut context, Epoch::new(1));
        let boundary_block = make_block(expected_boundary.get(), Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.set_finalized(finalized_height.get());
        provider.add_header(&boundary_block);

        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(1), fixture.schemes[0].clone());
        let result = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: finalized_height,
                finalized_tip: Some((
                    finalized_height,
                    make_finalization(
                        &make_block(finalized_height.get(), None),
                        Epoch::new(1),
                        &fixture.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: strategy,
            },
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(provider.header_reads(), vec![expected_boundary.get()]);
        assert!(schemes.scoped(Epoch::new(1)).is_some());
    });
}

#[test_traced]
fn startup_rejects_an_unobserved_snapshot_identity_before_loading_boundaries() {
    deterministic::Runner::default().start(|mut context| async move {
        let trusted = dkg_fixture(&mut context, Epoch::zero());
        let snapshot = dkg_fixture(&mut context, Epoch::new(1));
        let height = Height::new(EPOCH_LENGTH.get() + 1);
        let certificate = make_finalization(
            &make_block(height.get(), None),
            Epoch::new(1),
            &snapshot.schemes,
        );
        let provider = StubExecutionProvider::default();
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(1), trusted.schemes[0].clone());
        let error = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *trusted.outcome.network_identity(),
                },
                last_finalized_height: height,
                finalized_tip: Some((height, certificate)),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .err()
        .expect("snapshot identity must not authenticate its own tip");
        assert!(error.to_string().contains("failed ML-DSA-65 verification"));
        assert!(provider.header_reads().is_empty());
        let state = super::actor::State::init(context.child("inspect_rejected"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity(), None);
    });
}

#[test_traced]
fn startup_propagates_finalized_block_read_failure() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let provider = StubExecutionProvider::default();
        provider.fail_finalized_read();

        let result = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await;

        assert!(result.is_err());
        assert!(provider.header_reads().is_empty());
    });
}

#[test_traced]
fn startup_requires_execution_boundary_header() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let provider = StubExecutionProvider::default();

        let result = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(provider.header_reads(), vec![0]);
    });
}

#[test_traced]
fn valid_finalization_is_certified_and_reported() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let block = make_block(1, None);
        let finalization = make_finalization(&block, Epoch::zero(), &fixture.schemes);
        let certified = make_certified_block(block.clone(), &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };

        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event).accepted());

        let (ack, processed) = Exact::handle();
        let _ = mailbox
            .to_marshal_reporter()
            .report(Update::Block(make_block(2, None).into(), ack));
        processed
            .await
            .expect("the marker update should be acknowledged");

        let certified = marshal.certified();
        assert_eq!(certified[0].0, finalization.proposal.round);
        assert_eq!(certified[0].1, block);
        assert_eq!(marshal.report_count(), 1);
        assert!(marshal.hints().is_empty());
    });
}

#[test_traced]
fn network_identity_verifies_finalization_when_epoch_scheme_is_missing() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let network_fixture = dkg_fixture(&mut context, Epoch::new(2));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);
        let marshal = StubMarshal::default();
        let schemes = SchemeProvider::new();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: network_fixture.outcome.epoch,
                    identity: *network_fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        assert!(
            schemes
                .scoped(network_fixture.outcome.epoch().next())
                .is_none(),
            "epoch scheme starts unregistered before boundary catch-up",
        );
        actor.start();

        let block = make_block(EPOCH_LENGTH.get() * 3 + 1, None);
        let finalization = make_finalization(
            &block,
            network_fixture.outcome.epoch().next(),
            &network_fixture.schemes,
        );
        let certified = make_certified_block(block, &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };
        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event.clone()).accepted());
        wait_until(&context, || !marshal.hints().is_empty()).await;
        assert!(marshal.certified().is_empty());

        schemes.register(
            network_fixture.outcome.epoch().next(),
            network_fixture.schemes[0].clone(),
        );
        assert!(reporter.report(event).accepted());
        wait_until(&context, || marshal.certified().len() == 1).await;
        assert_eq!(marshal.report_count(), 1);
    });
}

/// A gossiped certificate has no block. The driver sends the certificate to
/// marshal and its round and digest to execution so both can pursue the same
/// block.
#[test_traced]
fn gossiped_certificate_is_admitted_and_reported_only_to_marshal() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let network_fixture = dkg_fixture(&mut context, Epoch::new(2));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);
        let marshal = StubMarshal::default();
        let schemes = SchemeProvider::new();

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: network_fixture.outcome.epoch,
                    identity: *network_fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let block = make_block(EPOCH_LENGTH.get() * 3 + 1, None);
        let finalization = make_finalization(
            &block,
            network_fixture.outcome.epoch().next(),
            &network_fixture.schemes,
        );
        schemes.register(
            network_fixture.outcome.epoch().next(),
            network_fixture.schemes[0].clone(),
        );

        let result = mailbox
            .process_certificate(finalization)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
        // The driver reports only the certificate to marshal.
        assert_eq!(marshal.report_count(), 1);
        assert!(marshal.certified().is_empty());

        // The first offer became the latest verified round, so a repeat is stale.
        let repeat = make_finalization(
            &make_block(EPOCH_LENGTH.get() * 3 + 1, None),
            network_fixture.outcome.epoch().next(),
            &network_fixture.schemes,
        );
        let result = mailbox
            .process_certificate(repeat)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
        assert_eq!(marshal.report_count(), 1);
    });
}

/// A running driver and the state inspected by certificate tests.
///
/// This is a utility for a group of tests found below.
struct Rig {
    handle: commonware_runtime::Handle<()>,
    mailbox: super::Mailbox,
    marshal: StubMarshal,
    schemes: SchemeProvider,
    fixture: DkgFixture,
}

async fn start_rig(context: &mut deterministic::Context) -> Rig {
    let fixture = dkg_fixture(context, Epoch::zero());
    let startup_block = make_block(0, Some(&fixture.outcome));
    let provider = StubExecutionProvider::default();
    provider.add_header(&startup_block);

    let marshal = StubMarshal::default();
    let schemes = SchemeProvider::new();

    let (actor, mailbox) = try_init(
        context.child("driver"),
        Config {
            execution_provider: provider,
            scheme_provider: schemes.clone(),
            pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
            network_identity: NetworkIdentity {
                from_epoch: 0,
                identity: *fixture.outcome.network_identity(),
            },
            last_finalized_height: Height::zero(),
            finalized_tip: None,
            partition_prefix: "test".into(),
            marshal: marshal.clone(),
            epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
        },
    )
    .await
    .expect("driver should initialize");
    let handle = actor.start();

    Rig {
        handle,
        mailbox,
        marshal,
        schemes,
        fixture,
    }
}

/// An admitted certificate advances the latest verified round, causing repeats
/// to be rejected as stale.
#[test_traced]
fn newer_certificate_advances_latest_verified_round() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;

        let first = make_block(1, None);
        let first_certificate = make_finalization(&first, Epoch::zero(), &rig.fixture.schemes);
        let result = rig
            .mailbox
            .process_certificate(first_certificate)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
        let second = make_block(2, None);
        let second_certificate = make_finalization(&second, Epoch::zero(), &rig.fixture.schemes);
        let result = rig
            .mailbox
            .process_certificate(second_certificate)
            .await
            .expect("driver should answer");

        assert_eq!(result, Ok(()));

        let repeated_second = make_finalization(&second, Epoch::zero(), &rig.fixture.schemes);
        let result = rig
            .mailbox
            .process_certificate(repeated_second)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
    });
}

/// A verified upstream finalization immediately advances P2P admission even
/// before marshal reports its durable tip.
#[test_traced]
fn upstream_event_advances_p2p_admission() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;

        let block = make_block(1, None);
        let certificate = make_finalization(&block, Epoch::zero(), &rig.fixture.schemes);
        let _ = rig.mailbox.to_event_reporter().report(Event::Finalized {
            block: make_certified_block(block, &certificate),
            seen: 0,
        });
        wait_until(&context, || rig.marshal.report_count() == 1).await;
        assert_eq!(rig.marshal.certified().len(), 1);

        let result = rig
            .mailbox
            .process_certificate(certificate)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
        assert_eq!(rig.marshal.report_count(), 1);
    });
}

/// Marshal reports a tip only after it stores the block. This report also
/// advances the driver's latest verified round.
#[test_traced]
fn marshal_tip_advances_latest_verified_round() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;

        let block = make_block(1, None);
        let digest = block.digest();
        let certificate = make_finalization(&block, Epoch::zero(), &rig.fixture.schemes);
        let round = certificate.proposal.round;

        let _ =
            rig.mailbox
                .to_marshal_reporter()
                .report(Update::Tip(round, Height::new(1), digest));
        let result = rig
            .mailbox
            .process_certificate(certificate)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
    });
}

/// A gossiped certificate that fails an installed scheme is invalid. It must
/// not advance progress or make marshal resolve its block.
#[test_traced]
fn gossiped_certificate_failing_registered_scheme_is_invalid() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;
        let wrong_fixture = dkg_fixture(&mut context, Epoch::zero());
        let block = make_block(1, None);
        let certificate = make_finalization(&block, Epoch::zero(), &wrong_fixture.schemes);

        let result = rig
            .mailbox
            .process_certificate(certificate)
            .await
            .expect("driver should answer");

        assert_eq!(result, Err(CertificateError::Invalid));
        assert_eq!(rig.marshal.report_count(), 0);

        let valid = make_finalization(&block, Epoch::zero(), &rig.fixture.schemes);
        let result = rig
            .mailbox
            .process_certificate(valid)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
    });
}

/// A boundary block provides the scheme for the next epoch.
#[test_traced]
fn boundary_update_registers_its_scheme() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;
        let next = dkg_fixture(&mut context, Epoch::new(1));
        let boundary = FixedEpocher::new(EPOCH_LENGTH)
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");

        let block = make_block(boundary.get(), Some(&next.outcome));
        let (ack, waiter) = Exact::handle();
        let _ = rig
            .mailbox
            .to_marshal_reporter()
            .report(Update::Block(block.into(), ack));
        waiter.await.expect("the update should be acknowledged");

        assert!(rig.schemes.scoped(Epoch::new(1)).is_some());
    });
}

#[test_traced]
fn boundary_with_a_future_outcome_epoch_halts_without_persisting_an_identity() {
    deterministic::Runner::new(deterministic::Config::default().with_catch_panics(true)).start(
        |mut context| async move {
            let rig = start_rig(&mut context).await;
            let forged = dkg_fixture(&mut context, Epoch::new(1000));
            let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
            let (ack, waiter) = Exact::handle();
            let _ = rig.mailbox.to_marshal_reporter().report(Update::Block(
                make_block(boundary.get(), Some(&forged.outcome)).into(),
                ack,
            ));

            let result = context
                .timeout(Duration::from_secs(1), rig.handle)
                .await
                .unwrap();
            assert!(matches!(result, Err(commonware_runtime::Error::Exited)));
            assert!(
                context
                    .timeout(Duration::from_secs(1), waiter)
                    .await
                    .unwrap()
                    .is_err()
            );
            let state = super::actor::State::init(context.child("restart_state"), "test")
                .await
                .unwrap();
            assert_eq!(state.identity(), None);
        },
    );
}

#[test_traced]
fn observed_boundary_is_durable_before_acknowledgement() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;
        let next = dkg_fixture(&mut context, Epoch::new(1));
        let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
        let block = make_block(boundary.get(), Some(&next.outcome));
        let (ack, waiter) = Exact::handle();
        let _ = rig
            .mailbox
            .to_marshal_reporter()
            .report(Update::Block(block.into(), ack));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .expect("boundary acknowledgement deadline")
            .expect("persisted boundary should be acknowledged");
        rig.handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), rig.handle)
                .await
                .unwrap()
                .is_err()
        );

        let record = super::actor::State::init(context.child("restart_record"), "test")
            .await
            .unwrap();
        assert_eq!(record.identity().unwrap().from_epoch, 1);
        assert_eq!(
            record.identity().unwrap().identity,
            *next.outcome.network_identity()
        );
        drop(record);

        let height = Height::new(EPOCH_LENGTH.get() + 1);
        let provider = StubExecutionProvider::default();
        provider.set_finalized(height.get());
        provider.add_header(&make_block(boundary.get(), Some(&next.outcome)));
        let tip = make_block(height.get(), None);
        let restarted_schemes = SchemeProvider::new();
        restarted_schemes.register(Epoch::new(1), next.schemes[0].clone());
        let (restarted, _) = try_init(
            context.child("restarted_driver"),
            Config {
                execution_provider: provider,
                scheme_provider: restarted_schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *rig.fixture.outcome.network_identity(),
                },
                last_finalized_height: height,
                finalized_tip: Some((
                    height,
                    make_finalization(&tip, Epoch::new(1), &next.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("the persisted rotation must authenticate a restart with the old configured key");
        drop(restarted);
    });
}

#[test_traced]
fn reshared_boundaries_register_the_epoch_without_advancing_the_persisted_identity() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;
        let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
        for epoch in [1, 2] {
            let mut outcome = rig.fixture.outcome.clone();
            outcome.epoch = epoch;
            let (ack, waiter) = Exact::handle();
            let _ = rig.mailbox.to_marshal_reporter().report(Update::Block(
                make_block(EPOCH_LENGTH.get() * epoch - 1, Some(&outcome)).into(),
                ack,
            ));
            context
                .timeout(Duration::from_secs(1), waiter)
                .await
                .unwrap()
                .unwrap();
            assert!(rig.schemes.scoped(Epoch::new(epoch)).is_some());
        }
        let block = make_block(boundary.get() + 1, None);
        let certificate = make_finalization(&block, Epoch::new(1), &rig.fixture.schemes);
        assert_eq!(
            context
                .timeout(
                    Duration::from_secs(1),
                    rig.mailbox.process_certificate(certificate)
                )
                .await
                .unwrap()
                .unwrap(),
            Ok(())
        );
        rig.handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), rig.handle)
                .await
                .unwrap()
                .is_err()
        );
        let state = super::actor::State::init(context.child("restart_state"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity().unwrap().from_epoch, 1);
        assert_eq!(
            state.identity().unwrap().identity,
            *rig.fixture.outcome.network_identity()
        );
    });
}

#[test_traced]
fn historical_boundaries_do_not_replace_a_newer_configured_anchor_for_the_same_key() {
    deterministic::Runner::default().start(|mut context| async move {
        let original = dkg_fixture(&mut context, Epoch::zero());
        let historical = dkg_fixture(&mut context, Epoch::new(1));
        let saved = NetworkIdentity {
            from_epoch: 0,
            identity: *original.outcome.network_identity(),
        };
        let mut state = super::actor::State::init(context.child("seed_state"), "test")
            .await
            .unwrap();
        state.observe(saved.clone()).await.unwrap();
        drop(state);
        let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
        let block = make_block(boundary.get(), Some(&historical.outcome));
        let provider = StubExecutionProvider::default();
        provider.set_finalized(boundary.get());
        provider.add_header(&block);
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 5,
                    identity: saved.identity,
                },
                last_finalized_height: boundary,
                finalized_tip: Some((
                    boundary,
                    make_finalization(&block, Epoch::zero(), &original.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .unwrap();
        let handle = actor.start();
        let mut outcome = historical.outcome.clone();
        outcome.epoch = 2;
        let (ack, waiter) = Exact::handle();
        let _ = mailbox.to_marshal_reporter().report(Update::Block(
            make_block(EPOCH_LENGTH.get() * 2 - 1, Some(&outcome)).into(),
            ack,
        ));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), handle)
                .await
                .unwrap()
                .is_err()
        );
        let state = super::actor::State::init(context.child("restart_state"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity(), Some(&saved));
    });
}

#[test_traced]
fn startup_does_not_persist_a_boundary_above_its_authenticated_tip() {
    for from_epoch in [0, 5] {
        deterministic::Runner::default().start(|mut context| async move {
            let old = dkg_fixture(&mut context, Epoch::zero());
            let next = dkg_fixture(&mut context, Epoch::new(1));
            let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
            let provider = StubExecutionProvider::default();
            provider.set_finalized(boundary.get());
            provider.add_header(&make_block(boundary.get(), Some(&next.outcome)));
            let configured = NetworkIdentity {
                from_epoch,
                identity: *old.outcome.network_identity(),
            };
            let tip = make_block(1, None);
            let schemes = SchemeProvider::new();
            if from_epoch == 0 {
                schemes.register(Epoch::zero(), old.schemes[0].clone());
            }
            let (actor, _) = try_init(
                context.child("driver"),
                Config {
                    execution_provider: provider,
                    scheme_provider: schemes.clone(),
                    pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                    network_identity: configured.clone(),
                    last_finalized_height: Height::new(1),
                    finalized_tip: Some((
                        Height::new(1),
                        make_finalization(&tip, Epoch::zero(), &old.schemes),
                    )),
                    partition_prefix: "test".into(),
                    marshal: StubMarshal::default(),
                    epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
                },
            )
            .await
            .unwrap();
            assert!(schemes.scoped(Epoch::new(1)).is_some());
            drop(actor);
            let state = super::actor::State::init(context.child("restart_state"), "test")
                .await
                .unwrap();
            assert_eq!(state.identity(), None);
        });
    }
}

#[test_traced]
fn startup_leaves_boundaries_above_the_marshal_floor_for_block_updates() {
    deterministic::Runner::default().start(|mut context| async move {
        let old = dkg_fixture(&mut context, Epoch::zero());
        let next = dkg_fixture(&mut context, Epoch::new(1));
        let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
        let block = make_block(boundary.get(), Some(&next.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&make_block(0, Some(&old.outcome)));
        let marshal = StubMarshal::default();
        marshal.add_block(block.clone());
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::zero(), old.schemes[0].clone());
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *old.outcome.network_identity(),
                },
                last_finalized_height: Height::new(1),
                finalized_tip: Some((
                    boundary,
                    make_finalization(&block, Epoch::zero(), &old.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .unwrap();
        let handle = actor.start();
        let (ack, waiter) = Exact::handle();
        let _ = mailbox
            .to_marshal_reporter()
            .report(Update::Block(make_block(1, None).into(), ack));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(marshal.block_reads().is_empty());
        let (ack, waiter) = Exact::handle();
        let _ = mailbox
            .to_marshal_reporter()
            .report(Update::Block(block.into(), ack));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), handle)
                .await
                .unwrap()
                .is_err()
        );
        let state = super::actor::State::init(context.child("restart_state"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity().unwrap().from_epoch, 1);
        assert_eq!(
            state.identity().unwrap().identity,
            *next.outcome.network_identity()
        );
    });
}

#[test_traced]
fn startup_recovery_does_not_regress_the_persisted_identity_during_backfill() {
    deterministic::Runner::default().start(|mut context| async move {
        let original = dkg_fixture(&mut context, Epoch::zero());
        let earlier = dkg_fixture(&mut context, Epoch::new(1));
        let latest = dkg_fixture(&mut context, Epoch::new(3));
        let boundary_height = Height::new(EPOCH_LENGTH.get() * 3 - 1);
        let boundary = make_block(boundary_height.get(), Some(&latest.outcome));
        let tip_height = Height::new(boundary_height.get() + 1);
        let tip = make_block(tip_height.get(), None);
        let mut state = super::actor::State::init(context.child("seed_state"), "test")
            .await
            .unwrap();
        state
            .observe(NetworkIdentity {
                from_epoch: 3,
                identity: *latest.outcome.network_identity(),
            })
            .await
            .unwrap();
        drop(state);
        let provider = StubExecutionProvider::default();
        provider.add_header(&make_block(0, Some(&original.outcome)));
        let marshal = StubMarshal::default();
        marshal.add_block(boundary.clone());
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(3), latest.schemes[0].clone());
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *original.outcome.network_identity(),
                },
                last_finalized_height: tip_height,
                finalized_tip: Some((
                    tip_height,
                    make_finalization(&tip, Epoch::new(3), &latest.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .unwrap();
        let handle = actor.start();
        let (ack, waiter) = Exact::handle();
        let _ = mailbox.to_marshal_reporter().report(Update::Block(
            make_block(EPOCH_LENGTH.get() - 1, Some(&earlier.outcome)).into(),
            ack,
        ));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marshal.block_reads(), vec![boundary_height]);
        handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), handle)
                .await
                .unwrap()
                .is_err()
        );
        let state = super::actor::State::init(context.child("restart_state"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity().unwrap().from_epoch, 3);
        assert_eq!(
            state.identity().unwrap().identity,
            *latest.outcome.network_identity()
        );
    });
}

#[test_traced]
fn startup_does_not_observe_a_boundary_only_read_from_execution() {
    deterministic::Runner::default().start(|mut context| async move {
        let old = dkg_fixture(&mut context, Epoch::zero());
        let next = dkg_fixture(&mut context, Epoch::new(1));
        let boundary = FixedEpocher::new(EPOCH_LENGTH).last(Epoch::zero()).unwrap();
        let block = make_block(boundary.get(), Some(&next.outcome));
        let provider = StubExecutionProvider::default();
        provider.set_finalized(boundary.get());
        provider.add_header(&block);
        let configured = NetworkIdentity {
            from_epoch: 0,
            identity: *old.outcome.network_identity(),
        };
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::zero(), old.schemes[0].clone());
        let (actor, _) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: configured.clone(),
                last_finalized_height: boundary,
                finalized_tip: Some((
                    boundary,
                    make_finalization(&block, Epoch::zero(), &old.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .unwrap();
        drop(actor);
        let record = super::actor::State::init(context.child("restart_record"), "test")
            .await
            .unwrap();
        assert_eq!(record.identity(), None);
    });
}

/// A missing scheme may mean the network identity changed. Honest peers can send
/// such certificates. Penalizing them could disconnect the node while gossip is
/// its only way to catch up.
#[test_traced]
fn unverifiable_gossiped_certificate_is_not_blamed_on_the_sender() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let rotated = dkg_fixture(&mut context, Epoch::new(1));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);
        let marshal = StubMarshal::default();
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let expected_boundary = strategy
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        // This certificate uses a key we do not have for an epoch with no scheme.
        let block = make_block(EPOCH_LENGTH.get() + 1, None);
        let finalization = make_finalization(&block, Epoch::new(1), &rotated.schemes);

        let result = mailbox
            .process_certificate(finalization)
            .await
            .expect("driver should answer");
        assert_eq!(
            result,
            Err(CertificateError::NeedsScheme {
                epoch: Epoch::new(1)
            })
        );
        assert_eq!(marshal.report_count(), 0);
        assert_eq!(marshal.hints(), vec![expected_boundary]);

        let probe = make_block(1, None);
        let valid = make_finalization(&probe, Epoch::zero(), &fixture.schemes);
        let result = mailbox
            .process_certificate(valid)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
    });
}

/// Catch-up walks authenticated boundaries one at a time until the scheme for
/// the quarantined certificate's epoch has been installed.
#[test_traced]
fn missing_scheme_catches_up_through_each_boundary() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let epoch_one = dkg_fixture(&mut context, Epoch::new(1));
        let epoch_two = dkg_fixture(&mut context, Epoch::new(2));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();
        let schemes = SchemeProvider::new();
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let boundary_zero = strategy
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");
        let boundary_one = strategy
            .last(Epoch::new(1))
            .expect("epoch one has a boundary");

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");
        actor.start();

        let block = make_block(EPOCH_LENGTH.get() * 2 + 1, None);
        let certificate = make_finalization(&block, Epoch::new(2), &epoch_two.schemes);
        let result = mailbox
            .process_certificate(certificate)
            .await
            .expect("driver should answer");
        assert_eq!(
            result,
            Err(CertificateError::NeedsScheme {
                epoch: Epoch::new(2),
            })
        );
        assert_eq!(marshal.hints(), vec![boundary_zero]);

        let mut reporter = mailbox.to_marshal_reporter();
        let (ack, processed) = Exact::handle();
        assert!(
            reporter
                .report(Update::Block(
                    make_block(boundary_zero.get(), Some(&epoch_one.outcome)).into(),
                    ack,
                ))
                .accepted()
        );
        processed
            .await
            .expect("the first boundary should be acknowledged");
        assert_eq!(marshal.hints(), vec![boundary_zero, boundary_one]);

        let (ack, processed) = Exact::handle();
        assert!(
            reporter
                .report(Update::Block(
                    make_block(boundary_one.get(), Some(&epoch_two.outcome)).into(),
                    ack,
                ))
                .accepted()
        );
        processed
            .await
            .expect("the target boundary should be acknowledged");

        assert_eq!(marshal.hints(), vec![boundary_zero, boundary_one]);
        assert!(schemes.scoped(Epoch::new(2)).is_some());
    });
}

/// An upstream finalization that fails an installed scheme is dropped. It must
/// not hint for another scheme or update marshal or execution.
#[test_traced]
fn upstream_finalization_failing_registered_scheme_is_dropped_without_hint() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let wrong_fixture = dkg_fixture(&mut context, Epoch::zero());
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();
        let strategy = FixedEpocher::new(EPOCH_LENGTH);

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        // Startup installed the epoch-zero scheme, so the driver does not use
        // the network identity fallback.
        let block = make_block(1, None);
        let finalization = make_finalization(&block, Epoch::zero(), &wrong_fixture.schemes);
        let certified = make_certified_block(block, &finalization);
        let _ = mailbox.to_event_reporter().report(Event::Finalized {
            block: certified,
            seen: 0,
        });

        // This update is queued after the invalid event, so its acknowledgement
        // proves that the event was handled.
        let (ack, processed) = Exact::handle();
        let _ = mailbox
            .to_marshal_reporter()
            .report(Update::Block(make_block(2, None).into(), ack));
        processed
            .await
            .expect("the marker update should be acknowledged");

        assert!(marshal.hints().is_empty());
        assert!(marshal.certified().is_empty());
        assert_eq!(marshal.report_count(), 0);
    });
}

/// Failure against the built-in network identity may mean the identity changed.
/// The driver requests the local epoch boundary so gap repair can fetch the
/// block that contains the next scheme.
#[test_traced]
fn finalization_failing_the_identity_fallback_hints_current_epoch_boundary() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let wrong_fixture = dkg_fixture(&mut context, Epoch::new(1));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();

        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let expected_boundary = strategy
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        // Epoch one has no installed scheme, so verification uses the network
        // identity. A different key models an identity change.
        let block = make_block(EPOCH_LENGTH.get(), None);
        let finalization = make_finalization(&block, Epoch::new(1), &wrong_fixture.schemes);
        let certified = make_certified_block(block, &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };

        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event).accepted());
        wait_until(&context, || !marshal.hints().is_empty()).await;

        assert_eq!(marshal.hints(), vec![expected_boundary]);
        assert!(marshal.certified().is_empty());
        assert_eq!(marshal.report_count(), 0);
    });
}

/// After a boundary rotates the network identity, epochs without a registered
/// scheme must fall back to the rotated identity, not the one it replaced.
#[test_traced]
fn rotation_boundary_retires_the_previous_identity_fallback() {
    deterministic::Runner::default().start(|mut context| async move {
        let rig = start_rig(&mut context).await;
        let rotated = dkg_fixture(&mut context, Epoch::new(1));
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let boundary = strategy.last(Epoch::zero()).unwrap();

        let (ack, waiter) = Exact::handle();
        let _ = rig.mailbox.to_marshal_reporter().report(Update::Block(
            make_block(boundary.get(), Some(&rotated.outcome)).into(),
            ack,
        ));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .expect("boundary acknowledgement deadline")
            .expect("rotation boundary should be acknowledged");
        assert!(
            rig.schemes.scoped(Epoch::new(2)).is_none(),
            "epoch two must fall back to the network identity",
        );

        // Epoch two is signed with the retired identity's shares: it must be
        // dropped and the driver must ask for epoch one's boundary instead.
        let block = make_block(EPOCH_LENGTH.get() * 2, None);
        let forged = make_finalization(&block, Epoch::new(2), &rig.fixture.schemes);
        let mut reporter = rig.mailbox.to_event_reporter();
        assert!(
            reporter
                .report(Event::Finalized {
                    block: make_certified_block(block.clone(), &forged),
                    seen: 0,
                })
                .accepted()
        );
        wait_until(&context, || !rig.marshal.hints().is_empty()).await;
        assert_eq!(
            rig.marshal.hints(),
            vec![strategy.last(Epoch::new(1)).unwrap()]
        );
        assert!(rig.marshal.certified().is_empty());

        // Deliver epoch one's boundary to install epoch two's rotated ML-DSA-65 scheme.
        let mut rotated_epoch_two = rotated.outcome.clone();
        rotated_epoch_two.epoch = 2;
        let (ack, waiter) = Exact::handle();
        let _ = rig.mailbox.to_marshal_reporter().report(Update::Block(
            make_block(
                strategy.last(Epoch::new(1)).unwrap().get(),
                Some(&rotated_epoch_two),
            )
            .into(),
            ack,
        ));
        context
            .timeout(Duration::from_secs(1), waiter)
            .await
            .expect("epoch one boundary acknowledgement deadline")
            .expect("epoch one boundary should be acknowledged");

        // The same block signed with the rotated identity verifies.
        let finalization = make_finalization(&block, Epoch::new(2), &rotated.schemes);
        assert!(
            reporter
                .report(Event::Finalized {
                    block: make_certified_block(block.clone(), &finalization),
                    seen: 0,
                })
                .accepted()
        );
        wait_until(&context, || rig.marshal.certified().len() == 1).await;
        assert_eq!(rig.marshal.certified()[0].1, block);
    });
}

#[test_traced]
fn mismatched_finalization_digest_is_dropped_without_stopping_driver() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();

        provider.add_header(&startup_block);
        let marshal = StubMarshal::default();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let signed_block = make_block(1, None);
        let delivered_block = make_block(2, None);
        let finalization = make_finalization(&signed_block, Epoch::zero(), &fixture.schemes);
        let certified = make_certified_block(delivered_block, &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };

        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event).accepted());
        context.sleep(Duration::from_millis(1)).await;

        assert!(marshal.certified().is_empty());
        assert_eq!(marshal.report_count(), 0);
        assert!(marshal.hints().is_empty());

        let block = make_block(3, None);
        let finalization = make_finalization(&block, Epoch::zero(), &fixture.schemes);
        let certified = make_certified_block(block.clone(), &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };

        assert!(reporter.report(event).accepted());
        wait_until(&context, || marshal.certified().len() == 1).await;

        assert_eq!(marshal.certified()[0].1, block);
        assert_eq!(marshal.report_count(), 1);
    });
}

#[test_traced]
fn scheme_before_network_identity_epoch_is_required() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let missing_fixture = dkg_fixture(&mut context, Epoch::new(1));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();

        let schemes = SchemeProvider::new();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: missing_fixture.outcome.epoch + 1,
                    identity: *missing_fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        assert!(schemes.scoped(missing_fixture.outcome.epoch()).is_none());
        actor.start();

        let block = make_block(EPOCH_LENGTH.get() + 1, None);
        let finalization = make_finalization(
            &block,
            missing_fixture.outcome.epoch(),
            &missing_fixture.schemes,
        );

        let certified = make_certified_block(block, &finalization);
        let event = Event::Finalized {
            block: certified,
            seen: 0,
        };

        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event).accepted());
        context.sleep(Duration::from_millis(1)).await;

        assert!(marshal.certified().is_empty());
        assert_eq!(marshal.report_count(), 0);
        assert!(marshal.hints().is_empty());
    });
}

#[test_traced]
fn gossiped_certificate_without_a_usable_identity_needs_scheme() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let missing_fixture = dkg_fixture(&mut context, Epoch::new(1));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: missing_fixture.outcome.epoch + 1,
                    identity: *missing_fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let block = make_block(EPOCH_LENGTH.get() + 1, None);
        let certificate = make_finalization(
            &block,
            missing_fixture.outcome.epoch(),
            &missing_fixture.schemes,
        );
        let result = mailbox
            .process_certificate(certificate)
            .await
            .expect("driver should answer");

        assert_eq!(
            result,
            Err(CertificateError::NeedsScheme {
                epoch: missing_fixture.outcome.epoch(),
            })
        );
        assert_eq!(marshal.report_count(), 0);
        assert!(marshal.hints().is_empty());

        let probe = make_block(1, None);
        let valid = make_finalization(&probe, Epoch::zero(), &fixture.schemes);
        let result = mailbox
            .process_certificate(valid)
            .await
            .expect("driver should answer");
        assert_eq!(result, Ok(()));
    });
}

#[test_traced]
fn boundary_update_registers_scheme_before_acknowledging() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let next_fixture = dkg_fixture(&mut context, Epoch::new(1));
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let schemes = SchemeProvider::new();
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let boundary = strategy
            .last(Epoch::zero())
            .expect("epoch zero has a boundary");

        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let block = make_block(boundary.get(), Some(&next_fixture.outcome));
        let (ack, waiter) = Exact::handle();
        let mut reporter = mailbox.to_marshal_reporter();

        assert!(reporter.report(Update::Block(block.into(), ack)).accepted());
        waiter
            .await
            .expect("boundary update should be acknowledged");

        assert!(schemes.scoped(Epoch::new(1)).is_some());
    });
}

#[test_traced]
fn non_boundary_update_is_acknowledged_without_registering_a_scheme() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);
        let schemes = SchemeProvider::new();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let block = make_block(1, None);
        let (ack, waiter) = Exact::handle();
        let mut reporter = mailbox.to_marshal_reporter();
        assert!(reporter.report(Update::Block(block.into(), ack)).accepted());
        waiter.await.expect("block should be acknowledged");

        assert!(schemes.scoped(Epoch::new(1)).is_none());
    });
}

#[test_traced]
fn startup_installs_missing_consensus_epoch_scheme_from_marshal() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let mut recovered_outcome = fixture.outcome.clone();
        recovered_outcome.epoch = 3;
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);

        let marshal = StubMarshal::default();

        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let last_finalized_height = Height::new(EPOCH_LENGTH.get() * 3);
        let current_epoch = strategy
            .containing(last_finalized_height)
            .expect("height belongs to an epoch")
            .epoch();

        let previous_epoch = current_epoch.previous().expect("epoch has a predecessor");
        let boundary = strategy
            .last(previous_epoch)
            .expect("previous epoch has a boundary");

        marshal.add_block(make_block(boundary.get(), Some(&recovered_outcome)));

        let schemes = SchemeProvider::new();
        schemes.register(current_epoch, fixture.schemes[0].clone());
        let (actor, _mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height,
                finalized_tip: Some((
                    last_finalized_height,
                    make_finalization(
                        &make_block(last_finalized_height.get(), None),
                        current_epoch,
                        &fixture.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .expect("driver should initialize");

        let handle = actor.start();
        wait_until(&context, || marshal.block_reads() == vec![boundary]).await;

        assert_eq!(marshal.block_reads(), vec![boundary]);
        assert!(schemes.scoped(recovered_outcome.epoch()).is_some());
        handle.abort();
        assert!(
            context
                .timeout(Duration::from_secs(1), handle)
                .await
                .unwrap()
                .is_err()
        );
        let state = super::actor::State::init(context.child("restart_state"), "test")
            .await
            .unwrap();
        assert_eq!(state.identity(), None);
    });
}

#[test_traced]
fn startup_seeds_from_the_execution_finalized_boundary_without_reading_marshal() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let fixture = dkg_fixture(&mut context, Epoch::new(1));
        let execution_boundary = strategy.last(Epoch::zero()).unwrap();
        // The floor sits in epoch 3, but the execution layer lags at epoch 0's boundary.
        let floor = Height::new(3 * EPOCH_LENGTH.get() + 1);
        let provider = StubExecutionProvider::default();
        provider.set_finalized(execution_boundary.get());
        provider.add_header(&make_block(
            execution_boundary.get(),
            Some(&fixture.outcome),
        ));
        let marshal = StubMarshal::default();
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(3), fixture.schemes[0].clone());
        let result = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: floor,
                finalized_tip: Some((
                    floor,
                    make_finalization(
                        &make_block(floor.get(), None),
                        Epoch::new(3),
                        &fixture.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy.clone(),
            },
        )
        .await;

        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(provider.header_reads(), vec![execution_boundary.get()]);
        assert!(marshal.block_reads().is_empty());
        assert!(schemes.scoped(Epoch::new(1)).is_some());
    });
}

#[test_traced]
fn non_finalized_events_are_ignored() {
    deterministic::Runner::default().start(|mut context| async move {
        let fixture = dkg_fixture(&mut context, Epoch::zero());
        let startup_block = make_block(0, Some(&fixture.outcome));
        let provider = StubExecutionProvider::default();
        provider.add_header(&startup_block);
        let marshal = StubMarshal::default();
        let (actor, mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            },
        )
        .await
        .expect("driver should initialize");

        actor.start();

        let event = Event::Nullified {
            epoch: 0,
            view: 1,
            seen: 0,
        };
        let mut reporter = mailbox.to_event_reporter();
        assert!(reporter.report(event).accepted());

        context.sleep(Duration::from_millis(1)).await;

        assert!(marshal.certified().is_empty());
        assert_eq!(marshal.report_count(), 0);
        assert!(marshal.hints().is_empty());
    });
}

#[test_traced]
fn startup_bounds_the_execution_boundary_by_the_tip_epoch() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let tip_epoch_last = strategy.last(Epoch::new(1)).unwrap();
        let tip_height = Height::new(EPOCH_LENGTH.get() + 1);
        let current = dkg_fixture(&mut context, Epoch::new(1));
        let next = dkg_fixture(&mut context, Epoch::new(2));
        let provider = StubExecutionProvider::default();
        // The execution layer is finalized two epochs past the tip's epoch.
        provider.set_finalized(3 * EPOCH_LENGTH.get() + 1);
        provider.add_header(&make_block(tip_epoch_last.get(), Some(&next.outcome)));
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(1), current.schemes[0].clone());
        let result = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *current.outcome.network_identity(),
                },
                last_finalized_height: tip_height,
                finalized_tip: Some((
                    tip_height,
                    make_finalization(
                        &make_block(tip_height.get(), None),
                        Epoch::new(1),
                        &current.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: strategy,
            },
        )
        .await;

        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(provider.header_reads(), vec![tip_epoch_last.get()]);
    });
}

#[test_traced]
fn startup_rejects_a_boundary_outcome_for_another_epoch() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let tip_epoch_last = strategy.last(Epoch::new(1)).unwrap();
        let tip_height = Height::new(EPOCH_LENGTH.get() + 1);
        let current = dkg_fixture(&mut context, Epoch::new(1));
        let future = dkg_fixture(&mut context, Epoch::new(5));
        let provider = StubExecutionProvider::default();
        provider.set_finalized(tip_epoch_last.get());
        provider.add_header(&make_block(tip_epoch_last.get(), Some(&future.outcome)));
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(1), current.schemes[0].clone());
        let error = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes,
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *current.outcome.network_identity(),
                },
                last_finalized_height: tip_height,
                finalized_tip: Some((
                    tip_height,
                    make_finalization(
                        &make_block(tip_height.get(), None),
                        Epoch::new(1),
                        &current.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: strategy,
            },
        )
        .await
        .err()
        .expect("an outcome for another epoch must fail startup");
        assert!(
            format!("{error:#}").contains("contains an outcome for epoch `5`, expected epoch `2`"),
            "{error:#}"
        );
    });
}

#[test_traced]
fn startup_rejects_a_marshal_boundary_for_another_epoch() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let trusted = dkg_fixture(&mut context, Epoch::new(5));
        let genesis = dkg_fixture(&mut context, Epoch::zero());
        let skipped = dkg_fixture(&mut context, Epoch::new(7));
        // The tip claims its height's epoch 3, below the trusted identity's epoch,
        // so startup does not verify it. The execution layer lags at genesis.
        let tip_height = Height::new(3 * EPOCH_LENGTH.get() + 1);
        let consensus_boundary = strategy.last(Epoch::new(2)).unwrap();
        let provider = StubExecutionProvider::default();
        provider.set_finalized(1);
        provider.add_header(&make_block(0, Some(&genesis.outcome)));
        let marshal = StubMarshal::default();
        // The boundary ending epoch 2 claims to start epoch 7.
        marshal.add_block(make_block(consensus_boundary.get(), Some(&skipped.outcome)));
        let schemes = SchemeProvider::new();
        let (actor, _mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 5,
                    identity: *trusted.outcome.network_identity(),
                },
                last_finalized_height: tip_height,
                finalized_tip: Some((
                    tip_height,
                    make_finalization(
                        &make_block(tip_height.get(), None),
                        Epoch::new(3),
                        &genesis.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal,
                epoch_strategy: strategy,
            },
        )
        .await
        .unwrap();

        actor.start().await.unwrap();
        assert!(schemes.scoped(Epoch::new(7)).is_none());
    });
}

#[test_traced]
fn startup_rejects_a_floor_past_the_epoch_after_the_tip_behind_a_lagging_execution_layer() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let trusted = dkg_fixture(&mut context, Epoch::new(5));
        let attacker = dkg_fixture(&mut context, Epoch::new(1));
        // The floor and tip sit in epoch 7 by height, past the trusted identity's
        // epoch 5, while the tip claims epoch 0 to skip verification and the
        // execution layer reports only the genesis epoch as finalized.
        let tip_height = Height::new(7 * EPOCH_LENGTH.get() + 1);
        let provider = StubExecutionProvider::default();
        provider.set_finalized(1);
        provider.add_header(&make_block(0, Some(&attacker.outcome)));
        let error = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider.clone(),
                scheme_provider: SchemeProvider::new(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 5,
                    identity: *trusted.outcome.network_identity(),
                },
                last_finalized_height: tip_height,
                finalized_tip: Some((
                    tip_height,
                    make_finalization(
                        &make_block(tip_height.get(), None),
                        Epoch::zero(),
                        &attacker.schemes,
                    ),
                )),
                partition_prefix: "test".into(),
                marshal: StubMarshal::default(),
                epoch_strategy: strategy,
            },
        )
        .await
        .err()
        .expect("a floor past the tip's next epoch must fail startup");
        assert!(
            format!("{error:#}").contains("past the epoch after the finalized tip's epoch `0`"),
            "{error:#}"
        );
        assert!(provider.header_reads().is_empty());
    });
}

/// A processed floor exactly at an epoch's last block carries the next epoch's
/// scheme. Startup must restore it even when execution lags one epoch behind.
#[test_traced]
fn startup_restores_the_scheme_carried_by_an_exact_boundary_floor() {
    deterministic::Runner::default().start(|mut context| async move {
        let strategy = FixedEpocher::new(EPOCH_LENGTH);
        let first = dkg_fixture(&mut context, Epoch::new(1));
        let second = dkg_fixture(&mut context, Epoch::new(2));
        let execution_boundary = strategy.last(Epoch::zero()).unwrap();
        let floor = strategy.last(Epoch::new(1)).unwrap();
        let floor_block = make_block(floor.get(), Some(&second.outcome));

        let provider = StubExecutionProvider::default();
        provider.set_finalized(execution_boundary.get());
        provider.add_header(&make_block(execution_boundary.get(), Some(&first.outcome)));
        let marshal = StubMarshal::default();
        marshal.add_block(floor_block.clone());
        let schemes = SchemeProvider::new();
        schemes.register(Epoch::new(1), first.schemes[0].clone());
        let (actor, _mailbox) = try_init(
            context.child("driver"),
            Config {
                execution_provider: provider,
                scheme_provider: schemes.clone(),
                pq_key_provider: crate::validators::PqKeyProvider::deterministic(),
                network_identity: NetworkIdentity {
                    from_epoch: 1,
                    identity: *first.outcome.network_identity(),
                },
                last_finalized_height: floor,
                finalized_tip: Some((
                    floor,
                    make_finalization(&floor_block, Epoch::new(1), &first.schemes),
                )),
                partition_prefix: "test".into(),
                marshal: marshal.clone(),
                epoch_strategy: strategy,
            },
        )
        .await
        .unwrap();
        let _handle = actor.start();

        wait_until(&context, || schemes.scoped(Epoch::new(2)).is_some()).await;
        assert!(schemes.scoped(Epoch::new(1)).is_some());
        assert!(schemes.scoped(Epoch::new(2)).is_some());
        assert_eq!(marshal.block_reads(), vec![floor]);
    });
}
