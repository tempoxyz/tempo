//! Simplex consensus finalizing with the SLH-DSA scheme over a simulated network.

use std::{
    collections::HashMap,
    num::{NonZeroU16, NonZeroUsize},
    sync::Arc,
    time::{Duration, Instant},
};

use commonware_consensus::{
    Monitor as _,
    simplex::{
        self,
        config::{Floor, ForwardPolicy, SkipBudget, SkipPolicy},
        elector::RoundRobin,
        max_payload_size, mocks,
    },
    types::{Epoch, View, ViewDelta},
};
use commonware_cryptography::{Sha256, Signer as _, sha256::Digest};
use commonware_p2p::{
    max_message_size,
    simulated::{Config, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZUsize, TryCollect as _, ordered::BiMap, probability,
};
use futures::future::join_all;
use tempo_pq_consensus::{ParameterSet, Scheme, Sha2_128f, Sha2_128s, slh_dsa};
use test_case::test_case;

const NAMESPACE: &[u8] = b"tempo-pq-consensus-e2e";
const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
const QUOTA: Quota = Quota::per_second(NZU32!(1_024));
const LINK_LATENCY: Duration = Duration::from_millis(50);

/// Validators identify each other on the network by their SLH-DSA keys too.
type PqScheme<PS> = Scheme<slh_dsa::PublicKey<PS>, PS>;

/// Runs `n` validators until each has finalized `views` views, then checks
/// they agree and nobody misbehaved.
fn finalizes<PS: ParameterSet>(n: u64, views: u64) {
    let target = View::new(views);
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let keys: Vec<_> = (0..n).map(slh_dsa::PrivateKey::<PS>::from_seed).collect();
        let participants: BiMap<_, _> = keys
            .iter()
            .map(|key| (key.public_key(), key.public_key()))
            .try_collect()
            .unwrap();
        let identities: Vec<_> = participants.iter().cloned().collect();
        let n_participants = u32::try_from(n).unwrap();

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            Config {
                max_size: max_message_size([max_payload_size::<PqScheme<PS>, Digest>(
                    n_participants,
                )]),
                max_peers_per_set: NZUsize!(identities.len()),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            identities.clone(),
        )
        .await;
        network.start();

        for sender in &identities {
            for receiver in &identities {
                if sender != receiver {
                    oracle
                        .add_link(
                            sender.clone(),
                            receiver.clone(),
                            Link {
                                latency: LINK_LATENCY,
                                jitter: Duration::from_millis(1),
                                success_rate: probability!(1.0),
                            },
                        )
                        .await
                        .unwrap();
                }
            }
        }

        let relay = Arc::new(mocks::relay::Relay::<Digest, _>::new());
        let elector = RoundRobin::<Sha256>::default();
        let mut reporters = Vec::new();
        for key in keys {
            let identity = key.public_key();
            let scheme = PqScheme::<PS>::signer(NAMESPACE, participants.clone(), key).unwrap();
            let context = context
                .child("validator")
                .with_attribute("public_key", &identity);
            let control = oracle.control(identity.clone());
            let votes = control.register(0, QUOTA).await.unwrap();
            let certificates = control.register(1, QUOTA).await.unwrap();
            let resolver = control.register(2, QUOTA).await.unwrap();

            let reporter = mocks::reporter::Reporter::new(
                context.child("reporter"),
                mocks::reporter::Config {
                    participants: participants.keys().clone(),
                    scheme: scheme.clone(),
                    elector: elector.clone(),
                },
            );
            reporters.push(reporter.clone());
            let (actor, application) = mocks::application::Application::new(
                context.child("application"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: identity.clone(),
                    propose_latency: (10.0, 5.0),
                    verify_latency: (10.0, 5.0),
                    certify_latency: (10.0, 5.0),
                    should_certify: mocks::application::Certifier::Always,
                },
            );
            actor.start();
            simplex::Engine::new(
                context.child("engine"),
                simplex::Config {
                    scheme,
                    elector: elector.clone(),
                    blocker: control,
                    automaton: application.clone(),
                    relay: application,
                    reporter,
                    strategy: Sequential,
                    partition: identity.to_string(),
                    mailbox_size: NZUsize!(1024),
                    epoch: Epoch::new(1),
                    floor: Floor::Genesis(mocks::application::genesis::<Sha256>(Epoch::new(1))),
                    leader_timeout: Duration::from_secs(2),
                    certification_timeout: Duration::from_secs(3),
                    timeout_retry: Duration::from_secs(10),
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    view_retention: ViewDelta::new(10),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(12),
                        budget: SkipBudget::Participants,
                    },
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            )
            .start(votes, certificates, resolver);
        }

        let started = (context.current(), Instant::now());
        let mut finalizers = Vec::new();
        for reporter in &mut reporters {
            let (mut latest, mut monitor) = reporter.subscribe().await;
            finalizers.push(context.child("finalizer").spawn(move |_| async move {
                while latest < target {
                    latest = monitor.recv().await.expect("reporter stopped");
                }
            }));
        }
        join_all(finalizers).await;
        let simulated = context.current().duration_since(started.0).unwrap();
        let wall = started.1.elapsed();

        // Every view got a certificate, the last one a finalization, and
        // validators agree on every finalized payload. Finalizing a view
        // finalizes its ancestors, so an early view can lack a certificate of
        // its own.
        let mut finalized = HashMap::new();
        for reporter in &reporters {
            reporter.assert_no_faults();
            reporter.assert_no_invalid();
            let certified = reporter.certified.lock();
            for view in View::range(View::new(1), target) {
                assert!(certified.contains(&view), "no certificate for view {view}");
            }
            let finalizations = reporter.finalizations.lock();
            assert!(finalizations.contains_key(&target));
            for (view, (finalization, _)) in finalizations.iter() {
                let payload = finalization.proposal.payload;
                assert_eq!(*finalized.entry(*view).or_insert(payload), payload);
            }
        }
        assert!(oracle.blocked().await.unwrap().is_empty());

        eprintln!(
            "{} n={n}: {views} views ({} with their own finalization) in {simulated:?} simulated ({:?}/view, link \
             latency {LINK_LATENCY:?}), {wall:?} wall ({:?}/view, all validators on one thread)",
            PS::NAME,
            finalized.len(),
            simulated / u32::try_from(views).unwrap(),
            wall / u32::try_from(views).unwrap(),
        );
    });
}

#[test_case(4, 20)]
#[test_case(7, 10)]
fn finalizes_with_128f(n: u64, views: u64) {
    finalizes::<Sha2_128f>(n, views);
}

#[test]
fn finalizes_with_128s() {
    finalizes::<Sha2_128s>(4, 5);
}
