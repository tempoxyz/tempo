//! Commonware's simplex network tests (`all_online`, `slow_and_lossy_links` and `determinism`
//! in `consensus/src/simplex/mod.rs` of commonware v2026.11.0), run with the hybrid scheme and
//! its leader elector.

use super::fixture_with_unregistered;
use crate::scheme::{Elector, Scheme};
use commonware_consensus::{
    Monitor as _,
    simplex::{
        Engine, ForwardPolicy, SkipBudget, SkipPolicy, config,
        elector::{Random, RandomVersion},
        max_payload_size, mocks,
    },
    types::{Epoch, View, ViewDelta},
};
use commonware_cryptography::{
    Sha256, certificate::mocks::Fixture, ed25519::PublicKey, sha256::Digest as Sha256Digest,
};
use commonware_p2p::{
    max_message_size,
    simulated::{Config, Link, Network, Oracle, Receiver, Sender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Quota, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    Faults as _, N3f1, NZDuration, NZU16, NZU32, NZUsize, Participant, probability,
};
use futures::future::join_all;
use std::{
    collections::{BTreeSet, HashMap},
    num::{NonZeroU16, NonZeroUsize},
    sync::Arc,
    time::{Duration, Instant},
};

const NAMESPACE: &[u8] = b"consensus";
const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));
const VIEW_RETENTION: ViewDelta = ViewDelta::new(10);

type TestChannel = (
    Sender<PublicKey, deterministic::Context>,
    Receiver<PublicKey>,
);
type Registration = (TestChannel, TestChannel, TestChannel);
type Reporter = mocks::reporter::Reporter<deterministic::Context, Scheme, Elector, Sha256Digest>;

/// Network and timing parameters of one simulated run.
struct Run {
    /// Committee size.
    n: u32,
    /// Seed of the deterministic runtime.
    seed: u64,
    /// The link between every pair of validators.
    link: Link,
    /// Every validator must finalize this view.
    required: View,
    leader_timeout: Duration,
    certification_timeout: Duration,
    skip_timeout: Duration,
    /// A participant whose Falcon key the committee did not register. It runs with a key map
    /// that registers its own key, so it signs votes every other validator rejects.
    unregistered: Option<Participant>,
}

impl Run {
    /// Upstream `all_online`: perfect links with 200ms latency, 100 finalized views.
    fn all_online(n: u32, seed: u64) -> Self {
        Self {
            n,
            seed,
            link: Link {
                latency: Duration::from_millis(200),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            },
            required: View::new(100),
            leader_timeout: Duration::from_secs(2),
            certification_timeout: Duration::from_secs(3),
            skip_timeout: Duration::from_secs(12),
            unregistered: None,
        }
    }

    /// Like [`Self::all_online`], with `unregistered` left out of the committee's Falcon keys.
    fn without_falcon_key(n: u32, seed: u64, unregistered: Participant) -> Self {
        Self {
            unregistered: Some(unregistered),
            ..Self::all_online(n, seed)
        }
    }

    /// Upstream `slow_and_lossy_links`: half of all messages dropped, 200±150ms latency, but 10
    /// finalized views instead of 50.
    ///
    /// Workspace builds enable commonware-runtime's `external` feature (other crates need it),
    /// which makes the deterministic runtime sleep on the wall clock for every tick it advances
    /// instead of skipping idle time. A run then takes about as long as the time it simulates,
    /// roughly 7.5s per finalized view on these links, so 50 views would exceed the test timeout.
    fn slow_and_lossy(seed: u64) -> Self {
        Self {
            n: 5,
            seed,
            link: Link {
                latency: Duration::from_millis(200),
                jitter: Duration::from_millis(150),
                success_rate: probability!(0.5),
            },
            required: View::new(10),
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            skip_timeout: Duration::from_secs(11),
            unregistered: None,
        }
    }

    /// Runs the network until every validator with a registered Falcon key finalized
    /// `required`, checks their reporters with `check`, and returns the runtime's audit state.
    ///
    /// Every validator must block the unregistered one for its votes, and nobody else.
    fn execute(self, check: impl Fn(&Reporter, View, usize) + Send + 'static) -> String {
        let cfg = deterministic::Config::new()
            .with_seed(self.seed)
            .with_timeout(Some(Duration::from_secs(5_000)));
        deterministic::Runner::new(cfg).start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = fixture_with_unregistered(
                &mut context,
                NAMESPACE,
                self.n,
                self.unregistered.as_slice(),
            );
            let unregistered = self
                .unregistered
                .map(|index| participants[usize::from(index)].clone());
            let mut oracle = start_network(&context, &participants).await;
            let mut registrations = HashMap::new();
            for validator in &participants {
                registrations.insert(
                    validator.clone(),
                    register_validator(&mut oracle, validator.clone()).await,
                );
            }
            for v1 in &participants {
                for v2 in participants.iter().filter(|v2| *v2 != v1) {
                    oracle
                        .add_link(v1.clone(), v2.clone(), self.link.clone())
                        .await
                        .unwrap();
                }
            }

            let elector = Elector(Random::new(RandomVersion::V1));
            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, _>::new());
            let mut reporters = Vec::new();
            for (validator, scheme) in participants.iter().zip(&schemes) {
                let context = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                let reporter = Reporter::new(
                    context.child("reporter"),
                    mocks::reporter::Config {
                        participants: participants.clone().try_into().unwrap(),
                        scheme: scheme.clone(),
                        elector: elector.clone(),
                    },
                );
                if unregistered.as_ref() != Some(validator) {
                    reporters.push(reporter.clone());
                }
                let (actor, application) = mocks::application::Application::new(
                    context.child("application"),
                    mocks::application::Config::<Sha256, _> {
                        relay: relay.clone(),
                        me: validator.clone(),
                        propose_latency: (10.0, 5.0),
                        verify_latency: (10.0, 5.0),
                        certify_latency: (10.0, 5.0),
                        should_certify: mocks::application::Certifier::Always,
                    },
                );
                actor.start();
                let engine = Engine::new(
                    context.child("engine"),
                    config::Config {
                        scheme: scheme.clone(),
                        elector: elector.clone(),
                        blocker: oracle.control(validator.clone()),
                        automaton: application.clone(),
                        relay: application,
                        reporter,
                        strategy: Sequential,
                        partition: validator.to_string(),
                        mailbox_size: NZUsize!(1024),
                        epoch: Epoch::new(333),
                        floor: config::Floor::Genesis(mocks::application::genesis::<Sha256>(
                            Epoch::new(333),
                        )),
                        leader_timeout: self.leader_timeout,
                        certification_timeout: self.certification_timeout,
                        timeout_retry: Duration::from_secs(10),
                        fetch_timeout: NZDuration!(Duration::from_secs(1)),
                        fetch_retry_delay: Duration::from_millis(100),
                        view_retention: VIEW_RETENTION,
                        skip: SkipPolicy::Enabled {
                            timeout: self.skip_timeout,
                            budget: SkipBudget::Participants,
                        },
                        replay_buffer: NZUsize!(1024 * 1024),
                        write_buffer: NZUsize!(1024 * 1024),
                        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                        forward: ForwardPolicy::Disabled,
                        track_historical_votes: false,
                    },
                );
                let (pending, recovered, resolver) = registrations
                    .remove(validator)
                    .expect("validator should be registered");
                engine.start(pending, recovered, resolver);
            }

            let mut finalizers = Vec::new();
            for reporter in &mut reporters {
                let (mut latest, mut monitor) = reporter.subscribe().await;
                let required = self.required;
                finalizers.push(context.child("finalizer").spawn(move |_| async move {
                    while latest < required {
                        latest = monitor.recv().await.expect("event missing");
                    }
                }));
            }
            join_all(finalizers).await;

            let quorum = N3f1::quorum(self.n) as usize;
            for reporter in &reporters {
                reporter.assert_no_faults();
                if unregistered.is_some() {
                    // The engine reports votes before it verifies them: each validator reports the
                    // unregistered validator's one vote that got it blocked, and nothing else
                    // invalid.
                    assert_eq!(*reporter.invalid_votes.lock(), 1);
                    assert_eq!(*reporter.invalid_certificates.lock(), 0);
                } else {
                    reporter.assert_no_invalid();
                }
                check(reporter, self.required, quorum);
            }
            let blocked: BTreeSet<_> = oracle.blocked().await.unwrap().into_iter().collect();
            let expected: BTreeSet<_> = unregistered
                .iter()
                .flat_map(|unregistered| {
                    participants
                        .iter()
                        .filter(move |validator| *validator != unregistered)
                        .map(move |validator| (validator.clone(), unregistered.clone()))
                })
                .collect();
            assert_eq!(blocked, expected);

            context.auditor().state()
        })
    }
}

/// Starts a simulated network whose message limit is the hybrid scheme's payload bound for
/// `participants`, so a larger payload fails the run.
async fn start_network(
    context: &deterministic::Context,
    participants: &[PublicKey],
) -> Oracle<PublicKey, deterministic::Context> {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        Config {
            max_size: max_message_size([max_payload_size::<Scheme, Sha256Digest>(
                u32::try_from(participants.len()).unwrap(),
            )]),
            max_peers_per_set: NZUsize!(participants.len() + 1),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        participants.to_vec(),
    )
    .await;
    network.start();
    oracle
}

async fn register_validator(
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    validator: PublicKey,
) -> Registration {
    let control = oracle.control(validator);
    (
        control.register(0, TEST_QUOTA).await.unwrap(),
        control.register(1, TEST_QUOTA).await.unwrap(),
        control.register(2, TEST_QUOTA).await.unwrap(),
    )
}

/// Upstream `all_online`'s per-reporter checks: a certificate for every view below the
/// retention window, one notarized and finalized payload per view backed by a quorum of votes
/// where votes were reported, certificates that match those payloads, and no validator that
/// both finalized and nullified a view.
fn check_all_online(reporter: &Reporter, required: View, quorum: usize) {
    let latest_complete = required.saturating_sub(VIEW_RETENTION);
    let views = || View::range(View::new(1), latest_complete);

    let certified = reporter.certified.lock();
    for view in views() {
        assert!(certified.contains(&view), "no certificate at view {view}");
    }

    let mut notarized = HashMap::new();
    let notarizes = reporter.notarizes.lock();
    for view in views() {
        let Some(payloads) = notarizes.get(&view) else {
            continue;
        };
        assert_eq!(payloads.len(), 1, "conflicting notarizes at view {view}");
        let (digest, notarizers) = payloads.iter().next().unwrap();
        assert!(
            notarizers.len() >= quorum,
            "notarizes below quorum at view {view}"
        );
        notarized.insert(view, *digest);
    }
    let notarizations = reporter.notarizations.lock();
    for view in views() {
        if let (Some(notarization), Some(digest)) = (notarizations.get(&view), notarized.get(&view))
        {
            assert_eq!(&notarization.proposal.payload, digest);
        }
    }

    let mut finalized = HashMap::new();
    let finalizes = reporter.finalizes.lock();
    let nullifies = reporter.nullifies.lock();
    for view in views() {
        let Some(payloads) = finalizes.get(&view) else {
            continue;
        };
        assert_eq!(payloads.len(), 1, "conflicting finalizes at view {view}");
        let (digest, finalizers) = payloads.iter().next().unwrap();
        assert!(
            finalizers.len() >= quorum,
            "finalizes below quorum at view {view}"
        );
        finalized.insert(view, *digest);
        if let Some(nullifiers) = nullifies.get(&view) {
            assert!(
                finalizers.is_disjoint(nullifiers),
                "a validator nullified and finalized view {view}"
            );
        }
    }
    let finalizations = reporter.finalizations.lock();
    for view in views() {
        if let (Some((finalization, _)), Some(digest)) =
            (finalizations.get(&view), finalized.get(&view))
        {
            assert_eq!(&finalization.proposal.payload, digest);
        }
    }
}

/// Runs `run`, printing how long it took on the wall clock.
fn timed(name: &str, run: impl FnOnce() -> String) -> String {
    let start = Instant::now();
    let state = run();
    println!("{name}: {:?}", start.elapsed());
    state
}

#[test]
fn all_online_is_deterministic() {
    let first = timed("all_online n=5 (1)", || {
        Run::all_online(5, 0).execute(check_all_online)
    });
    let second = timed("all_online n=5 (2)", || {
        Run::all_online(5, 0).execute(check_all_online)
    });
    assert_eq!(first, second);
}

#[test]
fn all_online_ten_validators() {
    timed("all_online n=10", || {
        Run::all_online(10, 0).execute(check_all_online)
    });
}

#[test]
fn all_online_without_one_falcon_key() {
    timed("all_online n=5, one unregistered", || {
        Run::without_falcon_key(5, 0, Participant::new(2)).execute(check_all_online)
    });
}

#[test]
fn slow_and_lossy_links() {
    // One run: replaying it for determinism would double its wall-clock time in workspace builds
    // (see `Run::slow_and_lossy`), and `all_online_is_deterministic` already covers replay.
    timed("slow_and_lossy_links", || {
        Run::slow_and_lossy(6).execute(|_, _, _| {})
    });
}
