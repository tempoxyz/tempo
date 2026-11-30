//! A local devnet: Simplex validators that vote with SLH-DSA and talk over
//! Commonware's authenticated p2p on localhost, with the SLH-DSA key as each
//! validator's network identity too (the p2p handshake signs with it).
//!
//! Prints the wall-clock time between finalized views at one validator.
//!
//! ```text
//! cargo run --release -p tempo-pq-consensus --example devnet -- [validators] [views] [128f|128s]
//! ```

use std::{
    net::{Ipv4Addr, SocketAddr},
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
use commonware_cryptography::{ChaCha20Poly1305, Sha256, Signer as _, sha256::Digest};
use commonware_p2p::{Address, AddressableManager as _, authenticated::lookup, max_message_size};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Quota, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef, tokio,
};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZUsize, TryCollect as _,
    ordered::{BiMap, Map},
};
use tempo_pq_consensus::{ParameterSet, Scheme, Sha2_128f, Sha2_128s, slh_dsa};

const NAMESPACE: &[u8] = b"tempo-pq-devnet";
const P2P_NAMESPACE: &[u8] = b"tempo-pq-devnet_P2P";
const BASE_PORT: u16 = 31_000;
const QUOTA: Quota = Quota::per_second(NZU32!(1_024));

type PqScheme<PS> = Scheme<slh_dsa::PublicKey<PS>, PS>;

fn main() {
    let mut args = std::env::args().skip(1);
    let validators: u16 = args
        .next()
        .map_or(4, |n| n.parse().expect("validators is a number"));
    let views: u64 = args
        .next()
        .map_or(20, |n| n.parse().expect("views is a number"));
    match args.next().as_deref() {
        None | Some("128f") => run::<Sha2_128f>(validators, views),
        Some("128s") => run::<Sha2_128s>(validators, views),
        Some(other) => panic!("unknown parameter set {other}; use 128f or 128s"),
    }
}

fn run<PS: ParameterSet>(validators: u16, views: u64) {
    let target = View::new(views);
    tokio::Runner::new(tokio::Config::new()).start(|context| async move {
        let keys: Vec<_> = (0..u64::from(validators))
            .map(slh_dsa::PrivateKey::<PS>::from_seed)
            .collect();
        let participants: BiMap<_, _> = keys
            .iter()
            .map(|key| (key.public_key(), key.public_key()))
            .try_collect()
            .unwrap();
        let addresses: Map<_, Address> = keys
            .iter()
            .zip(BASE_PORT..)
            .map(|(key, port)| {
                (
                    key.public_key(),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into(),
                )
            })
            .try_collect()
            .unwrap();
        let max_message_size = max_message_size([max_payload_size::<PqScheme<PS>, Digest>(
            u32::from(validators),
        )]);
        println!(
            "{} devnet: {validators} validators, max p2p message {max_message_size} B",
            PS::NAME
        );

        let relay = Arc::new(mocks::relay::Relay::<Digest, _>::new());
        let elector = RoundRobin::<Sha256>::default();
        let mut reporters = Vec::new();
        for (key, port) in keys.into_iter().zip(BASE_PORT..) {
            let identity = key.public_key();
            let context = context.child("validator").with_attribute("port", port);
            let (mut network, mut oracle) = lookup::Network::new(
                context.child("network"),
                lookup::Config::local(
                    Cups::<_, ChaCha20Poly1305>::new(
                        Sake {
                            signer: key.clone(),
                            synchrony_bound: Duration::from_secs(5),
                            max_handshake_age: Duration::from_secs(10),
                            version: sake::Version::V1,
                        },
                        cups::Version::V1,
                    ),
                    P2P_NAMESPACE,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                    NZUsize!(usize::from(validators)),
                    max_message_size,
                    NZUsize!(1_000),
                ),
            );
            let _ = oracle.track(0, addresses.clone());
            let votes = network.register(0, QUOTA);
            let certificates = network.register(1, QUOTA);
            let resolver = network.register(2, QUOTA);
            network.start();

            let scheme = PqScheme::<PS>::signer(NAMESPACE, participants.clone(), key).unwrap();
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
                    me: identity,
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
                    blocker: oracle,
                    automaton: application.clone(),
                    relay: application,
                    reporter,
                    strategy: Sequential,
                    partition: format!("validator_{port}"),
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
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            )
            .start(votes, certificates, resolver);
        }

        let started = Instant::now();
        let (mut latest, mut monitor) = reporters[0].subscribe().await;
        let mut first = None;
        while latest < target {
            latest = monitor.recv().await.expect("reporter stopped");
            first.get_or_insert((latest, started.elapsed()));
        }
        let elapsed = started.elapsed();
        let (first_view, first_at) = first.expect("at least one finalization");
        let steady_views = u32::try_from(latest.get() - first_view.get()).unwrap();
        println!(
            "first finalization (view {first_view}) after {first_at:?}; view {latest} after \
             {elapsed:?}: {:?} per finalized view after the first",
            (elapsed - first_at) / steady_views.max(1)
        );
        for reporter in &reporters {
            reporter.assert_no_faults();
            reporter.assert_no_invalid();
        }
        context.stop(0, None).await.unwrap();
    });
}
