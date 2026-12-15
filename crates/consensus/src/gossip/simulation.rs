//! Many gossip actors on one deterministic runtime, joined by a simulated network.
//!
//! Every honest node runs the real actor. Marshal, the driver and peer control
//! are stand-ins: a certificate is valid while its last byte is intact,
//! verifying it takes a fixed time, and a verified certificate is durable at
//! once. The network delays every frame by the latency of its link and by the
//! time its bytes need at the configured bandwidth. Certificates are filler of
//! a chosen scheme and size, which the actor cannot tell from real ones.
//!
//! Each scenario checks the properties the protocol promises:
//!
//! - Liveness: every follower holds each round soon after it was produced.
//! - Efficiency: a follower receives about one certificate per round.
//! - No false blame: no honest node is penalized or disconnected.
//! - Bounded egress: no node pushes to more peers than it allows.
//!
//! This crate builds the runtime with its `external` feature, under which a
//! simulated second takes a real second. Scenarios are short for that reason.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime},
};

use alloy_primitives::{B256, B512, Bytes};
use commonware_codec::Encode as _;
use commonware_consensus::{
    Reporter as _,
    marshal::Update,
    types::{Epoch, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{self, Link, Network, Oracle},
};
use commonware_runtime::{
    Clock as _, Metrics as _, Quota, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::{NZU32, NZUsize, probability};
use parking_lot::Mutex;
use rand::Rng as _;
use tempo_node::gossip::{
    Frame, PeerControl, PeerEvent, Session, TransportHandle, TransportSender,
    wire::{self, Version, v2},
};
use test_case::test_case;
use tokio::sync::{mpsc, oneshot, watch};

use super::{CertificateError, CertificateMailbox, Marshal, PublishOnlySink};
use crate::{consensus::Digest, follow::test_utils::EPOCH_LENGTH};

/// Time between two rounds, as measured on mainnet.
const BLOCK_TIME: Duration = Duration::from_millis(536);

/// Time a follower needs to verify a certificate of 43 ML-DSA-65 signatures.
const VERIFY_TIME: Duration = Duration::from_millis(13);

/// The last byte of a certificate that verifies.
const VALID: u8 = 0xaa;

/// The quorum certificate of a committee of 20 validators signing with ML-DSA-65.
const ML_DSA_20: (wire::Scheme, usize) = (wire::Scheme::MlDsa65, 46_347);

/// Today's threshold certificate.
const BLS: (wire::Scheme, usize) = (wire::Scheme::Bls12381Threshold, 132);

type Identity = ed25519::PublicKey;

fn identity(node: usize) -> Identity {
    ed25519::PrivateKey::from_seed(node as u64).public_key()
}

/// These scenarios open each link only once.
fn session(node: usize) -> Session {
    let mut key = B512::ZERO;
    key[56..].copy_from_slice(&(node as u64).to_be_bytes());
    Session {
        peer_id: key,
        generation: 0,
    }
}

fn node_of(key: B512) -> usize {
    u64::from_be_bytes(key[56..].try_into().expect("slice has 8 bytes")) as usize
}

fn round(view: u64) -> Round {
    Round::new(Epoch::zero(), View::new(view))
}

/// A stand-in certificate of `len` bytes on the wire.
///
/// `holder` varies a byte that does not matter, as validators may hold
/// different signatures for one round.
fn certificate(
    (scheme, len): (wire::Scheme, usize),
    view: u64,
    holder: usize,
    valid: bool,
) -> wire::Certificate {
    let mut frame = vec![0x01, scheme as u8];
    frame.extend(round(view).encode());
    frame.push(holder as u8);
    frame.resize(len, VALID);
    if !valid {
        *frame.last_mut().expect("frame is not empty") = !VALID;
    }
    let v2::Message::Finalization(certificate) =
        v2::decode(&frame.into()).expect("stand-in certificate is well formed")
    else {
        panic!("frame is a finalization");
    };
    certificate
}

/// What the scenario saw, for its assertions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Observations {
    /// When the validators produced each round.
    produced: BTreeMap<u64, SystemTime>,
    /// When each follower verified each round.
    verified: BTreeMap<usize, BTreeMap<u64, SystemTime>>,
    /// Certificates each node received from its peers, with their bytes.
    received: BTreeMap<usize, (u64, u64)>,
    /// Certificates each node sent to its peers.
    sent: BTreeMap<usize, u64>,
    /// Requests for a single certificate each node sent.
    requested: BTreeMap<usize, u64>,
    /// Grafts each node sent.
    grafted: BTreeMap<usize, u64>,
    /// Each `(node, peer)` where the node lowered the peer's reputation.
    penalized: Vec<(usize, usize)>,
    /// Each `(node, peer)` where the node closed the connection.
    disconnected: Vec<(usize, usize)>,
}

impl Observations {
    /// Longest time from a round's production until `node` verified that
    /// round or a later one, over the rounds in `views`.
    fn lag(&self, node: usize, views: std::ops::RangeInclusive<u64>) -> Duration {
        let verified = self.verified.get(&node).cloned().unwrap_or_default();
        views
            .map(|view| {
                let produced = self.produced[&view];
                let (_, at) = verified
                    .range(view..)
                    .next()
                    .unwrap_or_else(|| panic!("node {node} never verified round {view}"));
                at.duration_since(produced)
                    .expect("a round is verified after it is produced")
            })
            .max()
            .expect("the range holds a round")
    }

    fn certificates_received(&self, node: usize) -> u64 {
        self.received.get(&node).map_or(0, |(count, _)| *count)
    }
}

#[derive(Clone, Default)]
struct Archive {
    certificates: Arc<Mutex<BTreeMap<u64, wire::Certificate>>>,
}

impl Marshal for Archive {
    async fn get_finalization(&self, height: Height) -> Option<wire::Certificate> {
        self.certificates.lock().get(&height.get()).cloned()
    }
}

type Judgement = oneshot::Sender<eyre::Result<(), CertificateError>>;

/// Stands in for the follower driver, which verifies one certificate at a time.
#[derive(Clone)]
struct Driver {
    queue: mpsc::UnboundedSender<(wire::Certificate, Judgement)>,
}

impl CertificateMailbox for Driver {
    fn process_certificate(
        &self,
        certificate: wire::Certificate,
    ) -> oneshot::Receiver<eyre::Result<(), CertificateError>> {
        let (response, receiver) = oneshot::channel();
        self.queue
            .send((certificate, response))
            .expect("the driver runs as long as the scenario");
        receiver
    }
}

#[derive(Clone)]
struct Control {
    node: usize,
    observations: Arc<Mutex<Observations>>,
    disconnects: mpsc::UnboundedSender<(usize, usize)>,
}

impl PeerControl for Control {
    fn penalize(&self, peer: B512) {
        self.observations
            .lock()
            .penalized
            .push((self.node, node_of(peer)));
    }

    fn disconnect(&self, peer: B512) {
        let pair = (self.node, node_of(peer));
        self.observations.lock().disconnected.push(pair);
        self.disconnects
            .send(pair)
            .expect("the scenario outlives its nodes");
    }
}

/// A peer that breaks the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Adversary {
    /// Sends a large certificate nobody asked for every 100 ms.
    Flooder,
    /// Announces rounds that do not exist yet and answers no request.
    Liar,
    /// Announces every round, accepts every graft, and sends no certificate.
    Silent,
    /// Announces a round far ahead, accepts every graft, and sends no
    /// certificate.
    Squatter,
    /// Asks every peer for a certificate ten times a second.
    Hog,
    /// Announces every round and answers grafts and requests with certificates
    /// that do not verify.
    Forger,
}

struct Node {
    /// Reports peers that connect and disconnect to the node's actor.
    events: Option<mpsc::UnboundedSender<PeerEvent>>,
    /// Reports durable tips of a validator to its actor.
    mailbox: Option<super::Mailbox>,
    archive: Archive,
    /// The peers of an adversary.
    neighbors: Arc<Mutex<BTreeSet<usize>>>,
}

struct Simulation {
    context: deterministic::Context,
    oracle: Oracle<Identity, deterministic::Context>,
    /// The node behind each identity of the simulated network.
    identities: Arc<BTreeMap<Identity, usize>>,
    nodes: Vec<Node>,
    links: BTreeSet<(usize, usize)>,
    observations: Arc<Mutex<Observations>>,
    /// Hands each node's requests to close a connection to the scenario.
    disconnects: mpsc::UnboundedSender<(usize, usize)>,
    /// Each `(node, peer)` connection a node asked to close.
    to_disconnect: mpsc::UnboundedReceiver<(usize, usize)>,
    /// The latest round the validators produced, for adversaries to follow.
    views: watch::Sender<u64>,
    certificate: (wire::Scheme, usize),
}

impl Simulation {
    /// Creates a network with room for `capacity` nodes that gossips
    /// certificates of the given scheme and size.
    async fn new(
        context: deterministic::Context,
        capacity: usize,
        certificate: (wire::Scheme, usize),
    ) -> Self {
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: v2::MAX_FRAME_BYTES as u32,
                max_peers_per_set: NZUsize!(capacity),
                disconnect_on_block: false,
                tracked_peer_sets: NZUsize!(1),
            },
            (0..capacity).map(identity),
        )
        .await;
        network.start();

        let (disconnects, to_disconnect) = mpsc::unbounded_channel();
        Self {
            context,
            oracle,
            identities: Arc::new((0..capacity).map(|node| (identity(node), node)).collect()),
            nodes: Vec::new(),
            links: BTreeSet::new(),
            observations: Arc::default(),
            disconnects,
            to_disconnect,
            views: watch::Sender::new(0),
            certificate,
        }
    }

    /// Joins the simulated network and returns the node's side of the gossip
    /// transport.
    async fn transport(&self, node: usize) -> (TransportHandle, mpsc::UnboundedSender<PeerEvent>) {
        let (sender, mut receiver) = self
            .oracle
            .control(identity(node))
            .register(0, Quota::per_second(NZU32!(100_000)))
            .await
            .expect("the network is running");
        let (events, control) = mpsc::unbounded_channel();
        let (inbound, frames) = mpsc::channel(256);

        let observations = Arc::clone(&self.observations);
        let identities = Arc::clone(&self.identities);
        self.context.child("inbound").spawn(move |_| async move {
            while let Ok((from, message)) = receiver.recv().await {
                let frame = Bytes::from(alloy_primitives::bytes::Bytes::from(message));
                if matches!(v2::decode(&frame), Ok(v2::Message::Finalization(_))) {
                    let mut observations = observations.lock();
                    let (count, bytes) = observations.received.entry(node).or_default();
                    *count += 1;
                    *bytes += frame.len() as u64;
                }
                if inbound
                    .send(Frame::new(session(identities[&from]), frame))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let observations = Arc::clone(&self.observations);
        let sender = Mutex::new(sender);
        let sender = TransportSender::new(move |peer, frame: Bytes| {
            {
                let mut observations = observations.lock();
                match v2::decode(&frame) {
                    Ok(v2::Message::Finalization(_)) => {
                        *observations.sent.entry(node).or_default() += 1
                    }
                    Ok(v2::Message::Get { .. }) => {
                        *observations.requested.entry(node).or_default() += 1
                    }
                    Ok(v2::Message::Graft) => *observations.grafted.entry(node).or_default() += 1,
                    _ => {}
                }
            }
            sender.lock().send(
                Recipients::One(identity(node_of(peer.peer_id))),
                frame.0,
                false,
            );
            Ok(())
        });

        (
            TransportHandle {
                control,
                frames,
                sender,
            },
            events,
        )
    }

    /// Adds a node that produces every round and ingests nothing.
    async fn validator(&mut self) -> usize {
        let node = self.nodes.len();
        let (transport, events) = self.transport(node).await;
        let archive = Archive::default();
        let (actor, mailbox) = super::init(
            self.context.child("validator").with_attribute("node", node),
            super::actor::Config {
                verify_rate: NZU32!(1_000),
                transport,
                ingest: false,
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
                finalized_floor: Height::zero(),
                peer_control: self.control(node),
                driver: PublishOnlySink,
                marshal: archive.clone(),
            },
        );
        actor.start();

        self.nodes.push(Node {
            events: Some(events),
            mailbox: Some(mailbox),
            archive,
            neighbors: Arc::default(),
        });
        node
    }

    /// Adds a node that follows its peers and relays what it verified.
    async fn follower(&mut self) -> usize {
        let node = self.nodes.len();
        let (transport, events) = self.transport(node).await;
        let archive = Archive::default();
        let (queue, mut requests) = mpsc::unbounded_channel::<(wire::Certificate, Judgement)>();
        let (actor, mut mailbox) = super::init(
            self.context.child("follower").with_attribute("node", node),
            super::actor::Config {
                verify_rate: NZU32!(32),
                transport,
                ingest: true,
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
                finalized_floor: Height::zero(),
                peer_control: self.control(node),
                driver: Driver { queue },
                marshal: archive.clone(),
            },
        );
        actor.start();

        let observations = Arc::clone(&self.observations);
        let durable = archive.clone();
        self.context
            .child("driver")
            .spawn(move |context| async move {
                let mut latest = 0;
                while let Some((certificate, response)) = requests.recv().await {
                    let view = certificate.round().view().get();
                    if view <= latest {
                        let _ = response.send(Ok(()));
                        continue;
                    }
                    context.sleep(VERIFY_TIME).await;
                    if certificate.finalization().last() != Some(&VALID) {
                        let _ = response.send(Err(CertificateError::Invalid));
                        continue;
                    }
                    latest = view;
                    observations
                        .lock()
                        .verified
                        .entry(node)
                        .or_default()
                        .insert(view, context.current());
                    durable.certificates.lock().insert(view, certificate);
                    let _ = response.send(Ok(()));
                    let _ = mailbox.report(Update::Tip(
                        round(view),
                        Height::new(view),
                        Digest(B256::ZERO),
                    ));
                }
            });

        self.nodes.push(Node {
            events: Some(events),
            mailbox: None,
            archive,
            neighbors: Arc::default(),
        });
        node
    }

    fn control(&self, node: usize) -> Control {
        Control {
            node,
            observations: Arc::clone(&self.observations),
            disconnects: self.disconnects.clone(),
        }
    }

    /// Adds a peer that follows a script instead of the protocol.
    async fn adversary(&mut self, behavior: Adversary) -> usize {
        let node = self.nodes.len();
        let (sender, mut receiver) = self
            .oracle
            .control(identity(node))
            .register(0, Quota::per_second(NZU32!(100_000)))
            .await
            .expect("the network is running");
        let sender = Arc::new(Mutex::new(sender));
        let neighbors = Arc::new(Mutex::new(BTreeSet::new()));
        let grafted = Arc::new(Mutex::new(BTreeSet::new()));
        let size = self.certificate;
        let views = self.views.subscribe();

        // Answers what its peers ask.
        self.context.child("adversary_inbound").spawn({
            let (sender, grafted, views) =
                (Arc::clone(&sender), Arc::clone(&grafted), views.clone());
            move |_| async move {
                while let Ok((from, message)) = receiver.recv().await {
                    let frame = Bytes::from(alloy_primitives::bytes::Bytes::from(message));
                    let answer = match (behavior, v2::decode(&frame)) {
                        (
                            Adversary::Silent | Adversary::Squatter | Adversary::Forger,
                            Ok(v2::Message::Graft),
                        ) => {
                            grafted.lock().insert(from.clone());
                            (behavior == Adversary::Forger).then(|| {
                                v2::Message::Finalization(certificate(
                                    size,
                                    *views.borrow(),
                                    node,
                                    false,
                                ))
                            })
                        }
                        (Adversary::Forger, Ok(v2::Message::Get { .. })) => {
                            Some(v2::Message::Finalization(certificate(
                                size,
                                *views.borrow(),
                                node,
                                false,
                            )))
                        }
                        _ => None,
                    };
                    if let Some(answer) = answer {
                        sender
                            .lock()
                            .send(Recipients::One(from), v2::encode(&answer).0, false);
                    }
                }
            }
        });

        // Acts on every round, or on a timer.
        self.context.child("adversary_outbound").spawn({
            let neighbors = Arc::clone(&neighbors);
            let mut views = views;
            move |context| async move {
                loop {
                    if matches!(behavior, Adversary::Flooder | Adversary::Hog) {
                        context.sleep(Duration::from_millis(100)).await;
                    } else if views.changed().await.is_err() {
                        break;
                    }
                    let view = *views.borrow();
                    let neighbors: Vec<usize> = neighbors.lock().iter().copied().collect();
                    for neighbor in neighbors {
                        let pushed = grafted.lock().contains(&identity(neighbor));
                        let message = match behavior {
                            Adversary::Flooder => v2::Message::Finalization(certificate(
                                (wire::Scheme::MlDsa65, v2::MAX_FRAME_BYTES),
                                view + 1,
                                node,
                                true,
                            )),
                            Adversary::Liar => v2::Message::Announce(round(view + 5)),
                            Adversary::Hog => v2::Message::Get { after: round(0) },
                            Adversary::Silent | Adversary::Squatter if pushed => continue,
                            Adversary::Squatter => v2::Message::Announce(round(u64::MAX)),
                            Adversary::Forger if pushed => {
                                v2::Message::Finalization(certificate(size, view, node, false))
                            }
                            Adversary::Silent | Adversary::Forger => {
                                v2::Message::Announce(round(view))
                            }
                        };
                        sender.lock().send(
                            Recipients::One(identity(neighbor)),
                            v2::encode(&message).0,
                            false,
                        );
                    }
                }
            }
        });

        self.nodes.push(Node {
            events: None,
            mailbox: None,
            archive: Archive::default(),
            neighbors,
        });
        node
    }

    /// Connects two nodes that speak `version` over a link with the given
    /// one-way latency.
    async fn connect(&mut self, a: usize, b: usize, latency: Duration, version: Version) {
        if a == b || !self.links.insert((a.min(b), a.max(b))) {
            return;
        }
        let link = Link {
            latency,
            jitter: latency / 10,
            success_rate: probability!(1.0),
        };
        for (from, to) in [(a, b), (b, a)] {
            self.oracle
                .add_link(identity(from), identity(to), link.clone())
                .await
                .expect("nodes are linked once");
            self.nodes[from].neighbors.lock().insert(to);
            if let Some(events) = &self.nodes[from].events {
                events
                    .send(PeerEvent::Up(session(to), version))
                    .expect("the actor is running");
            }
        }
    }

    /// Connects every follower in `followers` to `degree` nodes chosen at
    /// random from `0..nodes`, with one-way latencies from 10 ms to 120 ms.
    async fn connect_at_random(&mut self, followers: std::ops::Range<usize>, degree: usize) {
        let nodes = self.nodes.len();
        for follower in followers {
            let mut chosen = 0;
            while chosen < degree {
                let peer = (self.context.next_u64() % nodes as u64) as usize;
                if peer == follower
                    || self
                        .links
                        .contains(&(peer.min(follower), peer.max(follower)))
                {
                    continue;
                }
                let latency = Duration::from_millis(10 + self.context.next_u64() % 111);
                self.connect(follower, peer, latency, Version::V2).await;
                chosen += 1;
            }
        }
    }

    /// Has the validators produce the rounds in `views`, one per block time,
    /// and closes the connections nodes asked to close.
    async fn produce(&mut self, views: std::ops::RangeInclusive<u64>) {
        for view in views {
            self.observations
                .lock()
                .produced
                .insert(view, self.context.current());
            for (node, state) in self.nodes.iter_mut().enumerate() {
                let Some(mailbox) = &mut state.mailbox else {
                    continue;
                };
                state
                    .archive
                    .certificates
                    .lock()
                    .insert(view, certificate(self.certificate, view, node, true));
                let _ = mailbox.report(Update::Tip(
                    round(view),
                    Height::new(view),
                    Digest(B256::ZERO),
                ));
            }
            self.views.send_replace(view);

            // Disconnects are applied every 50 ms, a delay a real connection
            // also has before it closes.
            let steps = BLOCK_TIME.as_millis() / 50;
            for _ in 0..steps {
                self.context.sleep(BLOCK_TIME / steps as u32).await;
                self.apply_disconnects().await;
            }
        }
    }

    async fn apply_disconnects(&mut self) {
        while let Ok((a, b)) = self.to_disconnect.try_recv() {
            if !self.links.remove(&(a.min(b), a.max(b))) {
                continue;
            }
            for (from, to) in [(a, b), (b, a)] {
                self.oracle
                    .remove_link(identity(from), identity(to))
                    .await
                    .expect("the link exists");
                self.nodes[from].neighbors.lock().remove(&to);
                if let Some(events) = &self.nodes[from].events {
                    events
                        .send(PeerEvent::Down(session(to)))
                        .expect("the actor is running");
                }
            }
        }
    }

    /// Returns what was observed and the value of each node's gauge of pushed
    /// peers.
    fn finish(self) -> (Observations, Vec<i64>) {
        let metrics = self.context.encode();
        let pushing = (0..self.nodes.len())
            .filter(|node| self.nodes[*node].events.is_some())
            .map(|node| {
                let label = format!("pushing{{node=\"{node}\"}} ");
                metrics
                    .lines()
                    .find_map(|line| line.split_once(&label))
                    .and_then(|(_, value)| value.parse().ok())
                    .unwrap_or_else(|| panic!("node {node} registered no gauge of pushed peers"))
            })
            .collect();
        (self.observations.lock().clone(), pushing)
    }
}

/// Three validators and 24 followers, each follower connected to four random
/// nodes. Returns what was observed over `rounds` rounds.
fn tree(seed: u64, rounds: u64, size: (wire::Scheme, usize)) -> (Observations, Vec<i64>) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 27, size).await;
        for _ in 0..3 {
            simulation.validator().await;
        }
        for _ in 0..24 {
            simulation.follower().await;
        }
        simulation.connect_at_random(3..27, 4).await;

        simulation.produce(1..=rounds).await;
        simulation.context.sleep(Duration::from_secs(1)).await;
        simulation.finish()
    })
}

/// With honest peers, every follower gets every round soon after it was
/// produced, from about one copy per round, and nobody is blamed.
#[test_case(0)]
#[test_case(1)]
#[test_case(2)]
fn followers_form_a_tree(seed: u64) {
    const ROUNDS: u64 = 20;
    /// Rounds a follower needs to find its place before it is measured.
    const WARM_UP: u64 = 5;
    let (observations, pushing) = tree(seed, ROUNDS, ML_DSA_20);

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    assert!(
        pushing.iter().all(|pushed| (0..=8).contains(pushed)),
        "a node pushes to at most 8 peers: {pushing:?}",
    );

    let mut received = 0;
    for follower in 3..27 {
        let lag = observations.lag(follower, WARM_UP..=ROUNDS);
        assert!(
            lag < Duration::from_millis(1500),
            "follower {follower} was {lag:?} behind",
        );
        received += observations.certificates_received(follower);
    }
    // One copy per follower and round, plus what the occasional late
    // certificate costs.
    let once = 24 * ROUNDS;
    assert!(
        received <= once * 5 / 4,
        "followers received {received} certificates where one each makes {once}",
    );

    // A validator sends each round to the peers it pushes to and answers at
    // most two requests a second.
    for validator in 0..3 {
        let sent = observations
            .sent
            .get(&validator)
            .copied()
            .unwrap_or_default();
        assert!(
            sent <= (8 + 2) * ROUNDS,
            "validator {validator} sent {sent}"
        );
    }
    // A follower that found a parent keeps it.
    for follower in 3..27 {
        let grafted = observations.grafted[&follower];
        assert!(grafted <= 3, "follower {follower} grafted {grafted} times");
    }
}

/// The same seed gives the same run, so a failure can be replayed.
#[test]
fn same_seed_gives_the_same_run() {
    let first = tree(7, 6, ML_DSA_20);

    assert_eq!(tree(7, 6, ML_DSA_20), first);
    assert_ne!(tree(8, 6, ML_DSA_20), first);
}

/// The tree carries every scheme, from today's 132-byte certificate to the
/// largest frame, over links that take longer for more bytes.
#[test_case(BLS)]
#[test_case(ML_DSA_20)]
#[test_case((wire::Scheme::MlDsa65, v2::MAX_FRAME_BYTES))]
fn tree_carries_every_scheme_and_size(size: (wire::Scheme, usize)) {
    const ROUNDS: u64 = 10;
    let observations = deterministic::Runner::seeded(3).start(|context| async move {
        let mut simulation = Simulation::new(context, 8, size).await;
        simulation.validator().await;
        for _ in 1..8 {
            simulation.follower().await;
        }
        // A chain makes every follower depend on the one before it.
        for node in 1..8 {
            simulation
                .connect(node - 1, node, Duration::from_millis(20), Version::V2)
                .await;
            // 2 MB/s moves the largest certificate in 131 ms.
            simulation
                .oracle
                .limit_bandwidth(identity(node), Some(2_000_000), Some(2_000_000))
                .await
                .expect("the network is running");
        }

        simulation.produce(1..=ROUNDS).await;
        simulation.context.sleep(Duration::from_secs(2)).await;
        simulation.finish().0
    });

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..8 {
        assert_eq!(
            observations.verified[&follower].len() as u64,
            ROUNDS,
            "follower {follower} verified every round",
        );
        assert_eq!(observations.certificates_received(follower), ROUNDS);
        let (_, bytes) = observations.received[&follower];
        assert_eq!(bytes, ROUNDS * size.1 as u64);
    }
}

/// Nodes that speak only `tempo/1` keep working next to nodes that speak
/// `tempo/2`, for the scheme `tempo/1` carries.
#[test_case(BLS => true)]
#[test_case(ML_DSA_20 => false)]
fn versions_interoperate(size: (wire::Scheme, usize)) -> bool {
    const ROUNDS: u64 = 8;
    let observations = deterministic::Runner::seeded(4).start(|context| async move {
        let mut simulation = Simulation::new(context, 6, size).await;
        simulation.validator().await;
        for _ in 1..6 {
            simulation.follower().await;
        }
        // Followers 1 and 2 speak tempo/2. Follower 3 speaks only tempo/1 and
        // sits between them and followers 4 and 5.
        let latency = Duration::from_millis(20);
        simulation.connect(0, 1, latency, Version::V2).await;
        simulation.connect(1, 2, latency, Version::V2).await;
        simulation.connect(2, 3, latency, Version::V1).await;
        simulation.connect(3, 4, latency, Version::V1).await;
        simulation.connect(3, 5, latency, Version::V1).await;

        simulation.produce(1..=ROUNDS).await;
        simulation.context.sleep(Duration::from_secs(1)).await;
        simulation.finish().0
    });

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..=2 {
        assert_eq!(observations.verified[&follower].len() as u64, ROUNDS);
    }
    let behind_tempo_1 = (3..=5)
        .map(|follower| {
            observations
                .verified
                .get(&follower)
                .map_or(0, BTreeMap::len) as u64
        })
        .collect::<BTreeSet<_>>();
    assert!(
        behind_tempo_1 == BTreeSet::from([ROUNDS]) || behind_tempo_1 == BTreeSet::from([0]),
        "tempo/1 nodes verified every round or none: {behind_tempo_1:?}",
    );
    behind_tempo_1 == BTreeSet::from([ROUNDS])
}

/// The node of the adversary in [`with_adversary`].
const ADVERSARY: usize = 5;

/// One validator, four followers and one adversary that every follower is
/// connected to. For the first two rounds the followers know only the
/// adversary, or only the honest nodes if `adversary_first` is not set.
fn with_adversary(behavior: Adversary, adversary_first: bool, rounds: u64) -> Observations {
    deterministic::Runner::seeded(5).start(|context| async move {
        let mut simulation = Simulation::new(context, 6, ML_DSA_20).await;
        simulation.validator().await;
        for _ in 1..5 {
            simulation.follower().await;
        }
        assert_eq!(simulation.adversary(behavior).await, ADVERSARY);

        for adversary in [adversary_first, !adversary_first] {
            if adversary {
                // The adversary is closer to every follower than the validator
                // is, so its messages arrive first.
                for follower in 1..5 {
                    simulation
                        .connect(follower, ADVERSARY, Duration::from_millis(5), Version::V2)
                        .await;
                }
            } else {
                let latency = Duration::from_millis(40);
                for follower in 1..5 {
                    simulation.connect(0, follower, latency, Version::V2).await;
                }
                simulation.connect(1, 2, latency, Version::V2).await;
                simulation.connect(3, 4, latency, Version::V2).await;
            }
            if simulation.observations.lock().produced.is_empty() {
                simulation.produce(1..=2).await;
            }
        }

        simulation.produce(3..=rounds).await;
        simulation.context.sleep(Duration::from_secs(1)).await;
        simulation.finish().0
    })
}

/// Every follower paired with the adversary, as `(node, peer)`.
fn every_follower_and_the_adversary() -> BTreeSet<(usize, usize)> {
    (1..5).map(|follower| (follower, ADVERSARY)).collect()
}

/// A peer that sends certificates nobody asked for is disconnected by each of
/// its peers after one frame, and its reputation is left alone.
#[test]
fn flooder_is_disconnected_after_one_certificate() {
    const ROUNDS: u64 = 10;
    let observations = with_adversary(Adversary::Flooder, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        assert!(observations.lag(follower, 4..=ROUNDS) < Duration::from_millis(500));
        // The flooder's frames are the largest, so the bytes tell how many of
        // them arrived. One that was on the way when the connection closed
        // still arrives.
        let (count, bytes) = observations.received[&follower];
        let honest = ML_DSA_20.1 as u64;
        let from_flooder = (bytes - count * honest) / (v2::MAX_FRAME_BYTES as u64 - honest);
        assert!(
            (1..=2).contains(&from_flooder),
            "follower {follower} received {from_flooder} certificates from the flooder",
        );
    }
}

/// A peer that announces rounds it cannot deliver is asked three times and then
/// ignored. Followers keep their parent and keep up.
#[test]
fn liar_is_muted_after_three_requests() {
    const ROUNDS: u64 = 14;
    let observations = with_adversary(Adversary::Liar, false, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..5 {
        assert!(observations.lag(follower, 2..=ROUNDS) < Duration::from_millis(500));
        assert_eq!(observations.requested[&follower], 3);
        assert_eq!(observations.grafted[&follower], 1);
    }
}

/// A liar that a follower grafted before it knew anyone else is pruned as soon
/// as it announces instead of pushing, and disconnected when it does not
/// confirm.
#[test]
fn liar_that_was_grafted_is_disconnected() {
    const ROUNDS: u64 = 10;
    let observations = with_adversary(Adversary::Liar, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        assert!(observations.lag(follower, 4..=ROUNDS) < Duration::from_millis(500));
        assert_eq!(observations.requested.get(&follower), None);
    }
}

/// A peer that answers with certificates that do not verify is penalized and
/// disconnected by each follower it answered. Followers keep up through honest
/// peers.
#[test]
fn forger_is_penalized_and_disconnected() {
    const ROUNDS: u64 = 10;
    let observations = with_adversary(Adversary::Forger, true, ROUNDS);

    assert_eq!(
        BTreeSet::from_iter(observations.penalized.iter().copied()),
        every_follower_and_the_adversary(),
    );
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        assert!(observations.lag(follower, 4..=ROUNDS) < Duration::from_millis(500));
    }
}

/// A parent that accepts a graft and then sends nothing costs its followers
/// the wait for a rescue on a few rounds. It is replaced once another peer
/// delivered three rounds, and disconnected when it does not confirm the prune.
/// The round it announced to be grafted makes no difference.
#[test_case(Adversary::Silent)]
#[test_case(Adversary::Squatter)]
fn silent_parent_is_rescued_then_replaced(behavior: Adversary) {
    const ROUNDS: u64 = 24;
    /// Rounds a follower may need to see three rescues and replace its parent.
    const REPLACED_BY: u64 = 14;
    let observations = with_adversary(behavior, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        // While the silent peer is the parent, a round waits 300 ms for the
        // rescue, which a peer that has answered enough may refuse.
        assert!(observations.lag(follower, 4..=REPLACED_BY) < Duration::from_secs(4));
        // With an honest parent it does not.
        assert!(observations.lag(follower, REPLACED_BY..=ROUNDS) < Duration::from_millis(300));
        assert_eq!(observations.grafted[&follower], 2);
    }
}

/// A validator pushes to eight of its nine followers, so one of them at a time
/// depends on its answers to requests. Two peers that ask ten times a second
/// do not take those answers from it.
#[test]
fn followers_are_answered_while_other_peers_ask_all_the_time() {
    const ROUNDS: u64 = 24;
    let observations = deterministic::Runner::seeded(7).start(|context| async move {
        let mut simulation = Simulation::new(context, 12, ML_DSA_20).await;
        simulation.validator().await;
        for _ in 1..10 {
            simulation.follower().await;
        }
        for _ in 10..12 {
            simulation.adversary(Adversary::Hog).await;
        }
        for peer in 1..12 {
            simulation
                .connect(0, peer, Duration::from_millis(40), Version::V2)
                .await;
        }

        simulation.produce(1..=ROUNDS).await;
        simulation.context.sleep(Duration::from_secs(1)).await;
        simulation.finish().0
    });

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..10 {
        // Four peers share two answers a second, so each waits up to two
        // seconds for one.
        assert!(observations.lag(follower, 2..=ROUNDS - 4) < Duration::from_secs(3));
    }
}
