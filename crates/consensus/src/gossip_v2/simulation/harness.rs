//! Runs real gossip actors on a deterministic network. The harness simulates
//! block storage, certificate verification and peer control. A valid certificate
//! takes a fixed time to verify and becomes durable as soon as the driver accepts it.
//! A scenario can leave a follower without the scheme for later rounds, as a
//! follower is that has not processed the last block of an epoch.
//! Link latency and bandwidth determine when each frame arrives. The network
//! carries an extra eight bytes per frame to identify the session. Certificate
//! byte counts include only the gossip frame.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime},
};

use alloy_primitives::{B256, B512, Bytes, bytes::Buf as _};
use commonware_codec::Encode as _;
use commonware_consensus::{
    Reporter as _,
    marshal::Update,
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{self, Link, Network, Oracle},
};
use commonware_runtime::{
    Clock as _, IoBufs, Metrics as _, Quota, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::{Acknowledgement as _, NZU32, NZUsize, acknowledgement::Exact, probability};
use parking_lot::Mutex;
use rand::Rng as _;
use tempo_node::gossip_v2::{
    Delivery, Frame, PeerControl, PeerEvent, Session, TransportHandle, TransportSender, wire,
};
use tokio::{
    select,
    sync::{mpsc, oneshot, watch},
};

use crate::{
    consensus::Digest,
    follow::test_utils::{EPOCH_LENGTH, make_block},
    gossip_v2::{self, CertificateError, CertificateMailbox, Marshal, PublishOnlySink},
};

/// Time between sends for flooders and hogs.
const SPAM_INTERVAL: Duration = Duration::from_millis(100);

/// Time between two rounds, as measured on mainnet.
const BLOCK_TIME: Duration = Duration::from_millis(536);

/// Time a follower needs to verify a certificate of 43 ML-DSA-65 signatures.
const VERIFY_TIME: Duration = Duration::from_millis(13);

/// The last byte of a certificate that verifies.
const VALID: u8 = 0xaa;

type Identity = ed25519::PublicKey;

fn identity(node: usize) -> Identity {
    ed25519::PrivateKey::from_seed(node as u64).public_key()
}

fn session(node: usize, generation: u64) -> Session {
    let mut key = B512::ZERO;
    key[56..].copy_from_slice(&(node as u64).to_be_bytes());
    Session {
        peer_id: key,
        generation,
    }
}

fn node_of(key: B512) -> usize {
    u64::from_be_bytes(key[56..].try_into().expect("slice has 8 bytes")) as usize
}

/// All scenarios use epoch zero. A follower that lacks a scheme is told that
/// the round needs the scheme of the next epoch.
pub(super) fn round(view: u64) -> Round {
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
    let wire::Message::Finalization(certificate) =
        wire::decode(&frame.into()).expect("stand-in certificate is well formed")
    else {
        panic!("frame is a finalization");
    };
    certificate
}

/// What the scenario saw, for its assertions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Observations {
    /// When the validators produced each round.
    produced: BTreeMap<u64, SystemTime>,
    /// When each follower verified each round.
    pub(super) verified: BTreeMap<usize, BTreeMap<u64, SystemTime>>,
    /// Certificates each node received from its peers, with their bytes.
    pub(super) received: BTreeMap<usize, (u64, u64)>,
    /// Certificates each node sent to its peers.
    pub(super) sent: BTreeMap<usize, u64>,
    /// Requests for a single certificate each node sent.
    pub(super) requested: BTreeMap<usize, u64>,
    /// Sessions each node grafted, in order.
    pub(super) grafted: BTreeMap<usize, Vec<Session>>,
    /// Number of peers each honest node pushes to at the end of the run.
    pub(super) pushing: Vec<i64>,
    /// Each `(node, peer)` where the node lowered the peer's reputation.
    pub(super) penalized: Vec<(usize, usize)>,
    /// Each `(node, peer)` where the node closed the connection.
    pub(super) disconnected: Vec<(usize, usize)>,
}

impl Observations {
    /// Longest time from a round's production until `node` verified that
    /// round or a later one, over the rounds in `views`.
    pub(super) fn lag(&self, node: usize, views: std::ops::RangeInclusive<u64>) -> Duration {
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

    /// Counts all copies a node received, including duplicates.
    pub(super) fn certificates_received(&self, node: usize) -> u64 {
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
}

impl PeerControl for Control {
    fn penalize(&self, peer: B512) {
        self.observations
            .lock()
            .penalized
            .push((self.node, node_of(peer)));
    }
}

/// A peer that breaks the protocol. Each graft applies only to the peer
/// that sent it. These scripts ignore `Prune` for the rest of the connection.
#[derive(Debug)]
pub(super) enum Adversary {
    /// Sends an unsolicited certificate of the maximum size every 100 ms.
    Flooder,
    /// Announces a view five ahead of the current view and ignores requests.
    Liar,
    /// Announces the current view to each peer until that peer sends `Graft`.
    /// Then it stops sending messages to that peer. It ignores `Get`.
    Silent { grafted: BTreeSet<Session> },
    /// Claims to have the highest possible view to attract a graft. Once a
    /// peer sends `Graft`, it stays silent toward that peer. It ignores `Get`.
    Squatter { grafted: BTreeSet<Session> },
    /// Asks each peer for a certificate every 100 ms, even with a request pending.
    Hog,
    /// Answers `Get` and `Graft` with a forged certificate. Each new round,
    /// it pushes a forgery to peers that sent `Graft` and announces the view
    /// to all other peers.
    Forger { grafted: BTreeSet<Session> },
}

impl Adversary {
    fn on_request(
        &mut self,
        peer: Session,
        request: wire::Message,
        view: u64,
        node: usize,
        size: (wire::Scheme, usize),
    ) -> Option<wire::Message> {
        let forged = || wire::Message::Finalization(certificate(size, view, node, false));
        match (self, request) {
            (Self::Silent { grafted } | Self::Squatter { grafted }, wire::Message::Graft) => {
                grafted.insert(peer);
                None
            }
            (Self::Forger { grafted }, wire::Message::Graft) => {
                grafted.insert(peer);
                Some(forged())
            }
            (Self::Forger { .. }, wire::Message::Get { .. }) => Some(forged()),
            _ => None,
        }
    }

    fn on_tick(
        &self,
        peer: Session,
        view: u64,
        node: usize,
        size: (wire::Scheme, usize),
    ) -> Option<wire::Message> {
        match self {
            Self::Flooder => Some(wire::Message::Finalization(certificate(
                (wire::Scheme::MlDsa65, wire::MAX_FRAME_BYTES),
                view + 1,
                node,
                true,
            ))),
            Self::Hog => Some(wire::Message::Get { after: round(0) }),
            Self::Liar => Some(wire::Message::Announce(round(view + 5))),
            Self::Silent { grafted } => {
                (!grafted.contains(&peer)).then(|| wire::Message::Announce(round(view)))
            }
            Self::Squatter { grafted } => {
                (!grafted.contains(&peer)).then(|| wire::Message::Announce(round(u64::MAX)))
            }
            Self::Forger { grafted } if grafted.contains(&peer) => Some(
                wire::Message::Finalization(certificate(size, view, node, false)),
            ),
            Self::Forger { .. } => Some(wire::Message::Announce(round(view))),
        }
    }
}

struct Node {
    /// Reports peers that connect and disconnect to the node's actor.
    events: Option<mpsc::UnboundedSender<PeerEvent>>,
    /// Reports durable tips of a validator to its actor.
    mailbox: Option<gossip_v2::Mailbox>,
    /// Reports the blocks a follower processed to its actor.
    blocks: Option<gossip_v2::Mailbox>,
    /// The first view whose certificate the follower's driver has no scheme
    /// for, if it lacks one.
    scheme_missing_from: Arc<Mutex<Option<u64>>>,
    archive: Archive,
    /// The current session with each neighbor.
    neighbors: Arc<Mutex<BTreeMap<usize, Session>>>,
}

/// The nodes and links in one scenario.
pub(super) struct Simulation {
    context: deterministic::Context,
    oracle: Oracle<Identity, deterministic::Context>,
    /// The node behind each identity of the simulated network.
    identities: Arc<BTreeMap<Identity, usize>>,
    nodes: Vec<Node>,
    generation: u64,
    observations: Arc<Mutex<Observations>>,
    /// Hands each node's requests to close a session to the scenario.
    disconnects: mpsc::UnboundedSender<(usize, Session)>,
    /// Each session a node asked to close.
    to_disconnect: mpsc::UnboundedReceiver<(usize, Session)>,
    /// The latest round the validators produced, for adversaries to follow.
    views: watch::Sender<u64>,
    certificate: (wire::Scheme, usize),
}

impl Simulation {
    /// Creates a network with room for `capacity` nodes that gossips
    /// certificates of the given scheme and size.
    pub(super) async fn new(
        context: deterministic::Context,
        capacity: usize,
        certificate: (wire::Scheme, usize),
    ) -> Self {
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: (wire::MAX_FRAME_BYTES + size_of::<u64>()) as u32,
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
            generation: 0,
            observations: Arc::default(),
            disconnects,
            to_disconnect,
            views: watch::Sender::new(0),
            certificate,
        }
    }

    /// Adds a peer and returns its node number and transport. A scenario
    /// can drive the transport directly or give it to a gossip actor.
    pub(super) async fn peer(&mut self) -> (usize, TransportHandle) {
        let node = self.nodes.len();
        let (sender, mut receiver) = self
            .oracle
            .control(identity(node))
            .register(0, Quota::per_second(NZU32!(100_000)))
            .await
            .expect("the network is running");
        let neighbors = Arc::new(Mutex::new(BTreeMap::<usize, Session>::new()));
        let peers = Arc::clone(&neighbors);
        let (events, control) = mpsc::unbounded_channel();
        let (inbound, frames) = mpsc::channel(256);

        let observations = Arc::clone(&self.observations);
        let identities = Arc::clone(&self.identities);
        self.context.child("inbound").spawn(move |_| async move {
            while let Ok((from, message)) = receiver.recv().await {
                // Commonware drains a removed link. Its queued frames belong to
                // the old session even if the same nodes have already reconnected.
                let mut payload = alloy_primitives::bytes::Bytes::from(message);
                let generation = payload.get_u64();
                let Some(peer) = peers.lock().get(&identities[&from]).copied() else {
                    continue;
                };
                if peer.generation != generation {
                    continue;
                }
                let frame = Bytes::from(payload);
                if matches!(wire::decode(&frame), Ok(wire::Message::Finalization(_))) {
                    let mut observations = observations.lock();
                    let (count, bytes) = observations.received.entry(node).or_default();
                    *count += 1;
                    *bytes += frame.len() as u64;
                }
                if inbound.send(Frame::new(peer, frame)).await.is_err() {
                    break;
                }
            }
        });

        let observations = Arc::clone(&self.observations);
        let closed = Arc::clone(&self.observations);
        let disconnects = self.disconnects.clone();
        let sender = Mutex::new(sender);
        let sender = TransportSender::new(
            move |peer, _delivery, frame: Bytes| {
                {
                    let mut observations = observations.lock();
                    match wire::decode(&frame) {
                        Ok(wire::Message::Finalization(_)) => {
                            *observations.sent.entry(node).or_default() += 1
                        }
                        Ok(wire::Message::Get { .. }) => {
                            *observations.requested.entry(node).or_default() += 1
                        }
                        Ok(wire::Message::Graft) => {
                            observations.grafted.entry(node).or_default().push(peer)
                        }
                        _ => {}
                    }
                }
                let mut payload = IoBufs::from(frame.0);
                payload.prepend(peer.generation.encode().into());
                sender.lock().send(
                    Recipients::One(identity(node_of(peer.peer_id))),
                    payload,
                    false,
                );
                Ok(())
            },
            move |peer| {
                closed
                    .lock()
                    .disconnected
                    .push((node, node_of(peer.peer_id)));
                disconnects
                    .send((node, peer))
                    .expect("the scenario outlives its nodes");
            },
        );

        self.nodes.push(Node {
            events: Some(events),
            mailbox: None,
            blocks: None,
            scheme_missing_from: Arc::default(),
            archive: Archive::default(),
            neighbors,
        });
        (
            node,
            TransportHandle {
                control,
                frames,
                sender,
            },
        )
    }

    /// Adds a node that produces every round and ingests nothing.
    pub(super) async fn validator(&mut self) -> usize {
        let (node, transport) = self.peer().await;
        let (actor, mailbox) = gossip_v2::init(
            self.context.child("validator").with_attribute("node", node),
            gossip_v2::actor::Config {
                verify_rate: NZU32!(1_000),
                transport,
                ingest: false,
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
                finalized_floor: Height::zero(),
                peer_control: self.control(node),
                driver: PublishOnlySink,
                marshal: self.nodes[node].archive.clone(),
            },
        );
        actor.start();

        self.nodes[node].mailbox = Some(mailbox);
        node
    }

    /// Adds a node that follows its peers and relays what it verified.
    pub(super) async fn follower(&mut self) -> usize {
        let (node, transport) = self.peer().await;
        let (queue, mut requests) = mpsc::unbounded_channel::<(wire::Certificate, Judgement)>();
        let (actor, mut mailbox) = gossip_v2::init(
            self.context.child("follower").with_attribute("node", node),
            gossip_v2::actor::Config {
                verify_rate: NZU32!(32),
                transport,
                ingest: true,
                epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
                finalized_floor: Height::zero(),
                peer_control: self.control(node),
                driver: Driver { queue },
                marshal: self.nodes[node].archive.clone(),
            },
        );
        actor.start();
        self.nodes[node].blocks = Some(mailbox.clone());

        let observations = Arc::clone(&self.observations);
        let durable = self.nodes[node].archive.clone();
        let scheme_missing_from = Arc::clone(&self.nodes[node].scheme_missing_from);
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
                    if scheme_missing_from.lock().is_some_and(|from| view >= from) {
                        let _ = response.send(Err(CertificateError::NeedsScheme {
                            epoch: Epoch::new(1),
                        }));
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

        node
    }

    fn control(&self, node: usize) -> Control {
        Control {
            node,
            observations: Arc::clone(&self.observations),
        }
    }

    /// Adds a peer that follows a script instead of the protocol.
    pub(super) async fn adversary(&mut self, mut behavior: Adversary) -> usize {
        let (node, mut transport) = self.peer().await;
        self.nodes[node].events = None;
        let peers = Arc::clone(&self.nodes[node].neighbors);
        let size = self.certificate;
        let mut views = self.views.subscribe();
        self.context.child("adversary").spawn(move |context| async move {
            let send = |peer, message| {
                transport.sender.try_send(peer, Delivery::Ordered, wire::encode(&message)).unwrap();
            };
            let timed = matches!(behavior, Adversary::Flooder | Adversary::Hog);
            // Keep the same timer across requests so traffic cannot delay a send.
            let mut tick = std::pin::pin!(context.sleep(SPAM_INTERVAL));
            loop {
                select! {
                    biased;
                    _ = &mut tick, if timed => tick.set(context.sleep(SPAM_INTERVAL)),
                    changed = views.changed(), if !timed => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    incoming = transport.frames.recv() => {
                        let Some(frame) = incoming else { break };
                        let Ok(request) = wire::decode(&frame.frame) else { continue };
                        let view = *views.borrow();
                        if let Some(answer) = behavior.on_request(frame.session, request, view, node, size) {
                            send(frame.session, answer);
                        }
                        continue;
                    }
                }
                let view = *views.borrow();
                let neighbors: Vec<_> = peers.lock().values().copied().collect();
                for peer in neighbors {
                    if let Some(message) = behavior.on_tick(peer, view, node, size) {
                        send(peer, message);
                    }
                }
            }
        });

        node
    }

    /// Limits each direction of a node's traffic to the given bytes per second.
    pub(super) async fn limit_bandwidth(&self, node: usize, bytes_per_second: usize) {
        self.oracle
            .limit_bandwidth(
                identity(node),
                Some(bytes_per_second),
                Some(bytes_per_second),
            )
            .await
            .expect("the network is running");
    }

    /// Advances the simulation without producing new rounds.
    pub(super) async fn sleep(&self, duration: Duration) {
        self.context.sleep(duration).await;
    }

    /// Leaves `follower` without the scheme for the views from `view` on.
    pub(super) fn withhold_scheme(&self, follower: usize, view: u64) {
        *self.nodes[follower].scheme_missing_from.lock() = Some(view);
    }

    /// Has `follower` process the last block of the first epoch, which gives
    /// it the scheme it lacked.
    pub(super) fn install_scheme(&mut self, follower: usize) {
        let node = &mut self.nodes[follower];
        *node.scheme_missing_from.lock() = None;
        let boundary = FixedEpocher::new(EPOCH_LENGTH)
            .last(Epoch::zero())
            .expect("fixed epoch strategy supports every epoch");
        let (acknowledgement, _acknowledged) = Exact::handle();
        let _ = node
            .blocks
            .as_mut()
            .expect("the node is a follower")
            .report(Update::Block(
                make_block(boundary.get(), None).into(),
                acknowledgement,
            ));
    }

    /// The latest view the follower has verified, if it has verified any.
    pub(super) fn latest_verified(&self, node: usize) -> Option<u64> {
        self.observations
            .lock()
            .verified
            .get(&node)?
            .keys()
            .next_back()
            .copied()
    }

    /// Connects two nodes over a link with the given one-way latency.
    /// Returns the session for `b` as seen by `a`.
    pub(super) async fn connect(&mut self, a: usize, b: usize, latency: Duration) -> Session {
        self.generation += 1;
        let link = Link {
            latency,
            jitter: latency / 10,
            success_rate: probability!(1.0),
        };
        for (from, to) in [(a, b), (b, a)] {
            self.oracle
                .add_link(identity(from), identity(to), link.clone())
                .await
                .expect("nodes are disconnected");
            let peer = session(to, self.generation);
            self.nodes[from].neighbors.lock().insert(to, peer);
            if let Some(events) = &self.nodes[from].events {
                events
                    .send(PeerEvent::Up(peer))
                    .expect("the actor is running");
            }
        }
        session(b, self.generation)
    }

    /// Closes both directions of a link, if it is still up.
    pub(super) async fn disconnect(&mut self, a: usize, b: usize) {
        for (from, to) in [(a, b), (b, a)] {
            let Some(peer) = self.nodes[from].neighbors.lock().remove(&to) else {
                continue;
            };
            self.oracle
                .remove_link(identity(from), identity(to))
                .await
                .expect("the link exists");
            if let Some(events) = &self.nodes[from].events {
                events
                    .send(PeerEvent::Down(peer))
                    .expect("the actor is running");
            }
        }
    }

    /// Connects every follower in `followers` to `degree` nodes chosen at
    /// random from `0..nodes`, with one-way latencies from 10 ms to 120 ms.
    pub(super) async fn connect_at_random(
        &mut self,
        followers: std::ops::Range<usize>,
        degree: usize,
    ) {
        let nodes = self.nodes.len();
        for follower in followers {
            let mut chosen = 0;
            while chosen < degree {
                let peer = (self.context.next_u64() % nodes as u64) as usize;
                if peer == follower || self.nodes[follower].neighbors.lock().contains_key(&peer) {
                    continue;
                }
                let latency = Duration::from_millis(10 + self.context.next_u64() % 111);
                self.connect(follower, peer, latency).await;
                chosen += 1;
            }
        }
    }

    /// Has the validators produce the rounds in `views`, one per block time,
    /// and closes the connections nodes asked to close.
    pub(super) async fn produce(&mut self, views: std::ops::RangeInclusive<u64>) {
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

    /// Closes the sessions that nodes asked to close. A session the nodes
    /// have already replaced stays up, as it does on a real connection.
    async fn apply_disconnects(&mut self) {
        while let Ok((node, peer)) = self.to_disconnect.try_recv() {
            let other = node_of(peer.peer_id);
            let current = self.nodes[node].neighbors.lock().get(&other).copied();
            if current == Some(peer) {
                self.disconnect(node, other).await;
            }
        }
    }

    /// Records the final peer counts and returns the observations.
    pub(super) fn finish(self) -> Observations {
        let metrics = self.context.encode();
        let mut observations = self.observations.lock().clone();
        observations.pushing = (0..self.nodes.len())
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
        observations
    }
}
