//! The `tempo/2` actor.
//!
//! The actor publishes certificates after marshal confirms they are durable. In
//! follow mode, it also chooses which peers send it certificates, and admits and
//! schedules those certificates for verification. It uses the runtime clock so
//! scheduling, timers and rate limits work in deterministic tests.
//!
//! The actor routes each event to one of two halves. Every node runs a
//! [`Server`], which publishes certificates and answers requests. A node in
//! follow mode also runs a [`Follower`], which chooses which peers send it
//! certificates and judges what they send. Both keep their part of each
//! peer's state in [`Peer`], next to what they share: the rounds the peer has
//! seen and the [`Link`], which decides whether a certificate was asked for.
//! One that was not ends the connection.
//!
//! The actor treats certificates as opaque beyond their round, so these rules
//! hold for every signature scheme.

use std::{collections::BTreeMap, num::NonZeroU32, time::Duration};

use commonware_consensus::types::{FixedEpocher, Height, Round};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Spawner, spawn_cell,
};
use tempo_node::gossip_v2::{
    Delivery, Frame, PeerControl, PeerEvent, Session, TransportHandle, TransportSender, wire,
};
use tokio::{select, sync::mpsc};
use tracing::debug;

use super::{
    CertificateMailbox, Marshal,
    follower::{Follower, Following},
    ingress::Message,
    link::Link,
    metrics::Metrics,
    server::{self, Server, Serving},
};
use crate::utils::OptionFuture;

/// Shortest time a parent is kept before it can be replaced for being slow,
/// and shortest time between two peers a node stops pushing to because it
/// refused another.
///
/// Both move load between peers. This keeps either side from moving it faster
/// than the other can settle.
pub(super) const PARENT_TENURE: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Peer {
    /// Highest round this peer claimed to hold or this node sent it the
    /// certificate of.
    pub(super) seen_round: Option<Round>,
    /// What this node and the peer asked of each other.
    pub(super) link: Link,
    /// What the server keeps about the peer.
    pub(super) serve: Serving,
    /// What a follower keeps about the peer.
    pub(super) follow: Following,
}

impl Peer {
    pub(super) fn has_seen(&self, round: Round) -> bool {
        self.seen_round.is_some_and(|seen| seen >= round)
    }

    pub(super) fn observe(&mut self, round: Round) {
        debug_assert!(!self.has_seen(round));
        self.seen_round = Some(round);
    }
}

/// Everything the actor sends out: frames to peers, closed connections,
/// reputation changes and metrics.
///
/// Kept apart from the peer map so that a handler can call it while it holds
/// a peer's state.
pub(super) struct Outbox<P> {
    peer_control: P,
    pub(super) sender: TransportSender,
    pub(super) metrics: Metrics,
}

impl<P: PeerControl> Outbox<P> {
    /// Queues a request for `peer`.
    ///
    /// A request that cannot be queued leaves the two sides with different
    /// views of the link, so the connection is closed and both start over.
    pub(super) fn send(&self, peer: Session, message: &wire::Message) -> bool {
        let frame = wire::encode(message);
        let sent = self.sender.try_send(peer, Delivery::Ordered, frame).is_ok();
        if !sent {
            self.metrics.relay_dropped.inc();
            self.disconnect(peer);
        }

        sent
    }

    pub(super) fn penalize(&self, peer: Session) {
        self.peer_control.penalize(peer.peer_id);
        self.metrics.penalties.inc();
    }

    /// Closes the connection behind `peer` and leaves the peer's reputation
    /// alone. The peer may connect again, and a connection it has already
    /// replaced this one with stays up.
    pub(super) fn disconnect(&self, peer: Session) {
        self.sender.close(peer);
        self.metrics.disconnects.inc();
    }
}

/// Inputs and limits for the gossip actor.
pub(crate) struct Config<K, P, M = crate::alias::marshal::Mailbox> {
    /// Maximum inbound certificate judgements per second across all peers.
    ///
    /// In follow mode, each signature check runs on the driver task, which also
    /// acknowledges blocks to marshal. This limit bounds how much a flood can
    /// delay block import.
    pub(crate) verify_rate: NonZeroU32,
    /// The consensus layer's end of the gossip transport.
    pub(crate) transport: TransportHandle,
    /// Whether this node follows certificates from its peers.
    ///
    /// A validator does not. It answers requests and ends the connection of a
    /// peer that sends it a certificate.
    pub(crate) ingest: bool,
    /// Epoch layout used to interpret gap-free marshal block updates.
    pub(crate) epoch_strategy: FixedEpocher,
    /// Finalized height processed before marshal starts reporting updates.
    pub(crate) finalized_floor: Height,
    /// Reputation of peers that misbehave.
    pub(crate) peer_control: P,
    /// Capability used to verify and process inbound peer certificates.
    pub(crate) driver: K,
    /// Retrieves certificates after marshal announces their persisted tips.
    pub(crate) marshal: M,
}

pub(super) fn init<TContext, K, P, M>(
    context: TContext,
    config: Config<K, P, M>,
    mailbox: mpsc::UnboundedReceiver<Message>,
) -> Actor<TContext, K, P, M>
where
    TContext: Clock + RuntimeMetrics + Spawner,
{
    let Config {
        verify_rate,
        transport,
        ingest,
        epoch_strategy,
        finalized_floor,
        peer_control,
        driver,
        marshal,
    } = config;

    let metrics = Metrics::init(&context);
    let follower = ingest.then(|| {
        Follower::new(
            &context,
            verify_rate,
            driver,
            epoch_strategy,
            finalized_floor,
        )
    });

    Actor {
        context: ContextCell::new(context),
        marshal,
        mailbox,
        control: transport.control,
        frames: transport.frames,
        peers: BTreeMap::new(),
        server: Server::new(),
        follower,
        outbox: Outbox {
            sender: transport.sender,
            peer_control,
            metrics,
        },
    }
}

pub(crate) struct Actor<TContext: Clock, K, P, M = crate::alias::marshal::Mailbox> {
    context: ContextCell<TContext>,
    /// See [`Config::marshal`].
    marshal: M,
    mailbox: mpsc::UnboundedReceiver<Message>,
    /// Peer lifecycle events from the transport.
    control: mpsc::UnboundedReceiver<PeerEvent>,
    /// Inbound frames from the transport.
    frames: mpsc::Receiver<Frame>,
    /// Frames, closed connections, reputation changes and metrics. Kept apart
    /// from `peers` so that the server and follower can hold a peer's state
    /// while they use it.
    outbox: Outbox<P>,

    /// Keying peer state by session keeps queued frames and pending judgements
    /// from being attributed to a reconnect with the same peer ID.
    ///
    /// Publication and scheduling scan every entry, so the actor relies on the
    /// RLPx network's peer limit to keep this map small. The map is ordered so
    /// that a run repeats exactly under the deterministic runtime.
    peers: BTreeMap<Session, Peer>,

    /// Publishes certificates and answers requests.
    server: Server,
    /// Ingests no certificates and asks nothing of it's peers (validator)
    follower: Option<Follower<TContext, K>>,
}

impl<TContext, K, P, M> Actor<TContext, K, P, M>
where
    TContext: Clock + RuntimeMetrics + Spawner + Send + 'static,
    K: CertificateMailbox,
    P: PeerControl,
    M: Marshal,
{
    pub(crate) fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        loop {
            // Biased order keeps incoming peer frames last. A flood cannot delay
            // driver results, wakeups, control changes, publications, or
            // marshal progress updates.
            select! {
                biased;

                _ = OptionFuture::new(self.follower.as_mut().map(|follower| {
                    follower.wake(&mut self.peers, &mut self.outbox)
                })) => {}

                Some(event) = self.control.recv() => self.on_peer(event),

                Some(message) = self.mailbox.recv() => self.on_message(message).await,

                Some(frame) = self.frames.recv() => self.on_frame(frame),
            }

            if let Some(follower) = &mut self.follower {
                follower.resume(&mut self.peers, &mut self.outbox);
            }
        }
    }

    fn on_peer(&mut self, event: PeerEvent) {
        match event {
            PeerEvent::Up(peer) => {
                if self.peers.contains_key(&peer) {
                    return;
                }

                let mut state = Peer::default();
                self.server.on_connected(&self.outbox, peer, &mut state);
                self.peers.insert(peer, state);
                self.outbox.metrics.peers.set(self.peers.len() as i64);
            }
            PeerEvent::Down(peer) => {
                if self.peers.remove(&peer).is_some() {
                    if let Some(follower) = &mut self.follower {
                        follower.on_disconnected(&self.peers, &self.outbox, peer);
                    }
                    self.outbox.metrics.peers.set(self.peers.len() as i64);
                    server::update_pushing_metric(&self.peers, &self.outbox.metrics);
                }
            }
        }
    }

    fn on_frame(&mut self, frame: Frame) {
        let Frame {
            session: peer,
            frame,
            ..
        } = frame;

        if !self.peers.contains_key(&peer) {
            self.outbox.metrics.dropped_disconnected_peer.inc();
            return;
        }

        let Ok(message) = wire::decode(&frame) else {
            self.outbox.metrics.dropped_malformed.inc();
            self.outbox.penalize(peer);
            return;
        };

        match message {
            wire::Message::Finalization(certificate) => match &mut self.follower {
                Some(follower) => {
                    follower.on_certificate(&mut self.peers, &mut self.outbox, peer, certificate)
                }
                // A validator asks for nothing, so every certificate is
                // unsolicited.
                None => {
                    self.outbox.metrics.unsolicited.inc();
                    self.outbox.disconnect(peer);
                }
            },
            wire::Message::Announce(round) => {
                if let Some(follower) = &mut self.follower {
                    follower.on_announce(&mut self.peers, &mut self.outbox, peer, round);
                }
            }
            wire::Message::Choke => {
                if let Some(follower) = &mut self.follower {
                    follower.on_choke(&mut self.peers, &mut self.outbox, peer);
                }
            }
            wire::Message::Get { after } => {
                let now = self.context.current();
                self.server
                    .on_get(&mut self.peers, &self.outbox, peer, after, now);
            }
            wire::Message::Graft => {
                let now = self.context.current();
                self.server
                    .on_graft(&mut self.peers, &self.outbox, peer, now);
            }
            wire::Message::Prune => server::stop_pushing(&mut self.peers, &self.outbox, peer),
        }
    }

    async fn on_message(&mut self, message: Message) {
        match message {
            Message::FinalizedTip { round, height } => {
                let Some(certificate) = self.marshal.get_finalization(height).await else {
                    debug!(%height, "finalized tip is missing its persisted certificate");
                    return;
                };

                debug_assert_eq!(round, certificate.round());
                if let Some(follower) = &mut self.follower {
                    follower.on_finalized_tip(&mut self.peers, &mut self.outbox, round);
                }

                let published = self
                    .server
                    .publish(&mut self.peers, &self.outbox, certificate);

                // A validator verifies nothing itself, so its latest verified
                // round is the latest durable tip.
                if published && self.follower.is_none() {
                    self.outbox.metrics.set_latest_verified(round);
                }
            }
            Message::FinalizedBlock { height } => {
                if let Some(follower) = &mut self.follower {
                    follower.on_finalized_block(&mut self.peers, &mut self.outbox, height);
                }
            }
        }
    }
}
