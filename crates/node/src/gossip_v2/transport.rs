//! Session-keyed transport for `tempo/2`.
//!
//! Consensus sees one [`Session`] per connected [`PeerId`]. Both directions
//! carry the session so that a frame queued before a disconnect cannot affect
//! a new subscription. Consensus also closes a connection by its session, so
//! that a decision about one connection cannot end the one that replaced it.
//!
//! A session is backed by exactly one RLPx connection. The messages of
//! `tempo/2` are requests and their answers, which have to arrive once and in
//! order, and two connections cannot promise that. A second connection from
//! the same peer therefore ends the session of the first and starts its own.
//! Reth creates a connection here only for a session it accepted, which it
//! does not do while the peer has an active one, so the first connection
//! belongs to a session that reth already closed.
//!
//! Reth polls each physical [`Connection`] from its RLPx session task. The
//! transport limits frame size and inbound rate per connection but otherwise
//! treats inbound frames as opaque bytes. It rejects byte-level protocol
//! violations; consensus decodes frames, decides whether a certificate was
//! asked for, removes replays, enforces fairness, verifies certificates, and
//! reports invalid certificates.
//!
//! The sender selects the delivery policy. Ordered frames share a bounded
//! FIFO. Replaceable frames supersede only earlier frames with the same key.
//! The queue never inspects the frame bytes to decide what to retain.
//!
//! A connection sends retained frames in queue order. A reader that falls
//! behind the ordered queue is disconnected. Inbound, a frame that finds no
//! room waits and holds back the frames behind it.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    fmt,
    future::Future,
    net::SocketAddr,
    num::NonZeroU32,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};

use alloy_primitives::{
    Bytes,
    bytes::{BufMut as _, BytesMut},
};
use futures::{Stream, StreamExt as _};
use governor::{DefaultDirectRateLimiter, Quota, clock::Clock as _};
use reth_ethereum::{
    network::{
        api::{Direction, PeerId},
        eth_wire::{
            capability::SharedCapabilities,
            multiplex::ProtocolConnection,
            protocol::{Protocol, ProtocolIngressLimits},
        },
        protocol::{
            ConnectionHandler, IntoRlpxSubProtocol as _, OnNotSupported, ProtocolHandler,
            RlpxSubProtocol,
        },
    },
    tasks::TaskExecutor,
};
use reth_metrics::{Metrics, metrics::Counter};
use reth_tracing::tracing::{warn, warn_span};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_stream::wrappers::WatchStream;

use super::wire;

const INBOUND_DRAIN_BUDGET: usize = 16;

/// Bound the queue of small frames before they reach our rate limiter.
///
/// These buffers also count toward the shared RLPx byte limit.
const RLPX_INBOUND_FRAME_BUFFER: usize = 64;

/// Largest frames reth buffers for a connection that may carry
/// certificates.
///
/// Leave room for two full certificates without reserving the small-frame
/// queue's entire message count at the maximum frame size.
const RLPX_INBOUND_CERTIFICATE_BUFFER: usize = 2;

/// Ordered frames retained for a slow reader.
const ORDERED_QUEUE: usize = 16;

/// Bytes of inbound frames that may wait for the consensus layer.
const FRAME_QUEUE_BYTES: usize = 8 * wire::MAX_FRAME_BYTES;

/// One logical connection, from [`PeerEvent::Up`] to [`PeerEvent::Down`].
/// Local to this transport; never sent on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Session {
    /// The peer whose reputation persists across reconnects.
    pub peer_id: PeerId,
    /// Unique to the connection that backs this session.
    pub generation: u64,
}

/// Events for the consensus-facing logical peer.
///
/// The coordinator emits [`PeerEvent::Up`] when it accepts a connection and
/// [`PeerEvent::Down`] when that connection disappears or the consensus layer
/// closes its session. A second connection from the same peer replaces the
/// session: `Down` for the old one, then `Up` for its own.
///
/// These events use an unbounded channel because losing lifecycle events would
/// leave stale peer state.
#[derive(Debug)]
pub enum PeerEvent {
    /// The logical peer became available for inbound and outbound traffic.
    Up(Session),
    /// The session's connection is gone, another connection replaced it, or
    /// the consensus layer closed it.
    Down(Session),
}

/// An inbound frame that passed the transport's guards.
#[derive(Debug)]
pub struct Frame {
    /// Session on which this frame arrived.
    pub session: Session,
    /// Original frame bytes.
    pub frame: Bytes,
    /// The frame's share of [`FRAME_QUEUE_BYTES`], returned when the frame is dropped.
    _budget: Option<OwnedSemaphorePermit>,
}

impl Frame {
    /// Creates a frame that does not count toward the transport's byte budget.
    pub const fn new(session: Session, frame: Bytes) -> Self {
        Self {
            session,
            frame,
            _budget: None,
        }
    }
}

/// How to buffer a frame while the connection is busy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Keep each frame in order. A connection that falls behind the queue closes.
    Ordered,
    /// Keep only the newest frame for a sender-chosen key within this session.
    /// The key is local to the queue and never appears on the wire.
    Latest(u8),
}

type SendResult = Result<(), mpsc::error::TrySendError<Bytes>>;
type SendFrame = dyn Fn(Session, Delivery, Bytes) -> SendResult + Send + Sync;
type CloseSession = dyn Fn(Session) + Send + Sync;

/// Allows sending frames to the specified peers and closing their sessions.
#[derive(Clone)]
pub struct TransportSender {
    send: Arc<SendFrame>,
    close: Arc<CloseSession>,
}

impl TransportSender {
    /// Creates a sender backed by a session-routing function and a function
    /// that closes a session.
    pub fn new<F, C>(send: F, close: C) -> Self
    where
        F: Fn(Session, Delivery, Bytes) -> SendResult + Send + Sync + 'static,
        C: Fn(Session) + Send + Sync + 'static,
    {
        Self {
            send: Arc::new(send),
            close: Arc::new(close),
        }
    }

    /// Queues a frame for `session`.
    ///
    /// Success means the coordinator queue accepted the frame. It does not
    /// acknowledge delivery because the peer may disconnect before the frame is
    /// routed. Only frames marked [`Delivery::Latest`] can replace one another.
    pub fn try_send(&self, session: Session, delivery: Delivery, frame: Bytes) -> SendResult {
        (self.send)(session, delivery, frame)
    }

    /// Closes the connection that backs `session`.
    ///
    /// The request names the session and not the peer. If the peer has
    /// connected again by the time the request is applied, the new session is
    /// left alone. The request is never dropped, and [`PeerEvent::Down`]
    /// follows unless the session already ended.
    pub fn close(&self, session: Session) {
        (self.close)(session)
    }
}

impl fmt::Debug for TransportSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportSender").finish_non_exhaustive()
    }
}

/// Transport configuration.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Whether inbound certificates are sent to consensus.
    ///
    /// Validators publish but do not ingest. They already receive certificates
    /// from an authenticated validator network. Accepting the same data from a
    /// permissionless network would add risk and unnecessary consensus work.
    /// They still receive requests, which fit
    /// [`wire::MAX_CONTROL_FRAME_BYTES`].
    pub ingest: bool,
    /// Frames per second accepted from a single connection.
    pub peer_frame_rate: NonZeroU32,
    /// Depth of the shared inbound queue to the consensus layer.
    pub frame_queue: usize,
    /// Depth of the outbound queue to the transport coordinator.
    pub route_queue: usize,
}

impl Config {
    /// Largest frame this node accepts from a peer.
    const fn max_frame_bytes(&self) -> usize {
        if self.ingest {
            wire::MAX_FRAME_BYTES
        } else {
            wire::MAX_CONTROL_FRAME_BYTES
        }
    }
}

/// The consensus-facing, session-keyed view of the transport.
///
/// This interface intentionally exposes no physical connection identity.
#[derive(Debug)]
pub struct TransportHandle {
    /// Logical peer lifecycle events.
    pub control: mpsc::UnboundedReceiver<PeerEvent>,
    /// Inbound frames.
    pub frames: mpsc::Receiver<Frame>,
    /// Session-keyed outbound routing.
    pub sender: TransportSender,
}

/// Creates the protocol and the consensus-facing end of its transport.
pub fn init(config: Config, tasks: &TaskExecutor) -> (GossipProtocol, TransportHandle) {
    let (protocol, coordinator, transport) = build(config);
    tasks.spawn_critical_task("tempo/2 gossip coordinator", coordinator.run());
    (protocol, transport)
}

fn build(config: Config) -> (GossipProtocol, TransportCoordinator, TransportHandle) {
    let (peer_events_tx, peer_events_rx) = mpsc::unbounded_channel();
    let (frames_tx, frames_rx) = mpsc::channel(config.frame_queue);
    let (commands_tx, commands_rx) = mpsc::unbounded_channel();
    let (outbound_tx, outbound_rx) = mpsc::channel(config.route_queue);
    let metrics = Arc::new(GossipMetrics::default());

    let shared = Arc::new(Shared {
        commands: commands_tx,
        frames: frames_tx,
        frame_budget: Arc::new(Semaphore::new(FRAME_QUEUE_BYTES)),
        config,
        next_connection: AtomicU64::new(0),
        metrics: Arc::clone(&metrics),
        received: FrameBytes::new("received"),
        sent: FrameBytes::new("sent"),
    });
    let sender = TransportSender::new(
        move |session, delivery, frame| match outbound_tx.try_send((session, delivery, frame)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full((_, _, frame))) => {
                Err(mpsc::error::TrySendError::Full(frame))
            }
            Err(mpsc::error::TrySendError::Closed((_, _, frame))) => {
                Err(mpsc::error::TrySendError::Closed(frame))
            }
        },
        {
            let commands = shared.commands.clone();
            move |session| {
                let _ = commands.send(ConnectionCommand::Close { session });
            }
        },
    );
    let protocol = GossipProtocol { shared };
    let coordinator = TransportCoordinator {
        commands: commands_rx,
        outbound: outbound_rx,
        peers: HashMap::new(),
        peer_events: peer_events_tx,
        metrics,
    };
    let transport = TransportHandle {
        control: peer_events_rx,
        frames: frames_rx,
        sender,
    };

    (protocol, coordinator, transport)
}

#[derive(Debug)]
struct Shared {
    commands: mpsc::UnboundedSender<ConnectionCommand>,
    frames: mpsc::Sender<Frame>,
    frame_budget: Arc<Semaphore>,
    config: Config,
    next_connection: AtomicU64,
    metrics: Arc<GossipMetrics>,
    received: FrameBytes,
    sent: FrameBytes,
}

/// The `tempo/2` protocol before it is installed into Reth's network.
///
/// Reth clones node definitions while it assembles their components, so this
/// value contains only shared transport state.
#[derive(Debug, Clone)]
pub struct GossipProtocol {
    shared: Arc<Shared>,
}

impl GossipProtocol {
    pub(crate) fn install(self) -> RlpxSubProtocol {
        self.into_handler().into_rlpx_sub_protocol()
    }

    fn into_handler(self) -> GossipProtocolHandler {
        GossipProtocolHandler {
            shared: self.shared,
        }
    }
}

impl Shared {
    /// Called when reth receives a new connection from a peer.
    ///
    /// `conn` is the reth side connection and is represented by a stream.
    ///
    /// This method registers the connection with the coordinator.
    fn on_connection<S>(self: &Arc<Self>, peer: PeerId, conn: S) -> Connection<S> {
        let id = self.next_connection_id();
        let (registration_tx, registration_rx) = oneshot::channel();
        let _ = self.commands.send(ConnectionCommand::Register {
            peer,
            id,
            registration: registration_tx,
        });

        Connection {
            session: id.session(peer),
            id,
            state: ConnectionState::Registering(registration_rx),
            admission: Arc::new(DefaultDirectRateLimiter::direct(Quota::per_second(
                self.config.peer_frame_rate,
            ))),
            waiting: None,
            shared: Arc::clone(self),
            conn,
            outbound: None,
            pending: Outbound::default(),
            sent: 0,
        }
    }

    fn next_connection_id(&self) -> ConnectionId {
        ConnectionId(self.next_connection.fetch_add(1, Ordering::Relaxed))
    }
}

/// Maps each peer to the one connection that backs its session.
///
/// [`PeerEvent::Up`] is emitted when a connection registers and
/// [`PeerEvent::Down`] when it leaves. A second connection from a peer ends the
/// session of the first and starts its own.
#[derive(Debug)]
struct TransportCoordinator {
    commands: mpsc::UnboundedReceiver<ConnectionCommand>,
    outbound: mpsc::Receiver<(Session, Delivery, Bytes)>,
    peers: HashMap<PeerId, PeerSession>,
    peer_events: mpsc::UnboundedSender<PeerEvent>,
    metrics: Arc<GossipMetrics>,
}

impl TransportCoordinator {
    async fn run(mut self) {
        loop {
            tokio::select! {
                Some(command) = self.commands.recv() => {
                    self.on_command(command)
                },
                Some(outbound) = self.outbound.recv() => self.on_outbound(outbound),
                else => {
                    // Critical tasks report panics, not normal completion. Keep
                    // this unexpected teardown visible until executor shutdown.
                    warn_span!("gossip_transport").in_scope(|| {
                        warn!("Gossip transport coordinator inputs closed; waiting for shutdown");
                    });
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    fn on_command(&mut self, command: ConnectionCommand) {
        match command {
            ConnectionCommand::Register {
                peer,
                id,
                registration,
            } => self.register(peer, id, registration),
            ConnectionCommand::Unregister { peer, id } => self.unregister(peer, id),
            ConnectionCommand::Close { session } => self.close(session),
        }
    }

    fn register(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        registration: oneshot::Sender<watch::Receiver<Outbound>>,
    ) {
        let session = PeerSession::new(id);
        let outbound = session.outbound.subscribe();
        // Frames depend on what the peer asked for and must arrive once, so
        // two connections cannot share a session. Dropping the queue of the
        // old session closes its connection, and the new one starts with
        // nothing asked, as it does for the peer.
        if let Some(old) = self.peers.insert(peer, session) {
            self.metrics.replaced_sessions.increment(1);
            let _ = self.peer_events.send(PeerEvent::Down(old.id.session(peer)));
        }

        // The actor prioritizes lifecycle events over frames. Enqueueing `Up`
        // before accepting registration ensures it creates peer state before
        // this connection can forward inbound bytes.
        let _ = self.peer_events.send(PeerEvent::Up(id.session(peer)));

        if registration.send(outbound).is_err() {
            self.unregister(peer, id);
        }
    }

    fn unregister(&mut self, peer: PeerId, id: ConnectionId) {
        let Entry::Occupied(entry) = self.peers.entry(peer) else {
            return;
        };
        // A connection whose session was replaced has nothing left to end.
        if entry.get().id != id {
            return;
        }
        entry.remove();
        let _ = self.peer_events.send(PeerEvent::Down(id.session(peer)));
    }

    /// Ends `session` because the consensus layer asked for it.
    ///
    /// Dropping the queue of the session ends its connection's stream, and
    /// reth then closes the RLPx connection that carried it. The peer's
    /// current session is looked up here, where sessions are replaced, so a
    /// request for a session that a later connection replaced closes nothing.
    fn close(&mut self, session: Session) {
        let known = self.peers.len();
        self.unregister(session.peer_id, ConnectionId(session.generation));
        if self.peers.len() < known {
            self.metrics.closed_sessions.increment(1);
        } else {
            self.metrics.dropped_stale_close.increment(1);
        }
    }

    fn on_outbound(&mut self, (session, delivery, frame): (Session, Delivery, Bytes)) {
        let Some(peer) = self
            .peers
            .get(&session.peer_id)
            .filter(|peer| peer.id.0 == session.generation)
        else {
            self.metrics.dropped_stale_route.increment(1);
            return;
        };
        peer.outbound
            .send_modify(|outbound| outbound.push(delivery, frame));
    }
}

enum ConnectionCommand {
    Register {
        peer: PeerId,
        id: ConnectionId,
        registration: oneshot::Sender<watch::Receiver<Outbound>>,
    },
    Unregister {
        peer: PeerId,
        id: ConnectionId,
    },
    /// The consensus layer closes a session.
    Close {
        session: Session,
    },
}

/// The connection that backs a peer's session, and the frames queued for it.
#[derive(Debug)]
struct PeerSession {
    id: ConnectionId,
    /// Dropping this closes the connection.
    outbound: watch::Sender<Outbound>,
}

impl PeerSession {
    fn new(id: ConnectionId) -> Self {
        let (outbound, _) = watch::channel(Outbound::default());
        Self { id, outbound }
    }
}

/// Frames waiting to be sent on a session.
///
/// The connection reads this snapshot and keeps a cursor into it, so it sends
/// the retained frames in sequence order.
///
/// The sender decides which frames may replace one another before they leave.
#[derive(Clone, Debug, Default)]
struct Outbound {
    /// Number of frames queued so far. A frame is identified by this count
    /// after it was queued.
    queued: u64,
    /// Ordered frames, oldest first.
    ordered: VecDeque<(u64, Bytes)>,
    /// Newest sequence number evicted from the bounded FIFO.
    evicted: u64,
    /// One entry per key used by the local sender, not per possible key.
    latest: HashMap<u8, (u64, Bytes)>,
}

impl Outbound {
    fn push(&mut self, delivery: Delivery, frame: Bytes) {
        self.queued += 1;
        let frame = (self.queued, frame);
        match delivery {
            Delivery::Latest(key) => {
                self.latest.insert(key, frame);
            }
            Delivery::Ordered => {
                if self.ordered.len() == ORDERED_QUEUE
                    && let Some((evicted, _)) = self.ordered.pop_front()
                {
                    self.evicted = evicted;
                }
                self.ordered.push_back(frame);
            }
        }
    }

    /// Returns the oldest waiting frame queued after `sent`.
    fn next_after(&self, sent: u64) -> Option<&(u64, Bytes)> {
        self.ordered
            .iter()
            .chain(self.latest.values())
            .filter(|(queued, _)| *queued > sent)
            .min_by_key(|(queued, _)| *queued)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionId(u64);

impl ConnectionId {
    /// The session this connection backs. No other connection shares it.
    const fn session(self, peer: PeerId) -> Session {
        Session {
            peer_id: peer,
            generation: self.0,
        }
    }
}

#[derive(Debug)]
enum ConnectionState {
    /// Waits for the coordinator to hand over the session's outbound queue.
    Registering(oneshot::Receiver<watch::Receiver<Outbound>>),
    Active,
    /// The connection ends: the coordinator is gone, or the peer sent a frame
    /// that no node accepts.
    Rejected,
}

enum InboundAction {
    Continue,
    Close,
}

/// Offers `tempo/2` on every connection.
#[derive(Clone, Debug)]
struct GossipProtocolHandler {
    shared: Arc<Shared>,
}

impl ProtocolHandler for GossipProtocolHandler {
    type ConnectionHandler = Self;

    fn on_incoming(&self, _socket_addr: SocketAddr) -> Option<Self::ConnectionHandler> {
        Some(self.clone())
    }

    fn on_outgoing(
        &self,
        _socket_addr: SocketAddr,
        _peer_id: PeerId,
    ) -> Option<Self::ConnectionHandler> {
        Some(self.clone())
    }
}

impl ConnectionHandler for GossipProtocolHandler {
    type Connection = Connection;

    fn protocol(&self) -> Protocol {
        wire::protocol()
    }

    fn inbound_limits(&self) -> ProtocolIngressLimits {
        let max_frame_bytes = self.shared.config.max_frame_bytes();
        let buffered_frames = if self.shared.config.ingest {
            RLPX_INBOUND_CERTIFICATE_BUFFER
        } else {
            RLPX_INBOUND_FRAME_BUFFER
        };
        ProtocolIngressLimits::new(max_frame_bytes)
            .with_max_buffered_bytes(max_frame_bytes * buffered_frames)
            .with_max_buffered_messages(RLPX_INBOUND_FRAME_BUFFER)
    }

    fn on_unsupported_by_peer(
        self,
        _supported: &SharedCapabilities,
        _direction: Direction,
        _peer_id: PeerId,
    ) -> OnNotSupported {
        // Keep `eth` sessions with peers that do not support `tempo/2`.
        OnNotSupported::KeepAlive
    }

    fn into_connection(
        self,
        _direction: Direction,
        peer_id: PeerId,
        conn: ProtocolConnection,
    ) -> Self::Connection {
        self.shared.on_connection(peer_id, conn)
    }
}

/// A physical connection polled by reth.
///
/// Its frames are discarded until the coordinator registers it. An invalid
/// frame, a later connection from the same peer, or the consensus layer
/// closing the session ends this satellite stream and therefore the containing
/// RLPx connection.
pub struct Connection<S = ProtocolConnection> {
    /// The session this connection backs, named after its ID.
    session: Session,
    id: ConnectionId,
    state: ConnectionState,
    shared: Arc<Shared>,
    conn: S,
    // The coordinator drops the sender to close this connection.
    outbound: Option<WatchStream<Outbound>>,
    /// The latest value read from `outbound`.
    pending: Outbound,
    /// The last frame of `pending` this connection sent.
    sent: u64,
    admission: Arc<DefaultDirectRateLimiter>,
    /// Delivers a frame that found no room. No further inbound frame
    /// is read until it completes.
    waiting: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<S> Connection<S> {
    fn poll_registering(&mut self, cx: &mut Context<'_>) -> Poll<Option<BytesMut>>
    where
        S: Stream<Item = BytesMut> + Unpin,
    {
        let ConnectionState::Registering(registration) = &mut self.state else {
            unreachable!()
        };

        match Pin::new(registration).poll(cx) {
            Poll::Ready(Ok(outbound)) => {
                self.outbound = Some(WatchStream::new(outbound));
                self.state = ConnectionState::Active;
                self.poll_active(cx)
            }
            Poll::Ready(Err(_)) => {
                self.state = ConnectionState::Rejected;
                Poll::Ready(None)
            }
            Poll::Pending => self.poll_drain_registering(cx),
        }
    }

    fn poll_drain_registering(&mut self, cx: &mut Context<'_>) -> Poll<Option<BytesMut>>
    where
        S: Stream<Item = BytesMut> + Unpin,
    {
        // Reth can enqueue satellite frames before local registration finishes.
        // Discard them here so coordinator latency does not retain the ingress
        // budget. The limit keeps one peer from monopolizing this task.
        for _ in 0..INBOUND_DRAIN_BUDGET {
            match self.conn.poll_next_unpin(cx) {
                Poll::Ready(Some(frame)) => {
                    self.shared.received.record(&frame);
                    self.shared.metrics.frames_received.increment(1);
                    self.shared.metrics.dropped_registering.increment(1);
                }
                Poll::Ready(None) => {
                    self.state = ConnectionState::Rejected;
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn on_inbound(&mut self, frame: BytesMut) -> InboundAction {
        self.shared.received.record(&frame);
        self.shared.metrics.frames_received.increment(1);

        // Reth applies the local ingress limit before decompression allocation
        // and satellite handoff. Keep this downstream check as defense in depth
        // for a missing or broken transport limit.
        //
        // Reth's limit is the size of the largest message. A frame must also
        // fit the message it starts as, or one peer could fill the room that
        // all peers share with frames that no node accepts.
        let limit = self
            .shared
            .config
            .max_frame_bytes()
            .min(wire::max_frame_bytes(&frame));
        if frame.len() > limit {
            self.shared.metrics.dropped_oversized.increment(1);
            self.state = ConnectionState::Rejected;
            return InboundAction::Close;
        }

        self.admit(frame.freeze().into());
        InboundAction::Continue
    }

    /// Hands a frame to the consensus layer, at once if there is room.
    ///
    /// A frame that exceeds the rate limit or finds the queue full waits in
    /// [`Self::waiting`]. Until it is delivered the connection reads nothing
    /// more, so the peer's frames stay in order and reth buffers what follows.
    /// Reth closes a connection whose buffer overflows, so a peer either has
    /// every frame delivered or is disconnected and starts over.
    fn admit(&mut self, frame: Bytes) {
        let admitted = self.admission.check().is_ok();
        // The size limit keeps the length within `u32`.
        if admitted
            && let Ok(budget) =
                Arc::clone(&self.shared.frame_budget).try_acquire_many_owned(frame.len() as u32)
        {
            let frame = Frame {
                session: self.session,
                frame,
                _budget: Some(budget),
            };
            match self.shared.frames.try_send(frame) {
                // A closed queue means that the consensus layer has stopped.
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                Err(mpsc::error::TrySendError::Full(frame)) => {
                    self.shared.metrics.waited_channel_full.increment(1);
                    let frames = self.shared.frames.clone();
                    self.waiting = Some(Box::pin(async move {
                        let _ = frames.send(frame).await;
                    }));
                }
            }
            return;
        }

        if admitted {
            self.shared.metrics.waited_channel_full.increment(1);
        } else {
            self.shared.metrics.waited_admission.increment(1);
        }
        self.waiting = Some(Box::pin(deliver(
            Arc::clone(&self.shared),
            Arc::clone(&self.admission),
            self.session,
            frame,
            admitted,
        )));
    }

    fn poll_active(&mut self, cx: &mut Context<'_>) -> Poll<Option<BytesMut>>
    where
        S: Stream<Item = BytesMut> + Unpin,
    {
        // Check the outbound relay before each inbound frame so a peer that sends
        // continuously cannot starve locally produced certificates. Reth delivers
        // inbound protocol frames through an unbounded queue, so limit the work in
        // one poll and self-wake below if more frames remain.
        let mut drained = 0;
        while drained < INBOUND_DRAIN_BUDGET {
            if let Some(outbound) = self.outbound.as_mut() {
                // Read up to the newest value, which also registers this task
                // for the next change.
                loop {
                    match outbound.poll_next_unpin(cx) {
                        Poll::Ready(Some(pending)) => self.pending = pending,
                        Poll::Ready(None) => return Poll::Ready(None),
                        Poll::Pending => break,
                    }
                }
                // A gap in ordered delivery invalidates this connection.
                if self.sent < self.pending.evicted {
                    self.shared.metrics.closed_slow_reader.increment(1);
                    return Poll::Ready(None);
                }
                if let Some((queued, frame)) = self.pending.next_after(self.sent) {
                    self.sent = *queued;
                    self.shared.sent.record(frame);
                    let mut out = BytesMut::with_capacity(frame.len());
                    out.put_slice(frame);
                    return Poll::Ready(Some(out));
                }
            }

            // A frame that waits for room keeps its place ahead of later ones.
            if let Some(waiting) = self.waiting.as_mut() {
                ready!(waiting.as_mut().poll(cx));
                self.waiting = None;
            }

            let Some(frame) = ready!(self.conn.poll_next_unpin(cx)) else {
                return Poll::Ready(None);
            };
            drained += 1;
            match self.on_inbound(frame) {
                InboundAction::Continue => {}
                InboundAction::Close => return Poll::Ready(None),
            }
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Delivers a frame to the consensus layer once the connection's rate
/// limit and the shared queue have room for it.
async fn deliver(
    shared: Arc<Shared>,
    admission: Arc<DefaultDirectRateLimiter>,
    session: Session,
    frame: Bytes,
    mut admitted: bool,
) {
    while !admitted {
        match admission.check() {
            Ok(()) => admitted = true,
            Err(not_until) => {
                tokio::time::sleep(not_until.wait_time_from(admission.clock().now())).await;
            }
        }
    }

    // The budget is never closed. The size limit keeps the length within `u32`.
    let Ok(budget) = Arc::clone(&shared.frame_budget)
        .acquire_many_owned(frame.len() as u32)
        .await
    else {
        return;
    };
    let _ = shared
        .frames
        .send(Frame {
            session,
            frame,
            _budget: Some(budget),
        })
        .await;
}

impl<S> Stream for Connection<S>
where
    S: Stream<Item = BytesMut> + Unpin,
{
    type Item = BytesMut;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();

        // Reth treats this stream as the lifetime of the installed `tempo/2`
        // satellite, not only as a source of outbound frames. Yielding a frame
        // forwards it to the peer, while remaining pending keeps the RLPx session
        // alive as we wait for more work. Once the stream ends, Reth considers the
        // satellite closed and tears down the entire containing RLPx connection,
        // including its other negotiated subprotocols.
        //
        match me.state {
            ConnectionState::Registering(_) => me.poll_registering(cx),
            ConnectionState::Active => me.poll_active(cx),
            ConnectionState::Rejected => Poll::Ready(None),
        }
    }
}

impl<S> Drop for Connection<S> {
    fn drop(&mut self) {
        let _ = self.shared.commands.send(ConnectionCommand::Unregister {
            peer: self.session.peer_id,
            id: self.id,
        });
    }
}

/// Uncompressed frame bytes at the RLPx handoff, not queue offers or TCP bytes.
/// Bind all labels once so even malformed input costs only a counter increment.
#[derive(Debug)]
struct FrameBytes {
    /// One counter per message ID.
    messages: [Counter; wire::MESSAGE_COUNT as usize],
    unknown: Counter,
}

impl FrameBytes {
    fn new(direction: &'static str) -> Self {
        let counter = |message: &'static str| {
            metrics::counter!(
                "tempo_gossip_v2_frame_bytes",
                "direction" => direction,
                "message" => message,
            )
        };
        Self {
            messages: wire::MESSAGE_NAMES.map(counter),
            unknown: counter("unknown"),
        }
    }

    fn record(&self, frame: &[u8]) {
        let counter = frame
            .first()
            .and_then(|id| self.messages.get(usize::from(*id)))
            .unwrap_or(&self.unknown);
        counter.increment(frame.len() as u64);
    }
}

#[derive(Metrics)]
#[metrics(scope = "tempo_gossip_v2")]
struct GossipMetrics {
    /// Frames received from peers.
    frames_received: Counter,
    /// Frames dropped while their physical connection is registering.
    dropped_registering: Counter,
    /// Outbound frames whose session ended before the coordinator routed them.
    dropped_stale_route: Counter,
    /// Frames dropped for exceeding the maximum frame size.
    dropped_oversized: Counter,
    /// Frames that waited for the per-connection rate limit.
    waited_admission: Counter,
    /// Frames that waited for room in the queue to the consensus layer.
    waited_channel_full: Counter,
    /// Sessions ended because their peer opened another connection.
    replaced_sessions: Counter,
    /// Sessions the consensus layer closed.
    closed_sessions: Counter,
    /// Requests to close a session that had already ended.
    dropped_stale_close: Counter,
    /// RLPx connections closed because they fell behind the ordered queue.
    closed_slow_reader: Counter,
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::AtomicUsize,
        task::{Wake, Waker},
        time::Duration,
    };

    use commonware_consensus::types::{Epoch, Round, View};
    use futures::{future::poll_fn, stream};
    use governor::{RateLimiter, clock::FakeRelativeClock};
    use test_case::test_case;
    use tokio_stream::wrappers::UnboundedReceiverStream;

    use super::*;
    use crate::gossip_v2::wire::Scheme;

    fn test_config() -> Config {
        Config {
            ingest: true,
            peer_frame_rate: NonZeroU32::new(8).expect("rate is non-zero"),
            frame_queue: 8,
            route_queue: 8,
        }
    }

    fn admission_quota(per_second: u32) -> Quota {
        Quota::per_second(NonZeroU32::new(per_second).expect("rate is non-zero"))
    }

    fn build_protocol(
        config: Config,
    ) -> (GossipProtocolHandler, TransportCoordinator, TransportHandle) {
        let (protocol, coordinator, transport) = build(config);
        (protocol.into_handler(), coordinator, transport)
    }

    impl TransportCoordinator {
        fn route(
            &mut self,
            transport: &TransportHandle,
            session: Session,
            delivery: Delivery,
            frame: Bytes,
        ) {
            transport.sender.try_send(session, delivery, frame).unwrap();
            let outbound = self.outbound.try_recv().unwrap();
            self.on_outbound(outbound);
        }
    }

    fn spawn_coordinator(coordinator: TransportCoordinator) -> tokio::task::JoinHandle<()> {
        tokio::spawn(coordinator.run())
    }

    fn connection<S>(handler: &GossipProtocolHandler, peer: PeerId, conn: S) -> Connection<S> {
        handler.shared.on_connection(peer, conn)
    }

    fn take_up(transport: &mut TransportHandle, peer: PeerId) -> Session {
        let PeerEvent::Up(session) = transport.control.try_recv().unwrap() else {
            panic!("expected a new session");
        };
        assert_eq!(session.peer_id, peer);
        session
    }

    async fn register<S>(connection: &mut Connection<S>) -> bool
    where
        S: Stream<Item = BytesMut> + Unpin,
    {
        poll_fn(|cx| {
            let next = Pin::new(&mut *connection).poll_next(cx);
            if matches!(connection.state, ConnectionState::Registering(_)) {
                return Poll::Pending;
            }

            assert!(!matches!(next, Poll::Ready(Some(_))));
            Poll::Ready(matches!(connection.state, ConnectionState::Active))
        })
        .await
    }

    /// Delivers the frame a connection holds back, as polling the connection
    /// does.
    async fn deliver_waiting<S>(connection: &mut Connection<S>) {
        if let Some(waiting) = connection.waiting.take() {
            waiting.await;
        }
    }

    async fn next_outbound<S>(connection: &mut Connection<S>) -> Bytes
    where
        S: Stream<Item = BytesMut> + Unpin,
    {
        connection
            .next()
            .await
            .expect("logical peer is registered")
            .freeze()
            .into()
    }

    struct CountingInbound {
        polls: Arc<AtomicUsize>,
    }

    impl Stream for CountingInbound {
        type Item = BytesMut;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Some(BytesMut::from(&b"inbound"[..])))
        }
    }

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn connection_discards_frames_while_registration_is_pending() {
        let (handler, mut coordinator, mut transport) = build_protocol(test_config());
        let peer = PeerId::with_last_byte(0);
        let before_registration = BytesMut::from(&b"before-registration"[..]);
        let after_registration = BytesMut::from(&b"after-registration"[..]);
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut connection = connection(&handler, peer, UnboundedReceiverStream::new(inbound_rx));

        inbound_tx.send(before_registration).unwrap();
        assert!(futures::poll!(connection.next()).is_pending());
        assert!(matches!(connection.state, ConnectionState::Registering(_)));
        assert!(matches!(
            transport.frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        let session = take_up(&mut transport, peer);

        inbound_tx.send(after_registration.clone()).unwrap();
        assert!(futures::poll!(connection.next()).is_pending());
        assert!(matches!(connection.state, ConnectionState::Active));
        let received = transport.frames.recv().await.unwrap();
        assert_eq!(received.session, session);
        assert_eq!(received.frame.as_ref(), after_registration.as_ref());
        assert!(matches!(
            transport.frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn registering_drain_is_bounded_and_self_wakes() {
        let (handler, _coordinator, _transport) = build_protocol(test_config());
        let polls = Arc::new(AtomicUsize::new(0));
        let inbound = CountingInbound {
            polls: Arc::clone(&polls),
        };
        let mut connection = connection(&handler, PeerId::with_last_byte(1), inbound);
        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);

        assert!(Pin::new(&mut connection).poll_next(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), INBOUND_DRAIN_BUDGET);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(connection.state, ConnectionState::Registering(_)));
    }

    #[test]
    fn active_drain_is_bounded_and_self_wakes() {
        // Every frame must be admitted at once, or the connection would stop
        // reading before it spends its budget.
        let mut config = test_config();
        config.peer_frame_rate = NonZeroU32::new(64).expect("rate is non-zero");
        config.frame_queue = 64;
        let (handler, _coordinator, _transport) = build_protocol(config);
        let polls = Arc::new(AtomicUsize::new(0));
        let inbound = CountingInbound {
            polls: Arc::clone(&polls),
        };
        let mut connection = connection(&handler, PeerId::with_last_byte(2), inbound);
        let (_outbound_tx, outbound_rx) = watch::channel(Outbound::default());
        connection.outbound = Some(WatchStream::new(outbound_rx));
        connection.state = ConnectionState::Active;

        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);

        assert!(Pin::new(&mut connection).poll_next(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), INBOUND_DRAIN_BUDGET);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(connection.state, ConnectionState::Active));
    }

    #[tokio::test]
    async fn oversized_frame_closes_connection_immediately() {
        let mut config = test_config();
        config.ingest = false;
        let (handler, coordinator, mut transport) = build_protocol(config);
        let _coordinator = spawn_coordinator(coordinator);
        let peer = PeerId::with_last_byte(4);
        let oversized = BytesMut::from(&vec![0; wire::MAX_CONTROL_FRAME_BYTES + 1][..]);
        let mut connection = connection(&handler, peer, stream::iter([oversized]));

        assert!(
            matches!(transport.control.recv().await, Some(PeerEvent::Up(known)) if known.peer_id == peer)
        );

        assert!(connection.next().await.is_none());
        assert!(matches!(connection.state, ConnectionState::Rejected));
        drop(connection);
        assert!(
            matches!(transport.control.recv().await, Some(PeerEvent::Down(known)) if known.peer_id == peer)
        );
        assert!(matches!(
            transport.frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::zero(), View::new(view))
    }

    /// A certificate frame of exactly `len` bytes.
    fn certificate(view: u8, len: usize) -> Bytes {
        let mut frame = vec![0u8; len];
        frame[0] = wire::FINALIZATION;
        frame[1] = Scheme::MlDsa65 as u8;
        frame[3] = view;
        frame.into()
    }

    #[test_case(true => (256 * 1024, 2 * 256 * 1024, 64))]
    #[test_case(false => (32, 64 * 32, 64))]
    fn reth_buffers_are_sized_for_the_role(ingest: bool) -> (usize, usize, usize) {
        let mut config = test_config();
        config.ingest = ingest;
        let (handler, _coordinator, _transport) = build_protocol(config);

        let limits = handler.inbound_limits();
        (
            limits.max_frame_bytes().expect("frame size is limited"),
            limits.max_buffered_bytes(),
            limits.max_buffered_messages(),
        )
    }

    #[test]
    fn frame_bytes_keep_unknown_ids_separate() {
        let mut bytes = FrameBytes::new("received");
        let announce = Arc::new(AtomicU64::new(0));
        let unknown = Arc::new(AtomicU64::new(0));
        bytes.messages[usize::from(wire::ANNOUNCE)] = Counter::from_arc(announce.clone());
        bytes.unknown = Counter::from_arc(unknown.clone());
        bytes.record(&[wire::ANNOUNCE, 1, 2]);
        bytes.record(&[255]);
        bytes.record(&[]);
        assert_eq!(announce.load(Ordering::Relaxed), 3);
        assert_eq!(unknown.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn only_the_delivery_key_controls_replacement() {
        let mut queue = Outbound::default();
        let same = Bytes::from_static(b"same");
        let replacement = Bytes::from_static(b"different");
        queue.push(Delivery::Latest(42), same.clone());
        queue.push(Delivery::Latest(0), same.clone());
        queue.push(Delivery::Ordered, same.clone());
        queue.push(Delivery::Latest(u8::MAX), same.clone());
        queue.push(Delivery::Latest(42), replacement.clone());

        // Identical bytes survive under distinct keys. A different payload
        // replaces only key 42 and takes its new position in the sequence.
        assert_eq!(queue.next_after(0), Some(&(2, same.clone())));
        assert_eq!(queue.next_after(2), Some(&(3, same.clone())));
        assert_eq!(queue.next_after(3), Some(&(4, same)));
        assert_eq!(queue.next_after(4), Some(&(5, replacement)));
        assert_eq!(queue.next_after(5), None);
    }

    #[tokio::test]
    async fn requests_keep_their_order_and_newer_broadcasts_replace_older() {
        let (mut handler, mut coordinator, mut transport) = build_protocol(test_config());
        let sent_bytes = Arc::new(AtomicU64::new(0));
        let received_bytes = Arc::new(AtomicU64::new(0));
        let shared = Arc::get_mut(&mut handler.shared).unwrap();
        shared.sent.messages[usize::from(wire::FINALIZATION)] =
            Counter::from_arc(sent_bytes.clone());
        shared.received.messages[usize::from(wire::ANNOUNCE)] =
            Counter::from_arc(received_bytes.clone());
        let peer = PeerId::with_last_byte(5);
        let mut connection = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut connection).await);
        let session = take_up(&mut transport, peer);

        let stale_announce = wire::encode(&wire::Message::Announce(round(1)));
        let stale_certificate = certificate(1, 64);
        let sent = [
            wire::encode(&wire::Message::Graft),
            certificate(2, 64),
            wire::encode(&wire::Message::Announce(round(3))),
            wire::encode(&wire::Message::Get { after: round(3) }),
        ];
        let announce = Delivery::Latest(23);
        let push = Delivery::Latest(7);
        for (delivery, queued) in [
            (Delivery::Ordered, sent[0].clone()),
            (announce, stale_announce),
            (push, stale_certificate),
            (push, sent[1].clone()),
            (announce, sent[2].clone()),
            (Delivery::Ordered, sent[3].clone()),
        ] {
            coordinator.route(&transport, session, delivery, queued);
        }

        assert_eq!(sent_bytes.load(Ordering::Relaxed), 0);
        let inbound = wire::encode(&wire::Message::Announce(round(9)));
        assert!(matches!(
            connection.on_inbound(BytesMut::from(inbound.as_ref())),
            InboundAction::Continue
        ));
        assert_eq!(received_bytes.load(Ordering::Relaxed), inbound.len() as u64);
        for expected in sent {
            assert_eq!(next_outbound(&mut connection).await, expected);
        }
        assert_eq!(sent_bytes.load(Ordering::Relaxed), 64);
        assert!(futures::poll!(connection.next()).is_pending());
    }

    /// A newer push can answer a pending request, but a later Choke cannot replace it.
    #[tokio::test]
    async fn newer_push_replaces_queued_reply_and_precedes_choke() {
        let (handler, mut coordinator, mut transport) = build_protocol(test_config());
        let peer = PeerId::with_last_byte(6);
        let mut connection = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut connection).await);
        let session = take_up(&mut transport, peer);

        let delivery = Delivery::Latest(7);
        let latest = certificate(2, 64);
        let choke = wire::encode(&wire::Message::Choke);
        coordinator.route(&transport, session, delivery, certificate(1, 64));
        coordinator.route(&transport, session, delivery, latest.clone());
        coordinator.route(&transport, session, Delivery::Ordered, choke.clone());

        assert_eq!(next_outbound(&mut connection).await, latest);
        assert_eq!(next_outbound(&mut connection).await, choke);
        assert!(futures::poll!(connection.next()).is_pending());
    }

    #[tokio::test]
    async fn connection_that_leaves_requests_unread_is_closed() {
        let mut config = test_config();
        config.route_queue = ORDERED_QUEUE + 1;
        let (handler, mut coordinator, mut transport) = build_protocol(config);
        let peer = PeerId::with_last_byte(7);
        let mut connection = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut connection).await);
        let session = take_up(&mut transport, peer);

        for queued in 0..ORDERED_QUEUE {
            coordinator.route(
                &transport,
                session,
                Delivery::Ordered,
                wire::encode(&wire::Message::Get {
                    after: round(queued as u64),
                }),
            );
        }
        // Every request still waits, so the connection has lost nothing.
        assert_eq!(
            next_outbound(&mut connection).await,
            wire::encode(&wire::Message::Get { after: round(0) })
        );

        for queued in 0..2 {
            coordinator.route(
                &transport,
                session,
                Delivery::Ordered,
                wire::encode(&wire::Message::Get {
                    after: round(queued),
                }),
            );
        }
        // The second request was dropped before this connection sent it.
        assert!(connection.next().await.is_none());
    }

    /// A second connection ends the session of the first. Neither connection
    /// carries a frame of the other's session.
    #[tokio::test]
    async fn connection_replaces_the_session_of_an_earlier_one() {
        let (handler, mut coordinator, mut transport) = build_protocol(test_config());
        let peer = PeerId::with_last_byte(8);
        let mut first = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut first).await);
        let old = take_up(&mut transport, peer);

        let graft = wire::encode(&wire::Message::Graft);
        coordinator.route(&transport, old, Delivery::Ordered, graft.clone());

        // `register` fails if the new connection sends the waiting frame.
        let mut second = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut second).await);
        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(session)) if session == old)
        );
        let new = take_up(&mut transport, peer);
        assert_ne!(new, old);

        // A frame the old connection still reads belongs to the ended session.
        assert!(matches!(
            first.on_inbound(BytesMut::from(graft.as_ref())),
            InboundAction::Continue
        ));
        assert_eq!(transport.frames.try_recv().unwrap().session, old);

        // The old connection closes without sending what waited for it.
        assert!(first.next().await.is_none());
        coordinator.route(
            &transport,
            old,
            Delivery::Ordered,
            wire::encode(&wire::Message::Prune),
        );
        assert!(futures::poll!(second.next()).is_pending());

        let get = wire::encode(&wire::Message::Get { after: round(1) });
        coordinator.route(&transport, new, Delivery::Ordered, get.clone());
        assert_eq!(next_outbound(&mut second).await, get);

        // The session now belongs to the second connection alone.
        drop(first);
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(matches!(
            transport.control.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(second);
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(session)) if session == new)
        );
    }

    /// The consensus layer decides to close a session while the peer connects
    /// again. Whichever the coordinator sees first, only the session that was
    /// named ends.
    #[tokio::test]
    async fn closing_a_session_leaves_its_replacement_connected() {
        let (handler, mut coordinator, mut transport) = build_protocol(test_config());
        let peer = PeerId::with_last_byte(10);
        let mut first = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut first).await);
        let old = take_up(&mut transport, peer);

        let mut second = connection(&handler, peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut second).await);
        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(session)) if session == old)
        );
        let new = take_up(&mut transport, peer);

        // The request for the replaced session arrives after the replacement.
        transport.sender.close(old);
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(matches!(
            transport.control.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(futures::poll!(second.next()).is_pending());
        let get = wire::encode(&wire::Message::Get { after: round(1) });
        coordinator.route(&transport, new, Delivery::Ordered, get.clone());
        assert_eq!(next_outbound(&mut second).await, get);

        // Naming the current session ends its connection.
        transport.sender.close(new);
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(session)) if session == new)
        );
        assert!(second.next().await.is_none());
        assert!(coordinator.peers.is_empty());

        // The connections report their own end without a second event.
        drop(first);
        drop(second);
        while let Ok(command) = coordinator.commands.try_recv() {
            coordinator.on_command(command);
        }
        assert!(matches!(
            transport.control.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    /// A connection that goes away before it registers leaves no session.
    #[tokio::test]
    async fn connection_dropped_before_registration_ends_its_session() {
        let (handler, mut coordinator, mut transport) = build_protocol(test_config());
        let peer = PeerId::with_last_byte(9);
        let dropped = connection(&handler, peer, stream::pending::<BytesMut>());
        drop(dropped);
        while let Ok(command) = coordinator.commands.try_recv() {
            coordinator.on_command(command);
        }

        let session = take_up(&mut transport, peer);
        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(known)) if known == session)
        );
        assert!(matches!(
            transport.control.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(coordinator.peers.is_empty());
    }

    /// The route may run before, between, or after unregister and register.
    #[test_case(0)]
    #[test_case(1)]
    #[test_case(2)]
    #[tokio::test]
    async fn queued_graft_never_reaches_a_replacement_session(route_at: usize) {
        let (protocol, mut coordinator, mut transport) = build(test_config());
        let peer = PeerId::with_last_byte(1);
        let first = protocol
            .shared
            .on_connection(peer, stream::pending::<BytesMut>());
        let command = coordinator.commands.try_recv().unwrap();
        coordinator.on_command(command);
        let old = take_up(&mut transport, peer);
        transport
            .sender
            .try_send(old, Delivery::Ordered, wire::encode(&wire::Message::Graft))
            .unwrap();
        drop(first);
        let mut next = protocol
            .shared
            .on_connection(peer, stream::pending::<BytesMut>());
        for step in 0..3 {
            if step == route_at {
                let outbound = coordinator.outbound.try_recv().unwrap();
                coordinator.on_outbound(outbound);
            } else {
                let command = coordinator.commands.try_recv().unwrap();
                coordinator.on_command(command);
            }
        }

        assert!(
            matches!(transport.control.try_recv(), Ok(PeerEvent::Down(session)) if session == old)
        );
        let current = take_up(&mut transport, peer);
        assert_ne!(current, old);
        assert!(futures::poll!(next.next()).is_pending());

        let fresh = wire::encode(&wire::Message::Announce(round(2)));
        coordinator.route(&transport, current, Delivery::Latest(7), fresh.clone());
        assert_eq!(
            futures::poll!(next.next()),
            Poll::Ready(Some(BytesMut::from(fresh.as_ref())))
        );
    }
    #[test_case(wire::encode(&wire::Message::Graft).to_vec() => (true, true))]
    #[test_case(wire::encode(&wire::Message::Get { after: round(u64::MAX) }).to_vec() => (true, true))]
    #[test_case(certificate(1, wire::MAX_CONTROL_FRAME_BYTES + 1).to_vec() => (false, false))]
    fn validator_accepts_only_requests(inbound: Vec<u8>) -> (bool, bool) {
        let mut config = test_config();
        config.ingest = false;
        let (handler, _coordinator, mut transport) = build_protocol(config);
        let mut connection = connection(
            &handler,
            PeerId::with_last_byte(10),
            stream::pending::<BytesMut>(),
        );

        let open = matches!(
            connection.on_inbound(BytesMut::from(&inbound[..])),
            InboundAction::Continue
        );
        let forwarded = transport
            .frames
            .try_recv()
            .is_ok_and(|received| received.frame.as_ref() == inbound);
        (open, forwarded)
    }

    /// The frames that wait for the consensus layer are bounded by bytes. A
    /// frame that does not fit waits for room.
    #[tokio::test]
    async fn inbound_frames_are_bounded_by_bytes() {
        let mut config = test_config();
        config.frame_queue = 32;
        let (handler, _coordinator, mut transport) = build_protocol(config);
        let largest = BytesMut::from(&certificate(1, wire::MAX_FRAME_BYTES)[..]);
        let fit = FRAME_QUEUE_BYTES / wire::MAX_FRAME_BYTES;

        // The per-connection rate limit admits a burst of 8, so spread the
        // frames over connections.
        let mut connections = (0..fit as u8 + 1)
            .map(|peer| {
                connection(
                    &handler,
                    PeerId::with_last_byte(peer),
                    stream::pending::<BytesMut>(),
                )
            })
            .collect::<Vec<_>>();
        for connection in &mut connections {
            assert!(matches!(
                connection.on_inbound(largest.clone()),
                InboundAction::Continue
            ));
        }

        let mut held = Vec::new();
        while let Ok(received) = transport.frames.try_recv() {
            held.push(received);
        }
        assert_eq!(held.len(), fit);
        assert!(connections[fit].waiting.is_some());

        // A request does not fit either while the certificates are held.
        let graft = BytesMut::from(&wire::encode(&wire::Message::Graft)[..]);
        assert!(matches!(
            connections[0].on_inbound(graft.clone()),
            InboundAction::Continue
        ));
        assert!(transport.frames.try_recv().is_err());

        // Dropping a frame returns its bytes, and the request that waited
        // arrives.
        held.pop();
        deliver_waiting(&mut connections[0]).await;
        assert_eq!(
            transport.frames.try_recv().unwrap().frame.as_ref(),
            graft.as_ref()
        );
    }

    #[test]
    fn admission_allows_a_burst_then_throttles() {
        let admission =
            RateLimiter::direct_with_clock(admission_quota(4), FakeRelativeClock::default());

        for _ in 0..4 {
            assert!(admission.check().is_ok());
        }
        assert!(admission.check().is_err());
    }

    #[test]
    fn admission_refills_over_time() {
        let clock = FakeRelativeClock::default();
        let admission = RateLimiter::direct_with_clock(admission_quota(4), clock.clone());
        for _ in 0..4 {
            assert!(admission.check().is_ok());
        }

        clock.advance(Duration::from_millis(250));
        assert!(admission.check().is_ok());
        assert!(admission.check().is_err());
    }

    #[test]
    fn admission_accumulates_fractional_refills() {
        let clock = FakeRelativeClock::default();
        let admission = RateLimiter::direct_with_clock(admission_quota(2), clock.clone());
        assert!(admission.check().is_ok());
        assert!(admission.check().is_ok());

        for _ in 0..4 {
            clock.advance(Duration::from_millis(100));
            assert!(admission.check().is_err());
        }
        clock.advance(Duration::from_millis(100));
        assert!(admission.check().is_ok());
    }

    #[test]
    fn admission_does_not_accumulate_beyond_capacity() {
        let clock = FakeRelativeClock::default();
        let admission = RateLimiter::direct_with_clock(admission_quota(2), clock.clone());

        clock.advance(Duration::from_secs(60));
        assert!(admission.check().is_ok());
        assert!(admission.check().is_ok());
        assert!(admission.check().is_err());
    }

    /// The two sides count requests and answers, so a frame over
    /// the rate limit is delivered late instead of dropped, and stays ahead of
    /// the frames behind it.
    #[tokio::test]
    async fn frame_over_the_rate_limit_waits_its_turn() {
        let mut config = test_config();
        config.frame_queue = 32;
        let (handler, mut coordinator, mut transport) = build_protocol(config);
        let peer = PeerId::with_last_byte(11);
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut connection = connection(&handler, peer, UnboundedReceiverStream::new(inbound_rx));
        let command = coordinator.commands.recv().await.unwrap();
        coordinator.on_command(command);
        assert!(register(&mut connection).await);

        // The rate limit admits a burst of 8.
        let burst = (1..=8)
            .map(|view| wire::encode(&wire::Message::Announce(round(view))))
            .collect::<Vec<_>>();
        let late = [
            wire::encode(&wire::Message::Choke),
            wire::encode(&wire::Message::Graft),
        ];
        for frame in burst.iter().chain(&late) {
            inbound_tx.send(BytesMut::from(&frame[..])).unwrap();
        }

        assert!(futures::poll!(connection.next()).is_pending());
        for expected in &burst {
            assert_eq!(&transport.frames.try_recv().unwrap().frame, expected);
        }
        assert!(transport.frames.try_recv().is_err());
        assert!(connection.waiting.is_some());

        for expected in &late {
            let received = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    ended = connection.next() => panic!("the connection yielded {ended:?}"),
                    Some(received) = transport.frames.recv() => received,
                }
            })
            .await
            .expect("a frame over the rate limit is delivered");
            assert_eq!(&received.frame, expected);
        }
    }

    /// A frame that finds the queue to the consensus layer full waits for room.
    #[tokio::test]
    async fn frame_waits_for_room_in_the_queue() {
        let mut config = test_config();
        config.frame_queue = 2;
        let (handler, _coordinator, mut transport) = build_protocol(config);
        let mut connections = (0..3u8)
            .map(|peer| {
                connection(
                    &handler,
                    PeerId::with_last_byte(peer),
                    stream::pending::<BytesMut>(),
                )
            })
            .collect::<Vec<_>>();

        let choke = wire::encode(&wire::Message::Choke);
        for connection in &mut connections {
            assert!(matches!(
                connection.on_inbound(BytesMut::from(&choke[..])),
                InboundAction::Continue
            ));
        }
        assert!(connections[2].waiting.is_some());

        for peer in 0..3u8 {
            if peer == 2 {
                deliver_waiting(&mut connections[2]).await;
            }
            let received = transport.frames.try_recv().unwrap();
            assert_eq!(received.session.peer_id, PeerId::with_last_byte(peer));
            assert_eq!(received.frame, choke);
        }
    }

    /// Only an ML-DSA-65 certificate may be as large as the largest frame. Any
    /// other frame of that size closes the connection before it takes room in
    /// the queue that peers share.
    #[test_case(wire::FINALIZATION, Scheme::Bls12381Threshold as u8, 1024 => true ; "threshold certificate at its limit")]
    #[test_case(wire::FINALIZATION, Scheme::Bls12381Threshold as u8, 1025 => false ; "threshold certificate over its limit")]
    #[test_case(wire::FINALIZATION, Scheme::MlDsa65 as u8, wire::MAX_FRAME_BYTES => true ; "ML-DSA-65 certificate at its limit")]
    #[test_case(wire::FINALIZATION, 0x7f, 1025 => false ; "certificate of an unknown scheme")]
    #[test_case(wire::ANNOUNCE, 0, wire::MAX_CONTROL_FRAME_BYTES => true ; "announcement at its limit")]
    #[test_case(wire::ANNOUNCE, 0, wire::MAX_CONTROL_FRAME_BYTES + 1 => false ; "announcement over its limit")]
    fn frame_must_fit_its_message(id: u8, scheme: u8, len: usize) -> bool {
        let (handler, _coordinator, mut transport) = build_protocol(test_config());
        let mut connection = connection(
            &handler,
            PeerId::with_last_byte(12),
            stream::pending::<BytesMut>(),
        );
        let mut frame = vec![0u8; len];
        frame[0] = id;
        frame[1] = scheme;

        let open = matches!(
            connection.on_inbound(BytesMut::from(&frame[..])),
            InboundAction::Continue
        );
        assert_eq!(transport.frames.try_recv().is_ok(), open);
        open
    }
}
