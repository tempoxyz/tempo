//! The `tempo/2` actor.
//!
//! The actor publishes certificates after marshal confirms they are durable. In
//! follow mode, it also chooses which peers send it certificates, and admits and
//! schedules those certificates for verification. It uses the runtime clock so
//! scheduling, timers and rate limits work in deterministic tests.
//!
//! A node pushes every certificate to at most [`MAX_PUSHED_PEERS`]
//! peers that asked with `Graft`, and announces the round to the others. A
//! follower grafts one peer, its parent. When a certificate that another peer
//! announced does not arrive within [`RESCUE_AFTER`], the follower asks the
//! announcer for it with `Get`. A parent that other peers are often faster
//! than is replaced by the peer that most often delivered first. [`Link`]
//! decides whether a certificate was asked for, and one that was not ends the
//! connection.
//!
//! Every peer that announced a round this node still lacks may be asked for
//! it, one peer per [`RESCUE_AFTER`]. Peers whose requests brought verified
//! certificates are asked first, so a peer that announces rounds and delivers
//! none of them does not keep the others from being asked. A parent that was
//! pruned for withholding or for being slow, and a peer that refused a graft,
//! is not grafted again for [`REGRAFT_AFTER`], also if it reconnects.
//!
//! A refusal does not end the wait for a round. A peer that refused a graft
//! is asked for the certificate it announced, and a peer that refused a
//! request is asked again [`ASK_AGAIN_AFTER`] later, for as long as it holds
//! a round this node lacks. A follower therefore reaches the latest round
//! also when no later round is announced.
//!
//! A node answers [`ANSWERS_PER_SECOND`] requests a second across all peers
//! and saves up as many while none arrive. The last answer it has is kept for
//! the peer that this limit has refused for longest, so that a peer whose
//! requests always arrive after those of others is still answered in its
//! turn. That peer keeps its place for [`ASKING_FOR`], which is long enough
//! for it to ask again over a slow link, and the answers this node earns
//! meanwhile go to the other peers.
//!
//! Peers are not trusted, and a round is only a claim until the driver has
//! verified its certificate. A claim changes what this node knows about the
//! peer that made it. Which peer is the parent, and whether a round still has
//! to be asked for, follow verified certificates only.
//!
//! The actor treats certificates as opaque beyond their round, so these rules
//! hold for every signature scheme.

use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    time::{Duration, SystemTime},
};

use alloy_primitives::{B256, B512, Bytes, Keccak256};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height, Round};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Quota, RateLimiter, Spawner, spawn_cell,
};
use futures::{FutureExt as _, future::BoxFuture};
use tempo_node::gossip_v2::{
    Delivery, Frame, PeerControl, PeerEvent, Session, TransportHandle, TransportSender, wire,
};
use tokio::{select, sync::mpsc};
use tracing::{debug, field};

use super::{
    CertificateError, CertificateMailbox, Marshal,
    ingress::Message,
    link::{Choked, Link, Source},
    metrics::{Metrics, Receipt},
};
use crate::utils::OptionFuture;

/// A peer has at most one outstanding `Get`. A newer push can answer it
/// in place of the queued certificate.
pub(super) const CERTIFICATE: Delivery = Delivery::Latest(0);
/// Announcements can advance independently of pushed certificates.
pub(super) const ANNOUNCE: Delivery = Delivery::Latest(1);

/// Peers this node pushes every certificate to.
///
/// This bounds the bytes a node sends per round. With one parent per follower,
/// certificates still reach 8 times more followers with every hop.
const MAX_PUSHED_PEERS: usize = 8;

/// How long a certificate may trail the first announcement of its round before
/// this node asks the announcer for it.
///
/// A certificate is thousands of times larger than its announcement and may
/// cross a continent, so a shorter wait would ask for certificates that are
/// about to arrive.
const RESCUE_AFTER: Duration = Duration::from_millis(300);

/// Rounds, among the last 32, that another peer delivered before the parent,
/// after which the parent is replaced.
const RESCUES_TO_REPLACE: u32 = 8;

/// Shortest time a parent is kept before it can be replaced for being slow,
/// and shortest time between two peers a node stops pushing to because it
/// refused another.
///
/// Both move load between peers. This keeps either side from moving it faster
/// than the other can settle.
const PARENT_TENURE: Duration = Duration::from_secs(30);

/// How long a peer has to answer a `Get`.
///
/// A peer that takes longer is left out until its answer arrives: it is
/// neither asked again nor grafted, and its announcements are ignored unless
/// it is the parent. A second `Get` would break the rules of [`Link`].
const ANSWER_WITHIN: Duration = Duration::from_secs(1);

/// Rounds that other peers deliver before a parent that has delivered none,
/// after which the parent is replaced without regard to [`PARENT_TENURE`].
const STRIKES: u8 = 3;

/// How long a pruned peer has to confirm with `Choke`.
///
/// This is the longest round trip a link may have. A connection with a longer
/// one is closed when a prune crosses it.
const CHOKE_WITHIN: Duration = Duration::from_secs(4);

/// How long a grafted peer has to push its first certificate, the time a
/// pruned peer has to confirm.
///
/// A graft takes a round trip to show. The parent announces the rounds it
/// publishes before the graft reaches it, and the first certificate it pushes
/// takes as long again to arrive.
const PUSH_WITHIN: Duration = CHOKE_WITHIN;

/// How long this node waits before it grafts a peer that refused it, stopped
/// pushing, or that it pruned for withholding or for being slow. Until then it
/// asks that peer for single certificates.
const REGRAFT_AFTER: Duration = Duration::from_secs(10);

/// Shortest time between two answers to the requests of one peer.
const ANSWER_EVERY: Duration = Duration::from_secs(1);

/// Requests answered per second across all peers, and the answers a node
/// saves up while no request takes them.
///
/// Saved answers let a node keep one for a peer that waits without answering
/// the others less. After a pause it can give this many answers at once
/// before it is back to one every [`ANSWER_INTERVAL`].
const ANSWERS_PER_SECOND: usize = 2;

/// Time in which a node earns one answer.
const ANSWER_INTERVAL: Duration = Duration::from_millis(1_000 / ANSWERS_PER_SECOND as u64);

/// How long this node waits before it asks a peer again that refused a
/// request and still holds a round this node lacks.
///
/// A peer answers one node at most every [`ANSWER_EVERY`], so asking sooner
/// would be refused again. Asking this often also keeps this node among the
/// peers the other side counts as asking, which is [`ASKING_FOR`].
const ASK_AGAIN_AFTER: Duration = ANSWER_EVERY;

/// How long after its last request a peer counts among the peers that share
/// [`ANSWERS_PER_SECOND`], and keeps its place among those that wait.
///
/// A refused peer asks again [`ASK_AGAIN_AFTER`] after the refusal reaches
/// it, and a request to another peer can put that off by [`RESCUE_AFTER`].
/// Its requests are therefore up to 1.3 seconds and a round trip apart. Six
/// seconds cover a round trip of [`CHOKE_WITHIN`], the longest a link may
/// have.
const ASKING_FOR: Duration = Duration::from_secs(6);

/// Hash of the scheme and the exact certificate bytes, used to match duplicate
/// peer slots.
///
/// Different certificates can name the same block. A key based on the block
/// would let a forged certificate suppress a valid certificate for that block.
type CertificateId = B256;

/// A slot's position in the ready queue.
///
/// Stable admission order prevents peer churn from repeatedly overtaking and
/// starving a candidate when verification capacity is exhausted. The actor
/// dispatches the smallest ticket first. New slots and released quarantines join
/// the back of the queue, while replacements and rate-limit waits preserve their
/// position.
type ReadyTicket = u128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Ready,
    Judging,
    NeedsScheme(Epoch),
}

/// A peer's current candidate or quarantined certificate.
struct Slot {
    certificate: wire::Certificate,
    id: CertificateId,
    receipt: Receipt,
    state: SlotState,
    ready_ticket: ReadyTicket,
}

struct Peer {
    /// Highest round this peer claimed to hold or this node sent it the
    /// certificate of.
    seen_round: Option<Round>,
    /// Highest round of the certificates this peer sent.
    sent_round: Option<Round>,
    /// Highest round this node announced to the peer.
    told_round: Option<Round>,
    /// Pending inbound certificate work, kept until it settles or the peer disconnects.
    slot: Option<Slot>,
    /// A certificate that followed the one in the slot while the driver judged
    /// that one or it waited for its epoch.
    ///
    /// The peer sent it and will not send it again, so dropping it would lose
    /// the round until a later one arrives. Of several the newest is kept,
    /// which bounds the memory to one more frame for each peer whose slot is
    /// locked.
    successor: Option<Successor>,
    /// What this node and the peer asked of each other.
    link: Link,
    /// Orders the peers this node pushes to by when it began.
    pushed_ticket: u64,
    /// When the peer last sent a request that a certificate could answer.
    asked_at: Option<SystemTime>,
    /// When this node last answered a request of the peer.
    answered_at: Option<SystemTime>,
    /// When the peer must have answered this node's request.
    answer_due: Option<SystemTime>,
    /// When the peer must have confirmed this node's prune.
    choke_due: Option<SystemTime>,
    /// Rounds whose certificate the driver verified from this peer before the
    /// parent delivered one, since the parent changed.
    firsts: u32,
    /// When to ask the peer for a round that it holds and this node still
    /// lacks. That is [`RESCUE_AFTER`] after the peer announced the round,
    /// at once after it refused a graft, and [`ASK_AGAIN_AFTER`] after it
    /// refused a request. The parent is pruned at this time, which is not
    /// before it had [`PUSH_WITHIN`] to push its first certificate.
    ask_at: Option<SystemTime>,
    /// Requests to the peer since the driver last verified a certificate it
    /// sent.
    misses: u32,
    /// When this node first refused a request of the peer only because the
    /// limit shared by all peers was spent. Kept until the peer is answered,
    /// is pushed to, or stops asking for [`ASKING_FOR`].
    waiting_since: Option<SystemTime>,
}

impl Peer {
    fn new() -> Self {
        Self {
            seen_round: None,
            sent_round: None,
            told_round: None,
            slot: None,
            successor: None,
            link: Link::default(),
            pushed_ticket: 0,
            asked_at: None,
            answered_at: None,
            answer_due: None,
            choke_due: None,
            firsts: 0,
            ask_at: None,
            misses: 0,
            waiting_since: None,
        }
    }

    fn has_seen(&self, round: Round) -> bool {
        self.seen_round.is_some_and(|seen| seen >= round)
    }

    fn observe(&mut self, round: Round) {
        debug_assert!(!self.has_seen(round));
        self.seen_round = Some(round);
    }

    /// Whether the peer left a request unanswered for longer than
    /// [`ANSWER_WITHIN`].
    fn is_silent(&self) -> bool {
        self.link.is_asked() && self.answer_due.is_none()
    }

    /// Whether a follower may graft this peer, or ask it for a certificate
    /// once it answered the last request.
    fn is_usable(&self) -> bool {
        self.link.is_idle() && !self.is_silent()
    }

    /// Whether a follower may ask this peer for a certificate now.
    fn is_askable(&self) -> bool {
        self.link.is_idle() && !self.link.is_asked()
    }

    /// Whether it is time to ask the peer for a round it holds and this node
    /// lacks.
    fn is_overdue(&self, now: SystemTime) -> bool {
        self.ask_at.is_some_and(|at| at <= now)
    }

    /// Whether the peer claims a round that this node has not verified and
    /// that the peer has not sent. A peer sends a certificate once, so asking
    /// it for one it sent brings nothing.
    fn holds_newer(&self, verified: Round) -> bool {
        self.seen_round
            .is_some_and(|seen| seen > verified && self.sent_round.is_none_or(|sent| seen > sent))
    }

    /// Whether the peer sent a request that a certificate could answer within
    /// the last [`ASKING_FOR`].
    fn is_asking(&self, now: SystemTime) -> bool {
        self.asked_at.is_some_and(|asked| asked + ASKING_FOR > now)
    }

    /// Offers a certificate if the peer has not seen its round or a later one.
    ///
    /// Returns `true` when the coordinator queue accepts the frame. Delivery to
    /// the connection is best effort and is not reported here. A failed
    /// enqueue does not advance `seen_round`, so a later call can try again.
    fn offer(
        &mut self,
        sender: &TransportSender,
        peer: Session,
        round: Round,
        frame: &Bytes,
    ) -> Result<bool, mpsc::error::TrySendError<Bytes>> {
        if self.has_seen(round) {
            return Ok(false);
        }

        sender.try_send(peer, CERTIFICATE, frame.clone())?;
        self.observe(round);
        Ok(true)
    }

    /// Announces a round if the peer has not seen it and was not told of it.
    ///
    /// Returns `true` when the coordinator queue accepts the frame. A failed
    /// enqueue does not advance `told_round`, so a later call can try again.
    fn tell(
        &mut self,
        sender: &TransportSender,
        peer: Session,
        round: Round,
        frame: &Bytes,
    ) -> Result<bool, mpsc::error::TrySendError<Bytes>> {
        if self.has_seen(round) || self.told_round.is_some_and(|told| told >= round) {
            return Ok(false);
        }

        sender.try_send(peer, ANNOUNCE, frame.clone())?;
        self.told_round = Some(round);
        Ok(true)
    }
}

/// Latest certificate with a block stored locally, encoded once per use.
struct Published {
    round: Round,
    /// The frame carrying the certificate.
    certificate: Bytes,
    /// The frame announcing the round.
    announce: Bytes,
}

/// The peer a follower asked to push every certificate.
struct Parent {
    peer: Session,
    since: SystemTime,
    /// One bit per round whose certificate the driver verified while this peer
    /// was the parent, newest lowest. A set bit is a round another peer
    /// delivered first.
    rescued: u32,
    /// Whether the driver verified a certificate this peer delivered before
    /// every other peer.
    delivered: bool,
    /// Whether this peer pushed a certificate since it was grafted, which
    /// shows that the graft reached it.
    pushed: bool,
}

/// A certificate the driver is judging.
struct Pending {
    peer: Session,
    round: Round,
    id: CertificateId,
    receipt: Receipt,
}

type PendingJudgement = (Pending, Option<eyre::Result<(), CertificateError>>);

/// The newest certificate a peer sent while its previous one was being judged
/// or waited for its epoch.
struct Successor {
    certificate: wire::Certificate,
    id: CertificateId,
    receipt: Receipt,
}

/// Everything the actor sends out: frames to peers, closed connections,
/// reputation changes and metrics.
///
/// Kept apart from the peer map so that a handler can call it while it holds
/// a peer's state.
struct Outbox<P> {
    sender: TransportSender,
    peer_control: P,
    metrics: Metrics,
}

impl<P: PeerControl> Outbox<P> {
    /// Queues a request for `peer`.
    ///
    /// A request that cannot be queued leaves the two sides with different
    /// views of the link, so the connection is closed and both start over.
    fn send(&self, peer: Session, message: &wire::Message) -> bool {
        let frame = wire::encode(message);
        let sent = self.sender.try_send(peer, Delivery::Ordered, frame).is_ok();
        if !sent {
            self.metrics.relay_dropped.inc();
            self.disconnect(peer);
        }
        sent
    }

    fn penalize(&self, peer: Session) {
        self.peer_control.penalize(peer.peer_id);
        self.metrics.penalties.inc();
    }

    /// Closes the connection behind `peer` and leaves the peer's reputation
    /// alone. The peer may connect again, and a connection it has already
    /// replaced this one with stays up.
    fn disconnect(&self, peer: Session) {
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
    let quota = Quota::per_second(verify_rate);
    let limiter_context = context.child("verify_limiter");
    let info = epoch_strategy
        .containing(finalized_floor)
        .expect("fixed epoch strategy supports every height");
    let latest_processed_epoch = if info.last() == finalized_floor {
        info.epoch().next()
    } else {
        info.epoch()
    };

    Actor {
        verify_limiter: RateLimiter::direct_with_clock(quota, limiter_context),
        context: ContextCell::new(context),
        ingest,
        epoch_strategy,
        driver,
        marshal,
        mailbox,
        control: transport.control,
        frames: transport.frames,
        latest_processed_epoch,
        peers: BTreeMap::new(),
        regraft_at: BTreeMap::new(),
        latest: None,
        pending: OptionFuture::none(),
        deferred: false,
        budget_wakeup: OptionFuture::none(),
        latest_verified_round: Round::zero(),
        next_ready_ticket: 0,
        parent: None,
        rescued_at: None,
        delivered_round: Round::zero(),
        answers_full_at: SystemTime::UNIX_EPOCH,
        next_pushed_ticket: 0,
        rotated_at: None,
        deadline: OptionFuture::none(),
        deadline_at: None,
        outbox: Outbox {
            sender: transport.sender,
            peer_control,
            metrics,
        },
    }
}

pub(crate) struct Actor<TContext: Clock, K, P, M = crate::alias::marshal::Mailbox> {
    context: ContextCell<TContext>,
    /// See [`Config::ingest`].
    ingest: bool,
    /// See [`Config::epoch_strategy`].
    epoch_strategy: FixedEpocher,
    /// See [`Config::driver`].
    driver: K,
    /// See [`Config::marshal`].
    marshal: M,
    mailbox: mpsc::UnboundedReceiver<Message>,
    /// Peer lifecycle events from the transport.
    control: mpsc::UnboundedReceiver<PeerEvent>,
    /// Inbound frames from the transport.
    frames: mpsc::Receiver<Frame>,

    /// Keying peer state by session keeps queued frames and pending judgements
    /// from being attributed to a reconnect with the same peer ID.
    ///
    /// Publication and scheduling scan every entry, so the actor relies on the
    /// RLPx network's peer limit to keep this map small. The map is ordered so
    /// that a run repeats exactly under the deterministic runtime.
    peers: BTreeMap<Session, Peer>,
    /// When a peer that refused a graft or was pruned may be grafted again, by
    /// peer ID so that a reconnect does not clear it.
    ///
    /// Entries are dropped once they are over, so the map holds the peers
    /// that parted within the last [`REGRAFT_AFTER`].
    regraft_at: BTreeMap<B512, SystemTime>,
    latest: Option<Published>,

    pending: OptionFuture<BoxFuture<'static, PendingJudgement>>,
    /// Whether a certificate has waited for its epoch since this node last
    /// followed up what its peers hold.
    ///
    /// During the wait this node asks no peer for anything, so the rounds
    /// that peers announce meanwhile are followed up once the wait is over.
    deferred: bool,
    budget_wakeup: OptionFuture<futures::future::BoxFuture<'static, ()>>,

    /// Highest verified round learned from driver judgment or a durable marshal tip.
    latest_verified_round: Round,
    /// Highest epoch whose scheme is available from processed boundary blocks.
    latest_processed_epoch: Epoch,
    /// Next available ticket to assign to a slot.
    next_ready_ticket: ReadyTicket,

    /// The peer this follower asked to push every certificate.
    parent: Option<Parent>,
    /// When this follower last asked a peer for a single certificate.
    rescued_at: Option<SystemTime>,
    /// Highest round of a certificate that a peer delivered and the driver
    /// verified. A round that a peer only claims never moves it.
    delivered_round: Round,
    /// When this node has saved up [`ANSWERS_PER_SECOND`] answers again. Every
    /// answer puts that off by [`ANSWER_INTERVAL`].
    answers_full_at: SystemTime,
    /// Next available ticket to assign to a peer this node starts pushing to.
    next_pushed_ticket: u64,
    /// When this node last stopped pushing to a peer to make room.
    rotated_at: Option<SystemTime>,
    /// Wakes the actor at `deadline_at`.
    deadline: OptionFuture<BoxFuture<'static, ()>>,
    /// The earliest time at which a request or an awaited certificate is overdue.
    deadline_at: Option<SystemTime>,

    verify_limiter: RateLimiter<TContext>,
    outbox: Outbox<P>,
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

                (pending, result) = &mut self.pending => {
                    self.pending = OptionFuture::none();
                    self.on_judged(pending, result);
                    self.try_dispatch();
                }

                _ = (&mut self.budget_wakeup).fuse() => {
                    self.budget_wakeup = OptionFuture::none();
                    self.try_dispatch();
                }

                _ = (&mut self.deadline).fuse() => {
                    self.deadline = OptionFuture::none();
                    self.deadline_at = None;
                    self.on_deadline();
                }

                Some(event) = self.control.recv() => self.on_peer(event),

                Some(message) = self.mailbox.recv() => self.on_message(message).await,

                Some(frame) = self.frames.recv() => self.on_frame(frame),
            }

            // The certificates that waited are judged first, so that only
            // the rounds they leave open are asked for.
            if self.deferred && self.pending.is_none() && !self.is_behind() {
                self.deferred = false;
                self.resume();
            }
        }
    }

    fn on_peer(&mut self, event: PeerEvent) {
        match event {
            PeerEvent::Up(peer) => {
                if self.peers.contains_key(&peer) {
                    return;
                }

                let mut state = Peer::new();

                if let Some(latest) = &self.latest {
                    match state.tell(&self.outbox.sender, peer, latest.round, &latest.announce) {
                        Ok(true) => {
                            self.outbox.metrics.relayed.inc();
                        }
                        Ok(false) => {}
                        Err(_) => {
                            self.outbox.metrics.relay_dropped.inc();
                        }
                    }
                }

                self.peers.insert(peer, state);
                self.outbox.metrics.peers.set(self.peers.len() as i64);
            }
            PeerEvent::Down(peer) => {
                if self.peers.remove(&peer).is_some() {
                    if self.parent.take_if(|parent| parent.peer == peer).is_some() {
                        debug!(peer = %peer.peer_id, "parent disconnected");
                        self.outbox.metrics.parent_changed(false);
                    }
                    self.outbox.metrics.peers.set(self.peers.len() as i64);
                    self.update_slot_metrics();
                    self.update_pushing_metric();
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
            wire::Message::Finalization(certificate) => self.on_certificate(peer, certificate),
            wire::Message::Announce(round) => self.on_announce(peer, round),
            wire::Message::Choke => self.on_choke(peer),
            wire::Message::Get { after } => self.on_get(peer, after),
            wire::Message::Graft => self.on_graft(peer),
            wire::Message::Prune => self.on_prune(peer),
        }
    }

    fn on_certificate(&mut self, peer: Session, certificate: wire::Certificate) {
        let round = certificate.round();
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");

        let source = if self.ingest {
            state.link.on_certificate()
        } else {
            None
        };
        // A validator asks for nothing. A certificate that was not asked for
        // closes the connection and leaves the peer's reputation alone.
        let Some(source) = source else {
            self.outbox.metrics.unsolicited.inc();
            self.outbox.disconnect(peer);
            return;
        };
        state.answer_due = None;
        if source == Source::Push
            && let Some(parent) = self.parent.as_mut().filter(|parent| parent.peer == peer)
        {
            parent.pushed = true;
        }
        let receipt = self.outbox.metrics.received(source, round);

        if state.sent_round.is_some_and(|sent| sent >= round) {
            self.outbox.metrics.dropped_replay.inc();
            self.schedule_rescue();
            return;
        }
        // The peer delivered what it announced. A certificate from any other
        // peer ends the wait only once it is verified, so that a forged one
        // cannot stop this node from asking the announcer.
        if state.seen_round.is_none_or(|seen| seen <= round) {
            state.ask_at = None;
        }
        state.sent_round = Some(round);
        state.seen_round = state.seen_round.max(Some(round));
        self.schedule_rescue();

        if round <= self.latest_verified_round {
            self.outbox.metrics.dropped_stale.inc();
            return;
        }

        let mut hasher = Keccak256::new();
        hasher.update([certificate.scheme() as u8]);
        hasher.update(certificate.finalization());
        let id = hasher.finalize();

        // A higher-round replacement keeps the slot's ticket because the ticket
        // tracks how long the peer has waited, not the age of the certificate.
        //
        // Once verification starts, the certificate is locked until it is
        // settled or removed. This prevents a peer from replacing a quarantined
        // certificate before the missing scheme arrives and verification can retry.
        //
        // A certificate that arrives while the previous one is locked waits
        // for it to settle. The peer counts it as sent and would not send it
        // again, and no later round may follow to replace it.
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        let inserted = match state.slot.as_mut() {
            Some(current) => {
                if current.state != SlotState::Ready {
                    let successor = Successor {
                        certificate,
                        id,
                        receipt,
                    };
                    if state.successor.replace(successor).is_some() {
                        self.outbox.metrics.dropped_locked_replacement.inc();
                    }
                    return;
                }

                current.certificate = certificate;
                current.id = id;
                current.receipt = receipt;
                // Older than the certificate that now fills the slot.
                state.successor = None;
                false
            }
            None => {
                let ready_ticket = Self::issue_ready_ticket(&mut self.next_ready_ticket);
                state.slot = Some(Slot {
                    certificate,
                    id,
                    receipt,
                    state: SlotState::Ready,
                    ready_ticket,
                });
                true
            }
        };

        if inserted {
            self.update_slot_metrics();
        }
        self.try_dispatch();
    }

    /// Records that the driver verified a certificate for `round` that `peer`
    /// delivered, and judges the parent by it.
    fn on_delivered(&mut self, peer: Session, round: Round) {
        if round <= self.delivered_round {
            return;
        }
        self.delivered_round = round;

        let Some(parent) = &mut self.parent else {
            return;
        };
        let rescued = parent.peer != peer;
        parent.rescued = parent.rescued << 1 | u32::from(rescued);
        if !rescued {
            parent.delivered = true;
            return;
        }
        if let Some(state) = self.peers.get_mut(&peer) {
            state.firsts = state.firsts.saturating_add(1);
        }
        self.replace_slow_parent();
    }

    fn on_announce(&mut self, peer: Session, round: Round) {
        if !self.ingest {
            return;
        }

        let now = self.context.current();
        let behind = self.is_behind();
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        if state.has_seen(round) {
            self.outbox.metrics.dropped_replay.inc();
            return;
        }
        state.observe(round);

        if round <= self.latest_verified_round {
            self.outbox.metrics.dropped_stale.inc();
            return;
        }
        // While a certificate waits for its epoch, newer ones would wait too.
        // A silent parent is still heard, so that it is pruned for announcing.
        if behind || (state.is_silent() && !state.link.is_grafted()) {
            return;
        }

        self.outbox.metrics.announced(round, peer.peer_id, now);
        self.follow_up(peer, now);
    }

    /// Follows up a round that `peer` holds and this node lacks: grafts the
    /// peer if this node has no parent, and otherwise arranges to ask it.
    fn follow_up(&mut self, peer: Session, now: SystemTime) {
        let state = self.peers.get(&peer).expect("the peer is connected");
        let graftable = state.is_usable() && self.may_graft(peer.peer_id, now);
        if self.parent.is_none() && graftable {
            self.graft(peer, now);
            return;
        }

        // Give the certificate time to follow before asking the announcer for
        // it. The time counts from the first announcement this node has not
        // followed up, so that a peer that announces again does not put off
        // being asked.
        //
        // The parent announces only while it does not push. Until its first
        // push arrives, a graft that has not reached it explains that, and
        // the parent has [`PUSH_WITHIN`] from the graft for the certificate
        // to follow. After that, and once it has pushed, the parent is pruned
        // like any announcer is asked.
        let awaited = self
            .parent
            .as_ref()
            .filter(|parent| parent.peer == peer && !parent.pushed)
            .map(|parent| parent.since + PUSH_WITHIN);
        let state = self.peers.get_mut(&peer).expect("the peer is connected");
        let at = (now + RESCUE_AFTER).max(awaited.unwrap_or(now));
        state.ask_at = Some(state.ask_at.map_or(at, |earlier| earlier.min(at)));
        self.schedule_rescue();
    }

    /// Follows up the rounds that peers hold and this node lacks, once no
    /// certificate waits for its epoch any more.
    ///
    /// During the wait this node set aside what peers announced and dropped
    /// the requests that were due, and it pruned its parent. No later round
    /// may be announced, so nothing else would have it ask for those rounds.
    ///
    /// A peer grafted since the wait ended pushes what it holds, and what it
    /// announced before does not count against it.
    fn resume(&mut self) {
        let now = self.context.current();
        let verified = self.latest_verified_round;
        let holders: Vec<Session> = self
            .peers
            .iter()
            .filter(|(_, state)| {
                state.holds_newer(verified) && state.link.is_idle() && !state.is_silent()
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in holders {
            self.follow_up(peer, now);
        }
    }

    /// Asks `peer` to push every certificate and makes it the parent.
    fn graft(&mut self, peer: Session, now: SystemTime) {
        if !self.outbox.send(peer, &wire::Message::Graft) {
            return;
        }
        let state = self
            .peers
            .get_mut(&peer)
            .expect("grafted peer is connected");
        state.link.graft();
        // What the peer announced before does not count against it as a
        // parent.
        state.ask_at = None;
        self.parent = Some(Parent {
            peer,
            since: now,
            rescued: 0,
            delivered: false,
            pushed: false,
        });
        debug!(peer = %peer.peer_id, "grafted parent");
        self.outbox.metrics.grafts.inc();
        self.outbox.metrics.parent_changed(true);
    }

    /// Asks the parent to stop pushing and leaves this node without a parent.
    fn prune_parent(&mut self, now: SystemTime) {
        let Some(parent) = self.parent.take() else {
            return;
        };
        self.outbox.metrics.parent_changed(false);
        if !self.outbox.send(parent.peer, &wire::Message::Prune) {
            return;
        }
        let state = self
            .peers
            .get_mut(&parent.peer)
            .expect("the parent is connected");
        state.link.prune();
        let due = now + CHOKE_WITHIN;
        state.choke_due = Some(due);
        self.arm(due);
        debug!(peer = %parent.peer.peer_id, "pruned parent");
        self.outbox.metrics.prunes.inc();
    }

    fn on_choke(&mut self, peer: Session) {
        if !self.ingest {
            return;
        }

        let now = self.context.current();
        let verified = self.latest_verified_round;
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        let lacking = state.holds_newer(verified);
        let grafted = !state.link.is_idle();
        match state.link.on_choke() {
            Choked::Get => {
                state.answer_due = None;
                // The peer was busy. No later round may be announced, so the
                // request is repeated once the peer can answer it. A peer
                // grafted since the request pushes the certificate instead.
                if lacking && !grafted {
                    state.ask_at = Some(now + ASK_AGAIN_AFTER);
                }
            }
            Choked::Graft => {
                // The certificate that the peer announced and would have
                // pushed is asked for instead.
                if lacking {
                    state.ask_at = Some(now);
                }
                self.defer_graft(peer.peer_id, now);
                if self.parent.take_if(|parent| parent.peer == peer).is_some() {
                    self.outbox.metrics.parent_changed(false);
                }
                debug!(peer = %peer.peer_id, "peer refused graft or stopped pushing");
                self.outbox.metrics.choked.inc();
            }
            Choked::Prune => state.choke_due = None,
            Choked::Nothing => {}
        }
        self.schedule_rescue();
    }

    fn on_graft(&mut self, peer: Session) {
        let pushed = self
            .peers
            .values()
            .filter(|state| state.link.is_pushing())
            .count();
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        if state.link.is_pushing() {
            return;
        }

        if pushed >= MAX_PUSHED_PEERS {
            debug!(peer = %peer.peer_id, "refused graft");
            self.outbox.metrics.grafts_refused.inc();
            self.outbox.send(peer, &wire::Message::Choke);
            self.rotate();
            return;
        }

        debug!(peer = %peer.peer_id, "accepted graft");
        state.link.push();
        state.waiting_since = None;
        state.pushed_ticket = self.next_pushed_ticket;
        self.next_pushed_ticket += 1;
        if let Some(latest) = &self.latest {
            match state.offer(&self.outbox.sender, peer, latest.round, &latest.certificate) {
                Ok(true) => {
                    self.outbox.metrics.relayed.inc();
                }
                Ok(false) => {}
                Err(_) => {
                    self.outbox.metrics.relay_dropped.inc();
                }
            }
        }
        self.update_pushing_metric();
    }

    /// Stops pushing to the peer this node has pushed to longest, so that a
    /// node with more askers than room serves each of them some of the time.
    fn rotate(&mut self) {
        let now = self.context.current();
        if self
            .rotated_at
            .is_some_and(|rotated| rotated + PARENT_TENURE > now)
        {
            return;
        }
        let Some(oldest) = self
            .peers
            .iter()
            .filter(|(_, state)| state.link.is_pushing())
            .min_by_key(|(_, state)| state.pushed_ticket)
            .map(|(peer, _)| *peer)
        else {
            return;
        };
        self.rotated_at = Some(now);
        self.stop_pushing(oldest);
    }

    fn on_prune(&mut self, peer: Session) {
        self.stop_pushing(peer);
    }

    /// Stops pushing to `peer` and tells it so, unless it was already told.
    fn stop_pushing(&mut self, peer: Session) {
        let state = self.peers.get_mut(&peer).expect("peer is connected");
        if state.link.stop() {
            debug!(peer = %peer.peer_id, "stopped pushing");
            self.outbox.send(peer, &wire::Message::Choke);
            self.update_pushing_metric();
        }
    }

    fn on_get(&mut self, peer: Session, after: Round) {
        let now = self.context.current();
        let state = self
            .peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        // The peer receives every certificate anyway.
        if state.link.is_pushing() {
            return;
        }

        // A certificate the peer holds, or was already sent, answers nothing.
        let newer = self
            .latest
            .as_ref()
            .filter(|latest| latest.round > after && !state.has_seen(latest.round));
        // A peer that stopped asking, or holds what this node has, gives up
        // its place among the peers that wait.
        if newer.is_none() || !state.is_asking(now) {
            state.waiting_since = None;
        }
        if newer.is_some() {
            state.asked_at = Some(now);
        }

        // The answers this node has saved up. Each one it gave since it had
        // them all takes [`ANSWER_INTERVAL`] to earn back.
        let missing = self
            .answers_full_at
            .duration_since(now)
            .unwrap_or_default()
            .as_nanos()
            .div_ceil(ANSWER_INTERVAL.as_nanos()) as usize;
        let saved = ANSWERS_PER_SECOND.saturating_sub(missing);

        // The answers are shared equally between the peers that ask. First
        // come, first served would let the peers that ask most often take
        // every answer.
        let asking = self
            .peers
            .values()
            .filter(|state| state.is_asking(now))
            .count();
        let every =
            ANSWER_EVERY.max(Duration::from_secs(asking as u64) / ANSWERS_PER_SECOND as u32);
        let is_due = |state: &Peer| {
            state
                .answered_at
                .is_none_or(|answered| answered + every <= now)
        };
        let due = is_due(&self.peers[&peer]);

        // Equal shares do not decide who is answered when more peers are due
        // than there are answers. The peers whose requests arrive first would
        // take every answer, and a peer on a slower link none. The last answer
        // this node has therefore goes to the peer that has been due and
        // refused for longest, when that peer asks. Until then the others are
        // answered from what this node earns, so the wait costs no answer.
        // Ties go to the smaller key so that a run repeats exactly.
        let first_in_line = self
            .peers
            .iter()
            .filter(|(_, state)| state.is_asking(now) && is_due(state))
            .filter_map(|(peer, state)| Some((state.waiting_since?, *peer)))
            .min()
            .map(|(_, peer)| peer);
        let kept_for_another = first_in_line.is_some_and(|first| first != peer);
        let allowed = due && saved > usize::from(kept_for_another);

        if let Some(latest) = newer.filter(|_| allowed)
            && self
                .outbox
                .sender
                .try_send(peer, CERTIFICATE, latest.certificate.clone())
                .is_ok()
        {
            let state = self
                .peers
                .get_mut(&peer)
                .expect("on_frame checked that the peer is connected");
            state.seen_round = state.seen_round.max(Some(latest.round));
            state.answered_at = Some(now);
            state.waiting_since = None;
            self.answers_full_at = self.answers_full_at.max(now) + ANSWER_INTERVAL;
            self.outbox.metrics.requests_answered.inc();
            return;
        }

        // The peer's turn had come and only the shared limit refused it. It
        // keeps the time of its first such refusal while it keeps asking.
        if newer.is_some() && due {
            let state = self
                .peers
                .get_mut(&peer)
                .expect("on_frame checked that the peer is connected");
            state.waiting_since.get_or_insert(now);
        }

        // Every request is answered, so the peer knows not to wait.
        self.outbox.metrics.requests_refused.inc();
        self.outbox.send(peer, &wire::Message::Choke);
    }

    /// Wakes the actor at `at` unless it already wakes earlier.
    fn arm(&mut self, at: SystemTime) {
        if self.deadline_at.is_some_and(|armed| armed <= at) {
            return;
        }
        self.deadline_at = Some(at);
        self.deadline.replace(self.context.sleep_until(at).boxed());
    }

    fn on_deadline(&mut self) {
        let now = self.context.current();

        for (peer, state) in &mut self.peers {
            // The request stays open on the link, which leaves the peer out
            // until it answers.
            if state.answer_due.take_if(|due| *due <= now).is_some() {
                self.outbox.metrics.requests_unanswered.inc();
            }
            // The peer kept the right to push after it was told to stop.
            if state.choke_due.take_if(|due| *due <= now).is_some() {
                self.outbox.disconnect(*peer);
            }
        }

        self.rescue(now);

        let next = self
            .peers
            .values()
            .flat_map(|state| [state.answer_due, state.choke_due])
            .chain([self.rescue_at()])
            .flatten()
            .min();
        if let Some(next) = next {
            self.arm(next);
        }
    }

    /// Asks for a certificate that did not follow its announcement.
    ///
    /// Every peer that announced a round this node still lacks is asked for it
    /// [`RESCUE_AFTER`] later, unless the certificate arrived. A peer that
    /// refused a request is asked again [`ASK_AGAIN_AFTER`] later. One peer
    /// is asked per [`RESCUE_AFTER`], so that a round several peers announced
    /// is fetched once if the first of them delivers it.
    ///
    /// The peer with the fewest requests since it last delivered goes first,
    /// and among equals the one that has waited longest. A peer that announces
    /// rounds and delivers none of them is asked after the others and cannot
    /// keep them from being asked.
    fn rescue(&mut self, now: SystemTime) {
        // Certificates of later rounds would wait for the same epoch.
        if self.is_behind() {
            for state in self.peers.values_mut() {
                state.ask_at = None;
            }
            return;
        }

        // The parent announced instead of pushing.
        if let Some(parent) = self.parent.as_ref().map(|parent| parent.peer)
            && self
                .peers
                .get(&parent)
                .is_some_and(|state| state.is_overdue(now))
        {
            self.defer_graft(parent.peer_id, now);
            self.prune_parent(now);
        }

        if self
            .rescued_at
            .is_some_and(|rescued| rescued + RESCUE_AFTER > now)
        {
            return;
        }
        // Ties go to the smaller key so that a run repeats exactly.
        let Some(peer) = self
            .peers
            .iter()
            .filter(|(_, state)| state.is_overdue(now) && state.is_askable())
            .min_by_key(|(peer, state)| (state.misses, state.ask_at, **peer))
            .map(|(peer, _)| *peer)
        else {
            return;
        };

        // A peer is asked once for what it announced, also if the request
        // cannot be queued. Only its refusal has it asked again.
        let state = self.peers.get_mut(&peer).expect("the peer was just found");
        state.ask_at = None;
        let after = self.latest_verified_round;
        if !self.outbox.send(peer, &wire::Message::Get { after }) {
            return;
        }
        state.link.get();
        let due = now + ANSWER_WITHIN;
        state.answer_due = Some(due);
        // The request counts against the peer until the driver verifies a
        // certificate it sent. A refusal, no answer, and a certificate that is
        // stale or already known all leave it counted.
        state.misses = state.misses.saturating_add(1);
        self.rescued_at = Some(now);
        self.arm(due);
        debug!(peer = %peer.peer_id, %after, "requested late certificate");
        self.outbox.metrics.rescues.inc();
    }

    /// Wakes the actor when [`Self::rescue`] next has something to do.
    ///
    /// That changes when a peer announces a round or refuses, and when a peer
    /// answers and can be asked for what it announced since.
    fn schedule_rescue(&mut self) {
        if let Some(at) = self.rescue_at() {
            self.arm(at);
        }
    }

    /// The earliest time at which [`Self::rescue`] has something to do.
    fn rescue_at(&self) -> Option<SystemTime> {
        let parent = self.parent.as_ref().map(|parent| parent.peer);
        let spaced = self.rescued_at.map(|rescued| rescued + RESCUE_AFTER);
        self.peers
            .iter()
            .filter_map(|(peer, state)| {
                let due = state.ask_at?;
                if parent == Some(*peer) {
                    Some(due)
                } else if state.is_askable() {
                    Some(spaced.map_or(due, |spaced| due.max(spaced)))
                } else {
                    None
                }
            })
            .min()
    }

    /// Keeps `peer` from being grafted for [`REGRAFT_AFTER`], under any of its
    /// sessions.
    fn defer_graft(&mut self, peer: B512, now: SystemTime) {
        self.regraft_at.retain(|_, at| *at > now);
        self.regraft_at.insert(peer, now + REGRAFT_AFTER);
    }

    fn may_graft(&self, peer: B512, now: SystemTime) -> bool {
        self.regraft_at.get(&peer).is_none_or(|at| *at <= now)
    }

    /// Replaces a parent that other peers were faster than too often with the
    /// peer that most often delivered first.
    fn replace_slow_parent(&mut self) {
        let now = self.context.current();
        let Some(parent) = &self.parent else {
            return;
        };
        let rescued = parent.rescued.count_ones();
        let slow = rescued >= RESCUES_TO_REPLACE && parent.since + PARENT_TENURE <= now;
        // A parent that has delivered nothing has no claim to be kept.
        let dead = !parent.delivered && rescued >= u32::from(STRIKES);
        if !slow && !dead {
            return;
        }

        // Ties go to the smaller key so that a run repeats exactly.
        let Some(replacement) = self
            .peers
            .iter()
            .filter(|(peer, state)| {
                **peer != parent.peer
                    && state.firsts > 0
                    && state.is_usable()
                    && self.may_graft(peer.peer_id, now)
            })
            .max_by(|(a_peer, a), (b_peer, b)| a.firsts.cmp(&b.firsts).then(b_peer.cmp(a_peer)))
            .map(|(peer, _)| *peer)
        else {
            return;
        };

        let replaced = parent.peer.peer_id;
        self.defer_graft(replaced, now);
        self.prune_parent(now);
        self.graft(replacement, now);
        for state in self.peers.values_mut() {
            state.firsts = 0;
        }
        debug!(
            peer = %replacement.peer_id,
            %replaced,
            rescued,
            "replaced slow parent",
        );
        self.outbox.metrics.parent_changes.inc();
    }

    /// Whether a certificate waits for the scheme of an epoch this node has not
    /// reached. Certificates of later rounds would wait for it too.
    fn is_behind(&self) -> bool {
        self.peers.values().any(|state| {
            state
                .slot
                .as_ref()
                .is_some_and(|slot| matches!(slot.state, SlotState::NeedsScheme(_)))
        })
    }

    async fn on_message(&mut self, message: Message) {
        match message {
            Message::FinalizedTip { round, height } => {
                let Some(certificate) = self.marshal.get_finalization(height).await else {
                    debug!(%height, "finalized tip is missing its persisted certificate");
                    return;
                };
                debug_assert_eq!(round, certificate.round());
                self.advance_latest_verified_round(round);
                // The tip may have freed a slot for the certificate that
                // followed a stale one.
                self.try_dispatch();
                self.publish(certificate);
            }
            Message::FinalizedBlock { height } => {
                let info = self
                    .epoch_strategy
                    .containing(height)
                    .expect("fixed epoch strategy supports every height");
                if info.last() == height {
                    let installed = info.epoch().next();
                    if installed > self.latest_processed_epoch {
                        self.latest_processed_epoch = installed;
                        self.release_quarantines(installed);
                    }
                }
            }
        }
    }

    fn publish(&mut self, certificate: wire::Certificate) {
        let round = certificate.round();
        // Keep one publication for the latest round. Repeating that round
        // retries only peers whose coordinator enqueue failed because `offer`
        // and `tell` skip attempts accepted by the coordinator. Reuse the cached
        // bytes so another certificate for the same round cannot replace what
        // we advertised.
        if let Some(latest) = &self.latest {
            if latest.round > round {
                return;
            }
            if latest.round == round {
                self.relay();
                return;
            }
        }

        debug!(%round, "published certificate");
        self.latest = Some(Published {
            round,
            certificate: wire::encode(&wire::Message::Finalization(certificate)),
            announce: wire::encode(&wire::Message::Announce(round)),
        });
        self.relay();
    }

    /// Releases live quarantines covered by a processed epoch boundary.
    fn release_quarantines(&mut self, available: Epoch) {
        let mut releasable: Vec<(ReadyTicket, Session, Epoch)> = self
            .peers
            .iter()
            .filter_map(|(peer, state)| {
                let slot = state.slot.as_ref()?;
                match slot.state {
                    SlotState::NeedsScheme(epoch) if epoch <= available => {
                        Some((slot.ready_ticket, *peer, epoch))
                    }
                    _ => None,
                }
            })
            .collect();
        releasable.sort_unstable_by_key(|(ticket, peer, _)| (*ticket, *peer));
        let released = !releasable.is_empty();

        for (_, peer, epoch) in releasable {
            let ready_ticket = Self::issue_ready_ticket(&mut self.next_ready_ticket);
            let slot = self
                .peers
                .get_mut(&peer)
                .and_then(|state| state.slot.as_mut())
                .expect("selected quarantine has a slot");

            debug!(
                peer = %peer.peer_id,
                %epoch,
                %available,
                round = %slot.certificate.round(),
                "releasing quarantined certificate after processing its epoch boundary",
            );
            slot.state = SlotState::Ready;
            slot.ready_ticket = ready_ticket;
        }
        self.update_slot_metrics();
        if released {
            self.try_dispatch();
        }
    }

    /// Advances verified progress and removes slots that it makes stale.
    fn advance_latest_verified_round(&mut self, round: Round) {
        if round <= self.latest_verified_round {
            return;
        }

        self.latest_verified_round = round;
        self.outbox
            .metrics
            .latest_verified_epoch
            .set(round.epoch().get() as i64);
        self.outbox
            .metrics
            .latest_verified_view
            .set(round.view().get() as i64);

        // Verified progress settles pending work from every peer at this round or below.
        let mut waited = Vec::new();
        for (peer, state) in &mut self.peers {
            if let Some(slot) = &state.slot
                && slot.certificate.round() <= round
            {
                // No judgement will settle a certificate that waited for its
                // epoch, so the one that followed it is queued here. The one
                // that followed a certificate being judged waits for that
                // judgement.
                if matches!(slot.state, SlotState::NeedsScheme(_)) {
                    waited.push(*peer);
                }
                state.slot = None;
            }
            // What the peer announced is verified.
            if state.seen_round.is_none_or(|seen| seen <= round) {
                state.ask_at = None;
            }
        }
        for peer in waited {
            let successor = self
                .peers
                .get_mut(&peer)
                .and_then(|state| state.successor.take());
            self.promote(peer, successor);
        }
        self.update_slot_metrics();
    }

    /// Starts the next fair judgement if the budget allows it.
    ///
    /// This runs only when ready work changes or dispatch capacity becomes
    /// available, keeping the linear candidate scan off unrelated frame paths.
    ///
    /// A rate-limit miss leaves ready order unchanged. Since a waiting slot emits
    /// no event, a wakeup retries it when the budget replenishes.
    fn try_dispatch(&mut self) {
        if !self.pending.is_none() || !self.budget_wakeup.is_none() {
            return;
        }

        let Some(peer) = self.next_candidate() else {
            return;
        };

        if let Err(not_until) = self.verify_limiter.check() {
            self.outbox.metrics.shed.inc();
            let wait = not_until.wait_time_from(self.context.current());
            self.budget_wakeup.replace(self.context.sleep(wait).boxed());
            return;
        }

        let (pending, certificate) = {
            let slot = self
                .peers
                .get_mut(&peer)
                .and_then(|state| state.slot.as_mut())
                .expect("selected peer has a slot");
            debug_assert_eq!(slot.state, SlotState::Ready);
            slot.state = SlotState::Judging;
            let round = slot.certificate.round();

            (
                Pending {
                    peer,
                    round,
                    id: slot.id,
                    receipt: slot.receipt,
                },
                slot.certificate.clone(),
            )
        };

        let receiver = self.driver.process_certificate(certificate);
        self.pending
            .replace(async move { (pending, receiver.await.ok()) }.boxed());

        self.outbox.metrics.dispatched.inc();
    }

    /// Picks the ready peer that has waited longest.
    ///
    /// The actor does not select the highest round because the value is not yet
    /// verified. A peer could claim a large round and starve all other peers.
    fn next_candidate(&self) -> Option<Session> {
        self.peers
            .iter()
            .filter_map(|(peer, state)| {
                let slot = state.slot.as_ref()?;
                (slot.state == SlotState::Ready).then_some((slot.ready_ticket, *peer))
            })
            .min()
            .map(|(_, peer)| peer)
    }

    fn issue_ready_ticket(next_ready_ticket: &mut ReadyTicket) -> ReadyTicket {
        let ticket = *next_ready_ticket;
        *next_ready_ticket = ticket.checked_add(1).expect("ready ticket space exhausted");
        ticket
    }

    fn on_judged(&mut self, pending: Pending, result: Option<eyre::Result<(), CertificateError>>) {
        // Kept only if this judgement shows the session to deliver valid
        // certificates or leaves that open.
        let successor = self
            .peers
            .get_mut(&pending.peer)
            .and_then(|state| state.successor.take());
        let Some(result) = result else {
            // No result will arrive. Settle the frame so the actor does not send
            // the same slot again on every loop and consume the full budget.
            debug!("no judgement for certificate; treating it as settled");
            self.outbox.metrics.unanswered.inc();
            let _peers = self.remove_certificate_slots(pending.id);
            return;
        };

        match result {
            Ok(()) => {
                let now = self.context.current();
                let announcement = pending.receipt.announcement;
                debug!(
                    peer = %pending.peer.peer_id,
                    round = %pending.round,
                    source = pending.receipt.source.as_str(),
                    parent = self.parent.as_ref().map(|parent| field::display(parent.peer.peer_id)),
                    announced_by = announcement.map(|first| field::display(first.peer)),
                    since_announced = announcement
                        .map(|first| field::debug(now.duration_since(first.at).unwrap_or_default())),
                    "verified certificate",
                );
                self.outbox.metrics.verified(
                    pending.receipt,
                    pending.round,
                    self.parent
                        .as_ref()
                        .is_some_and(|parent| parent.peer == pending.peer),
                    now,
                );
                // A result from a retired session advances finality but doesn't
                // count for or against the current parent.
                if let Some(state) = self.peers.get_mut(&pending.peer) {
                    // The peer delivered, whatever it left unanswered before.
                    state.misses = 0;
                    self.on_delivered(pending.peer, pending.round);
                }
                self.advance_latest_verified_round(pending.round);
                self.outbox.metrics.settled.inc();
                self.promote(pending.peer, successor);
            }
            Err(CertificateError::Invalid) => {
                self.outbox.metrics.invalid.inc();
                let mut peers = self.remove_certificate_slots(pending.id);
                // Reputation belongs to the peer. If a new session submitted
                // the same invalid certificate, penalize the sender only once.
                if !peers
                    .iter()
                    .any(|peer| peer.peer_id == pending.peer.peer_id)
                {
                    peers.push(pending.peer);
                }
                for peer in peers {
                    self.outbox.penalize(peer);
                    // The peer sent this because it was asked to. Stop asking
                    // it.
                    if self.peers.contains_key(&peer) {
                        self.outbox.disconnect(peer);
                    }
                }
            }
            Err(CertificateError::Stale) => {
                // The driver verified this round another way and did not check
                // this certificate, so its sender delivered nothing.
                self.advance_latest_verified_round(pending.round);
                self.outbox.metrics.dropped_stale.inc();
                self.promote(pending.peer, successor);
            }
            Err(CertificateError::NeedsScheme { epoch }) => {
                // A missing scheme is provisional because the sender may be
                // honest after an identity rotation. A boundary update can race
                // with this judgement, so check the retained watermark after
                // quarantining instead of relying only on the update.
                self.outbox.metrics.needs_scheme.inc();
                if self.quarantine(&pending, epoch) {
                    // The certificate that followed needs the same scheme or
                    // a later one, so it waits with this one.
                    if let Some(state) = self.peers.get_mut(&pending.peer) {
                        state.successor = successor;
                    }
                } else {
                    // The round was verified another way during the judgement.
                    self.promote(pending.peer, successor);
                }
                self.release_quarantines(self.latest_processed_epoch);
                // Later certificates would wait for the same epoch, so stop
                // receiving them until this one is judged.
                if self.is_behind() {
                    self.prune_parent(self.context.current());
                }
            }
        }
    }

    /// Queues the certificate that followed a settled one of `peer` for its
    /// own judgement, behind the certificates that already wait.
    ///
    /// It is dropped if the session ended, if its round was verified in the
    /// meantime, or if the peer has sent a newer certificate since the slot of
    /// the settled one was cleared.
    fn promote(&mut self, peer: Session, successor: Option<Successor>) {
        let Some(successor) = successor else {
            return;
        };
        if successor.certificate.round() <= self.latest_verified_round {
            self.outbox.metrics.dropped_stale.inc();
            return;
        }
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        if state.slot.is_some() {
            self.outbox.metrics.dropped_locked_replacement.inc();
            return;
        }
        state.slot = Some(Slot {
            certificate: successor.certificate,
            id: successor.id,
            receipt: successor.receipt,
            state: SlotState::Ready,
            ready_ticket: Self::issue_ready_ticket(&mut self.next_ready_ticket),
        });
        self.update_slot_metrics();
    }

    fn relay(&mut self) {
        let Some(latest) = &self.latest else {
            return;
        };
        let sender = &self.outbox.sender;
        let mut sent = 0u64;
        let mut full = 0u64;
        for (peer, state) in &mut self.peers {
            let offered = if state.link.is_pushing() {
                state.offer(sender, *peer, latest.round, &latest.certificate)
            } else {
                state.tell(sender, *peer, latest.round, &latest.announce)
            };
            match offered {
                Ok(true) => sent += 1,
                Ok(false) => {}
                Err(_) => full += 1,
            }
        }

        self.outbox.metrics.relayed.inc_by(sent);
        self.outbox.metrics.relay_dropped.inc_by(full);
    }

    /// Removes every slot that holds the same certificate and returns the owning peers.
    ///
    /// A terminal judgement settles all identical copies. A missing scheme is
    /// not terminal, so that outcome does not call this method.
    fn remove_certificate_slots(&mut self, id: CertificateId) -> Vec<Session> {
        let mut removed = Vec::new();
        for (peer, state) in &mut self.peers {
            if state.slot.as_ref().is_some_and(|slot| slot.id == id) {
                state.slot = None;
                state.successor = None;
                removed.push(*peer);
            }
        }
        self.update_slot_metrics();
        removed
    }

    /// Holds the judged certificate until its epoch is reached. Returns
    /// `false` if its slot was cleared or refilled during the judgement.
    fn quarantine(&mut self, pending: &Pending, required: Epoch) -> bool {
        let Some(slot) = self
            .peers
            .get_mut(&pending.peer)
            .and_then(|state| state.slot.as_mut())
        else {
            return false;
        };
        if slot.id != pending.id || slot.state != SlotState::Judging {
            return false;
        }

        debug!(
            peer = %pending.peer.peer_id,
            %required,
            round = %pending.round,
            "quarantining certificate until marshal processes its epoch boundary",
        );
        slot.state = SlotState::NeedsScheme(required);
        self.deferred = true;
        self.update_slot_metrics();
        true
    }

    fn update_slot_metrics(&self) {
        let mut slots = 0;
        let mut quarantined = 0;
        for slot in self.peers.values().filter_map(|state| state.slot.as_ref()) {
            slots += 1;
            if matches!(slot.state, SlotState::NeedsScheme(_)) {
                quarantined += 1;
            }
        }

        self.outbox.metrics.slots.set(slots);
        self.outbox.metrics.quarantined.set(quarantined);
    }

    fn update_pushing_metric(&self) {
        let pushing = self
            .peers
            .values()
            .filter(|state| state.link.is_pushing())
            .count();
        self.outbox.metrics.pushing.set(pushing as i64);
    }
}
