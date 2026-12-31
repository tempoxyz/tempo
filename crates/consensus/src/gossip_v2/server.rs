//! The serving half of the `tempo/2` actor.
//!
//! A node pushes every certificate to at most [`MAX_PUSHED_PEERS`]
//! peers that asked with `Graft`, and announces the round to the others.
//!
//! A node answers [`ANSWERS_PER_SECOND`] requests a second across all peers
//! and saves up as many while none arrive. The last answer it has is kept for
//! the peer that this limit has refused for longest, so that a peer whose
//! requests always arrive after those of others is still answered in its
//! turn. That peer keeps its place for [`ASKING_FOR`], which is long enough
//! for it to ask again over a slow link, and the answers this node earns
//! meanwhile go to the other peers.
//!
//! Every node serves, validators and followers alike. The server holds no
//! clock: the actor passes it the current time.

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

use alloy_primitives::Bytes;
use commonware_consensus::types::Round;
use tempo_node::gossip_v2::{Delivery, PeerControl, Session, TransportSender, wire};
use tokio::sync::mpsc;
use tracing::debug;

use super::{
    actor::{Outbox, PARENT_TENURE, Peer},
    metrics::Metrics,
};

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

/// Shortest time between two answers to the requests of one peer.
pub(super) const ANSWER_EVERY: Duration = Duration::from_secs(1);

/// Requests answered per second across all peers, and the answers a node
/// saves up while no request takes them.
///
/// Saved answers let a node keep one for a peer that waits without answering
/// the others less. After a pause it can give this many answers at once
/// before it is back to one every [`ANSWER_INTERVAL`].
const ANSWERS_PER_SECOND: usize = 2;

/// Time in which a node earns one answer.
const ANSWER_INTERVAL: Duration = Duration::from_millis(1_000 / ANSWERS_PER_SECOND as u64);

/// How long after its last request a peer counts among the peers that share
/// [`ANSWERS_PER_SECOND`], and keeps its place among those that wait.
///
/// A refused peer asks again [`ASK_AGAIN_AFTER`] after the refusal reaches
/// it, and a request to another peer can put that off by [`RESCUE_AFTER`].
/// Its requests are therefore up to 1.3 seconds and a round trip apart. Six
/// seconds cover a round trip of [`CHOKE_WITHIN`], the longest a link may
/// have.
///
/// [`ASK_AGAIN_AFTER`]: super::follower::ASK_AGAIN_AFTER
/// [`RESCUE_AFTER`]: super::follower::RESCUE_AFTER
/// [`CHOKE_WITHIN`]: super::follower::CHOKE_WITHIN
pub(super) const ASKING_FOR: Duration = Duration::from_secs(6);

/// What every node keeps to publish certificates and answer its peers.
pub(super) struct Server {
    latest: Option<Published>,
    /// When this node has saved up [`ANSWERS_PER_SECOND`] answers again. Every
    /// answer puts that off by [`ANSWER_INTERVAL`].
    answers_full_at: SystemTime,
    /// Next available ticket to assign to a peer this node starts pushing to.
    next_pushed_ticket: u64,
    /// When this node last stopped pushing to a peer to make room.
    rotated_at: Option<SystemTime>,
}

impl Server {
    pub(super) fn new() -> Self {
        Self {
            latest: None,
            answers_full_at: SystemTime::UNIX_EPOCH,
            next_pushed_ticket: 0,
            rotated_at: None,
        }
    }

    /// Announces the latest round to `peer`, which just connected.
    pub(super) fn on_connected(
        &self,
        outbox: &Outbox<impl PeerControl>,
        peer: Session,
        state: &mut Peer,
    ) {
        if let Some(latest) = &self.latest {
            match state.tell(&outbox.sender, peer, latest.round, &latest.announce) {
                Ok(true) => {
                    outbox.metrics.relayed.inc();
                }
                Ok(false) => {}
                Err(_) => {
                    outbox.metrics.relay_dropped.inc();
                }
            }
        }
    }

    pub(super) fn on_graft(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &Outbox<impl PeerControl>,
        peer: Session,
        now: SystemTime,
    ) {
        let pushed = peers
            .values()
            .filter(|state| state.link.is_pushing())
            .count();
        let state = peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        if state.link.is_pushing() {
            return;
        }

        if pushed >= MAX_PUSHED_PEERS {
            debug!(peer = %peer.peer_id, "refused graft");
            outbox.metrics.grafts_refused.inc();
            outbox.send(peer, &wire::Message::Choke);
            self.rotate(peers, outbox, now);
            return;
        }

        debug!(peer = %peer.peer_id, "accepted graft");
        state.link.push();
        state.serve.waiting_since = None;
        state.serve.pushed_ticket = self.next_pushed_ticket;
        self.next_pushed_ticket += 1;
        if let Some(latest) = &self.latest {
            match state.offer(&outbox.sender, peer, latest.round, &latest.certificate) {
                Ok(true) => {
                    outbox.metrics.relayed.inc();
                }
                Ok(false) => {}
                Err(_) => {
                    outbox.metrics.relay_dropped.inc();
                }
            }
        }
        update_pushing_metric(peers, &outbox.metrics);
    }

    /// Stops pushing to the peer this node has pushed to longest, so that a
    /// node with more askers than room serves each of them some of the time.
    fn rotate(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &Outbox<impl PeerControl>,
        now: SystemTime,
    ) {
        if self
            .rotated_at
            .is_some_and(|rotated| rotated + PARENT_TENURE > now)
        {
            return;
        }
        let Some(oldest) = peers
            .iter()
            .filter(|(_, state)| state.link.is_pushing())
            .min_by_key(|(_, state)| state.serve.pushed_ticket)
            .map(|(peer, _)| *peer)
        else {
            return;
        };
        self.rotated_at = Some(now);
        stop_pushing(peers, outbox, oldest);
    }

    pub(super) fn on_get(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &Outbox<impl PeerControl>,
        peer: Session,
        after: Round,
        now: SystemTime,
    ) {
        let state = peers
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
            state.serve.waiting_since = None;
        }
        if newer.is_some() {
            state.serve.asked_at = Some(now);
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
        let asking = peers.values().filter(|state| state.is_asking(now)).count();
        let every =
            ANSWER_EVERY.max(Duration::from_secs(asking as u64) / ANSWERS_PER_SECOND as u32);
        let is_due = |state: &Peer| {
            state
                .serve
                .answered_at
                .is_none_or(|answered| answered + every <= now)
        };
        let due = is_due(&peers[&peer]);

        // Equal shares do not decide who is answered when more peers are due
        // than there are answers. The peers whose requests arrive first would
        // take every answer, and a peer on a slower link none. The last answer
        // this node has therefore goes to the peer that has been due and
        // refused for longest, when that peer asks. Until then the others are
        // answered from what this node earns, so the wait costs no answer.
        // Ties go to the smaller key so that a run repeats exactly.
        let first_in_line = peers
            .iter()
            .filter(|(_, state)| state.is_asking(now) && is_due(state))
            .filter_map(|(peer, state)| Some((state.serve.waiting_since?, *peer)))
            .min()
            .map(|(_, peer)| peer);
        let kept_for_another = first_in_line.is_some_and(|first| first != peer);
        let allowed = due && saved > usize::from(kept_for_another);

        if let Some(latest) = newer.filter(|_| allowed)
            && outbox
                .sender
                .try_send(peer, CERTIFICATE, latest.certificate.clone())
                .is_ok()
        {
            let state = peers
                .get_mut(&peer)
                .expect("on_frame checked that the peer is connected");
            state.seen_round = state.seen_round.max(Some(latest.round));
            state.serve.answered_at = Some(now);
            state.serve.waiting_since = None;
            self.answers_full_at = self.answers_full_at.max(now) + ANSWER_INTERVAL;
            outbox.metrics.requests_answered.inc();
            return;
        }

        // The peer's turn had come and only the shared limit refused it. It
        // keeps the time of its first such refusal while it keeps asking.
        if newer.is_some() && due {
            let state = peers
                .get_mut(&peer)
                .expect("on_frame checked that the peer is connected");
            state.serve.waiting_since.get_or_insert(now);
        }

        // Every request is answered, so the peer knows not to wait.
        outbox.metrics.requests_refused.inc();
        outbox.send(peer, &wire::Message::Choke);
    }

    /// Publishes a certificate whose block marshal stored, and returns whether
    /// its round is newer than every round published before.
    pub(super) fn publish(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &Outbox<impl PeerControl>,
        certificate: wire::Certificate,
    ) -> bool {
        let round = certificate.round();
        // Keep one publication for the latest round. Repeating that round
        // retries only peers whose coordinator enqueue failed because `offer`
        // and `tell` skip attempts accepted by the coordinator. Reuse the cached
        // bytes so another certificate for the same round cannot replace what
        // we advertised.
        if let Some(latest) = &self.latest {
            if latest.round > round {
                return false;
            }
            if latest.round == round {
                self.relay(peers, outbox);
                return false;
            }
        }

        debug!(%round, "published certificate");
        self.latest = Some(Published {
            round,
            certificate: wire::encode(&wire::Message::Finalization(certificate)),
            announce: wire::encode(&wire::Message::Announce(round)),
        });
        self.relay(peers, outbox);
        true
    }

    fn relay(&self, peers: &mut BTreeMap<Session, Peer>, outbox: &Outbox<impl PeerControl>) {
        let Some(latest) = &self.latest else {
            return;
        };
        let sender = &outbox.sender;
        let mut sent = 0u64;
        let mut full = 0u64;
        for (peer, state) in peers.iter_mut() {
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

        outbox.metrics.relayed.inc_by(sent);
        outbox.metrics.relay_dropped.inc_by(full);
    }
}

/// What a server keeps about one peer.
#[derive(Default)]
pub(super) struct Serving {
    /// Highest round this node announced to the peer.
    told_round: Option<Round>,
    /// Orders the peers this node pushes to by when it began.
    pushed_ticket: u64,
    /// When the peer last sent a request that a certificate could answer.
    asked_at: Option<SystemTime>,
    /// When this node last answered a request of the peer.
    answered_at: Option<SystemTime>,
    /// When this node first refused a request of the peer only because the
    /// limit shared by all peers was spent. Kept until the peer is answered,
    /// is pushed to, or stops asking for [`ASKING_FOR`].
    waiting_since: Option<SystemTime>,
}

/// Latest certificate with a block stored locally, encoded once per use.
struct Published {
    round: Round,
    /// The frame carrying the certificate.
    certificate: Bytes,
    /// The frame announcing the round.
    announce: Bytes,
}

impl Peer {
    /// Whether the peer sent a request that a certificate could answer within
    /// the last [`ASKING_FOR`].
    fn is_asking(&self, now: SystemTime) -> bool {
        self.serve
            .asked_at
            .is_some_and(|asked| asked + ASKING_FOR > now)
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
        if self.has_seen(round) || self.serve.told_round.is_some_and(|told| told >= round) {
            return Ok(false);
        }

        sender.try_send(peer, ANNOUNCE, frame.clone())?;
        self.serve.told_round = Some(round);
        Ok(true)
    }
}

/// Stops pushing to `peer` and tells it so, unless it was already told.
pub(super) fn stop_pushing(
    peers: &mut BTreeMap<Session, Peer>,
    outbox: &Outbox<impl PeerControl>,
    peer: Session,
) {
    let state = peers.get_mut(&peer).expect("peer is connected");
    if state.link.stop() {
        debug!(peer = %peer.peer_id, "stopped pushing");
        outbox.send(peer, &wire::Message::Choke);
        update_pushing_metric(peers, &outbox.metrics);
    }
}

pub(super) fn update_pushing_metric(peers: &BTreeMap<Session, Peer>, metrics: &Metrics) {
    let pushing = peers
        .values()
        .filter(|state| state.link.is_pushing())
        .count();
    metrics.pushing.set(pushing as i64);
}
