//! The follower half of the `tempo/2` actor.
//!
//! A follower grafts one peer, its parent. When a certificate that another peer
//! announced does not arrive within [`RESCUE_AFTER`], the follower asks the
//! announcer for it with `Get`. A parent that other peers are often faster
//! than is replaced by the peer that most often delivered first.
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
//! Peers are not trusted, and a round is only a claim until the driver has
//! verified its certificate. A claim changes what this node knows about the
//! peer that made it. Which peer is the parent, and whether a round still has
//! to be asked for, follow verified certificates only.

use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    time::{Duration, SystemTime},
};

use alloy_primitives::{B256, B512, Keccak256};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height, Round};
use commonware_runtime::{Clock, Metrics as RuntimeMetrics, Quota, RateLimiter};
use futures::{FutureExt as _, future::BoxFuture};
use tempo_node::gossip_v2::{PeerControl, Session, wire};
use tokio::select;
use tracing::{debug, field};

use super::{
    CertificateError, CertificateMailbox,
    actor::{Outbox, PARENT_TENURE, Peer},
    link::{Choked, Source},
    metrics::{Metrics, Receipt},
    server::ANSWER_EVERY,
};
use crate::utils::OptionFuture;

/// How long a certificate may trail the first announcement of its round before
/// this node asks the announcer for it.
///
/// A certificate is thousands of times larger than its announcement and may
/// cross a continent, so a shorter wait would ask for certificates that are
/// about to arrive.
pub(super) const RESCUE_AFTER: Duration = Duration::from_millis(300);

/// Rounds, among the last 32, that another peer delivered before the parent,
/// after which the parent is replaced.
const RESCUES_TO_REPLACE: u32 = 8;

/// How long a peer has to answer a `Get`.
///
/// A peer that takes longer is left out until its answer arrives: it is
/// neither asked again nor grafted, and its announcements are ignored unless
/// it is the parent. A second `Get` would break the rules of [`Link`].
///
/// [`Link`]: super::link::Link
const ANSWER_WITHIN: Duration = Duration::from_secs(1);

/// Rounds that other peers deliver before a parent that has delivered none,
/// after which the parent is replaced without regard to [`PARENT_TENURE`].
const STRIKES: u8 = 3;

/// How long a pruned peer has to confirm with `Choke`.
///
/// This is the longest round trip a link may have. A connection with a longer
/// one is closed when a prune crosses it.
pub(super) const CHOKE_WITHIN: Duration = Duration::from_secs(4);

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

/// How long this node waits before it asks a peer again that refused a
/// request and still holds a round this node lacks.
///
/// A peer answers one node at most every [`ANSWER_EVERY`], so asking sooner
/// would be refused again. Asking this often also keeps this node among the
/// peers the other side counts as asking, which is [`ASKING_FOR`].
///
/// [`ASKING_FOR`]: super::server::ASKING_FOR
pub(super) const ASK_AGAIN_AFTER: Duration = ANSWER_EVERY;

/// What a node that follows its peers keeps beyond the state of each peer:
/// its parent, its requests, and the certificates the driver judges.
pub(super) struct Follower<TContext: Clock, K> {
    /// Clock for the follower's timers and rate limit.
    context: TContext,
    /// See [`Config::driver`](super::actor::Config::driver).
    driver: K,
    /// See [`Config::epoch_strategy`](super::actor::Config::epoch_strategy).
    epoch_strategy: FixedEpocher,

    /// When a peer that refused a graft or was pruned may be grafted again, by
    /// peer ID so that a reconnect does not clear it.
    ///
    /// Entries are dropped once they are over, so the map holds the peers
    /// that parted within the last [`REGRAFT_AFTER`].
    regraft_at: BTreeMap<B512, SystemTime>,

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
    /// Wakes the actor at `deadline_at`.
    deadline: OptionFuture<BoxFuture<'static, ()>>,
    /// The earliest time at which a request or an awaited certificate is overdue.
    deadline_at: Option<SystemTime>,

    verify_limiter: RateLimiter<TContext>,
}

impl<TContext: Clock + RuntimeMetrics, K> Follower<TContext, K> {
    pub(super) fn new(
        context: &TContext,
        verify_rate: NonZeroU32,
        driver: K,
        epoch_strategy: FixedEpocher,
        finalized_floor: Height,
    ) -> Self {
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

        Self {
            verify_limiter: RateLimiter::direct_with_clock(quota, limiter_context),
            context: context.child("follower"),
            driver,
            epoch_strategy,
            latest_processed_epoch,
            regraft_at: BTreeMap::new(),
            pending: OptionFuture::none(),
            deferred: false,
            budget_wakeup: OptionFuture::none(),
            latest_verified_round: Round::zero(),
            next_ready_ticket: 0,
            parent: None,
            rescued_at: None,
            delivered_round: Round::zero(),
            deadline: OptionFuture::none(),
            deadline_at: None,
        }
    }
}

impl<TContext, K> Follower<TContext, K>
where
    TContext: Clock,
    K: CertificateMailbox,
{
    /// Waits for the next judgement or timer and handles it, in the order the
    /// actor handles its events.
    ///
    /// The handling runs without awaiting once something is ready, so the
    /// actor may drop this future at any await without losing an event.
    pub(super) async fn wake(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
    ) {
        select! {
            biased;

            (pending, result) = &mut self.pending => {
                self.on_judged(peers, outbox, pending, result);
                self.try_dispatch(peers, outbox);
            }
            _ = &mut self.budget_wakeup => self.try_dispatch(peers, outbox),
            _ = &mut self.deadline => {
                self.deadline_at = None;
                self.on_deadline(peers, outbox);
            }
        }
    }

    /// Forgets `peer`, which the actor removed from `peers`.
    pub(super) fn on_disconnected(
        &mut self,
        peers: &BTreeMap<Session, Peer>,
        outbox: &Outbox<impl PeerControl>,
        peer: Session,
    ) {
        if self.parent.take_if(|parent| parent.peer == peer).is_some() {
            debug!(peer = %peer.peer_id, "parent disconnected");
            outbox.metrics.parent_changed(false);
        }

        update_slot_metrics(peers, &outbox.metrics);
    }

    /// Settles what a durable marshal tip at `round` makes stale.
    pub(super) fn on_finalized_tip(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        round: Round,
    ) {
        self.advance_latest_verified_round(peers, outbox, round);
        // The tip may have freed a slot for the certificate that
        // followed a stale one.
        self.try_dispatch(peers, outbox);
    }

    /// Releases the certificates that wait for the epoch that a finalized
    /// block installs, if it is the last block of its epoch.
    pub(super) fn on_finalized_block(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        height: Height,
    ) {
        let info = self
            .epoch_strategy
            .containing(height)
            .expect("fixed epoch strategy supports every height");
        if info.last() == height {
            let installed = info.epoch().next();
            if installed > self.latest_processed_epoch {
                self.latest_processed_epoch = installed;
                self.release_quarantines(peers, outbox, installed);
            }
        }
    }

    pub(super) fn on_certificate(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        certificate: wire::Certificate,
    ) {
        let round = certificate.round();
        let state = peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");

        // A certificate that was not asked for closes the connection and
        // leaves the peer's reputation alone.
        let Some(source) = state.link.on_certificate() else {
            outbox.metrics.unsolicited.inc();
            outbox.disconnect(peer);
            return;
        };
        state.follow.answer_due = None;
        if source == Source::Push
            && let Some(parent) = self.parent.as_mut().filter(|parent| parent.peer == peer)
        {
            parent.pushed = true;
        }
        let receipt = outbox.metrics.received(source, round);

        if state.follow.sent_round.is_some_and(|sent| sent >= round) {
            outbox.metrics.dropped_replay.inc();
            self.schedule_rescue(peers);
            return;
        }
        // The peer delivered what it announced. A certificate from any other
        // peer ends the wait only once it is verified, so that a forged one
        // cannot stop this node from asking the announcer.
        if state.seen_round.is_none_or(|seen| seen <= round) {
            state.follow.ask_at = None;
        }
        state.follow.sent_round = Some(round);
        state.seen_round = state.seen_round.max(Some(round));
        self.schedule_rescue(peers);

        if round <= self.latest_verified_round {
            outbox.metrics.dropped_stale.inc();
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
        let state = peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        let inserted = match state.follow.slot.as_mut() {
            Some(current) => {
                if current.state != SlotState::Ready {
                    let successor = Successor {
                        certificate,
                        id,
                        receipt,
                    };
                    if state.follow.successor.replace(successor).is_some() {
                        outbox.metrics.dropped_locked_replacement.inc();
                    }
                    return;
                }

                current.certificate = certificate;
                current.id = id;
                current.receipt = receipt;
                // Older than the certificate that now fills the slot.
                state.follow.successor = None;
                false
            }
            None => {
                let ready_ticket = self.issue_ready_ticket();
                state.follow.slot = Some(Slot {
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
            update_slot_metrics(peers, &outbox.metrics);
        }
        self.try_dispatch(peers, outbox);
    }

    /// Records that the driver verified a certificate for `round` that `peer`
    /// delivered, and judges the parent by it.
    fn on_delivered(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        round: Round,
    ) {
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
        if let Some(state) = peers.get_mut(&peer) {
            state.follow.firsts = state.follow.firsts.saturating_add(1);
        }
        self.replace_slow_parent(peers, outbox);
    }

    pub(super) fn on_announce(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        round: Round,
    ) {
        let now = self.context.current();
        let behind = is_behind(peers);
        let state = peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        if state.has_seen(round) {
            outbox.metrics.dropped_replay.inc();
            return;
        }
        state.observe(round);

        if round <= self.latest_verified_round {
            outbox.metrics.dropped_stale.inc();
            return;
        }
        // While a certificate waits for its epoch, newer ones would wait too.
        // A silent parent is still heard, so that it is pruned for announcing.
        if behind || (state.is_silent() && !state.link.is_grafted()) {
            return;
        }

        outbox.metrics.announced(round, peer.peer_id, now);
        self.follow_up(peers, outbox, peer, now);
    }

    /// Follows up a round that `peer` holds and this node lacks: grafts the
    /// peer if this node has no parent, and otherwise arranges to ask it.
    fn follow_up(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        now: SystemTime,
    ) {
        let state = peers.get(&peer).expect("the peer is connected");
        let graftable = state.is_usable() && self.may_graft(peer.peer_id, now);
        if self.parent.is_none() && graftable {
            self.graft(peers, outbox, peer, now);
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
        let state = peers.get_mut(&peer).expect("the peer is connected");
        let at = (now + RESCUE_AFTER).max(awaited.unwrap_or(now));
        state.follow.ask_at = Some(state.follow.ask_at.map_or(at, |earlier| earlier.min(at)));
        self.schedule_rescue(peers);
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
    ///
    /// The actor calls this after every event. It does nothing until the
    /// certificates that waited are judged, so that only the rounds they leave
    /// open are asked for.
    pub(super) fn resume(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
    ) {
        if !self.deferred || !self.pending.is_none() || is_behind(peers) {
            return;
        }
        self.deferred = false;

        let now = self.context.current();
        let verified = self.latest_verified_round;
        let holders: Vec<Session> = peers
            .iter()
            .filter(|(_, state)| {
                state.holds_newer(verified) && state.link.is_idle() && !state.is_silent()
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in holders {
            self.follow_up(peers, outbox, peer, now);
        }
    }

    /// Asks `peer` to push every certificate and makes it the parent.
    fn graft(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        now: SystemTime,
    ) {
        if !outbox.send(peer, &wire::Message::Graft) {
            return;
        }
        let state = peers.get_mut(&peer).expect("grafted peer is connected");
        state.link.graft();
        // What the peer announced before does not count against it as a
        // parent.
        state.follow.ask_at = None;
        self.parent = Some(Parent {
            peer,
            since: now,
            rescued: 0,
            delivered: false,
            pushed: false,
        });
        debug!(peer = %peer.peer_id, "grafted parent");
        outbox.metrics.grafts.inc();
        outbox.metrics.parent_changed(true);
    }

    /// Asks the parent to stop pushing and leaves this node without a parent.
    fn prune_parent(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        now: SystemTime,
    ) {
        let Some(parent) = self.parent.take() else {
            return;
        };
        outbox.metrics.parent_changed(false);
        if !outbox.send(parent.peer, &wire::Message::Prune) {
            return;
        }
        let state = peers
            .get_mut(&parent.peer)
            .expect("the parent is connected");
        state.link.prune();
        let due = now + CHOKE_WITHIN;
        state.follow.choke_due = Some(due);
        self.arm(due);
        debug!(peer = %parent.peer.peer_id, "pruned parent");
        outbox.metrics.prunes.inc();
    }

    pub(super) fn on_choke(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
    ) {
        let now = self.context.current();
        let verified = self.latest_verified_round;
        let state = peers
            .get_mut(&peer)
            .expect("on_frame checked that the peer is connected");
        let lacking = state.holds_newer(verified);
        let grafted = !state.link.is_idle();
        match state.link.on_choke() {
            Choked::Get => {
                state.follow.answer_due = None;
                // The peer was busy. No later round may be announced, so the
                // request is repeated once the peer can answer it. A peer
                // grafted since the request pushes the certificate instead.
                if lacking && !grafted {
                    state.follow.ask_at = Some(now + ASK_AGAIN_AFTER);
                }
            }
            Choked::Graft => {
                // The certificate that the peer announced and would have
                // pushed is asked for instead.
                if lacking {
                    state.follow.ask_at = Some(now);
                }
                self.defer_graft(peer.peer_id, now);
                if self.parent.take_if(|parent| parent.peer == peer).is_some() {
                    outbox.metrics.parent_changed(false);
                }
                debug!(peer = %peer.peer_id, "peer refused graft or stopped pushing");
                outbox.metrics.choked.inc();
            }
            Choked::Prune => state.follow.choke_due = None,
            Choked::Nothing => {}
        }
        self.schedule_rescue(peers);
    }
    /// Wakes the actor at `at` unless it already wakes earlier.
    fn arm(&mut self, at: SystemTime) {
        if self.deadline_at.is_some_and(|armed| armed <= at) {
            return;
        }
        self.deadline_at = Some(at);
        self.deadline.replace(self.context.sleep_until(at).boxed());
    }

    fn on_deadline(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
    ) {
        let now = self.context.current();

        for (peer, state) in peers.iter_mut() {
            // The request stays open on the link, which leaves the peer out
            // until it answers.
            if state.follow.answer_due.take_if(|due| *due <= now).is_some() {
                outbox.metrics.requests_unanswered.inc();
            }
            // The peer kept the right to push after it was told to stop.
            if state.follow.choke_due.take_if(|due| *due <= now).is_some() {
                outbox.disconnect(*peer);
            }
        }

        self.rescue(peers, outbox, now);

        let next = peers
            .values()
            .flat_map(|state| [state.follow.answer_due, state.follow.choke_due])
            .chain([self.rescue_at(peers)])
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
    fn rescue(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        now: SystemTime,
    ) {
        // Certificates of later rounds would wait for the same epoch.
        if is_behind(peers) {
            for state in peers.values_mut() {
                state.follow.ask_at = None;
            }
            return;
        }

        // The parent announced instead of pushing.
        if let Some(parent) = self.parent.as_ref().map(|parent| parent.peer)
            && peers
                .get(&parent)
                .is_some_and(|state| state.is_overdue(now))
        {
            self.defer_graft(parent.peer_id, now);
            self.prune_parent(peers, outbox, now);
        }

        if self
            .rescued_at
            .is_some_and(|rescued| rescued + RESCUE_AFTER > now)
        {
            return;
        }
        // Ties go to the smaller key so that a run repeats exactly.
        let Some(peer) = peers
            .iter()
            .filter(|(_, state)| state.is_overdue(now) && state.is_askable())
            .min_by_key(|(peer, state)| (state.follow.misses, state.follow.ask_at, **peer))
            .map(|(peer, _)| *peer)
        else {
            return;
        };

        // A peer is asked once for what it announced, also if the request
        // cannot be queued. Only its refusal has it asked again.
        let state = peers.get_mut(&peer).expect("the peer was just found");
        state.follow.ask_at = None;
        let after = self.latest_verified_round;
        if !outbox.send(peer, &wire::Message::Get { after }) {
            return;
        }
        state.link.get();
        let due = now + ANSWER_WITHIN;
        state.follow.answer_due = Some(due);
        // The request counts against the peer until the driver verifies a
        // certificate it sent. A refusal, no answer, and a certificate that is
        // stale or already known all leave it counted.
        state.follow.misses = state.follow.misses.saturating_add(1);
        self.rescued_at = Some(now);
        self.arm(due);
        debug!(peer = %peer.peer_id, %after, "requested late certificate");
        outbox.metrics.rescues.inc();
    }

    /// Wakes the actor when [`Self::rescue`] next has something to do.
    ///
    /// That changes when a peer announces a round or refuses, and when a peer
    /// answers and can be asked for what it announced since.
    fn schedule_rescue(&mut self, peers: &BTreeMap<Session, Peer>) {
        if let Some(at) = self.rescue_at(peers) {
            self.arm(at);
        }
    }

    /// The earliest time at which [`Self::rescue`] has something to do.
    fn rescue_at(&self, peers: &BTreeMap<Session, Peer>) -> Option<SystemTime> {
        let parent = self.parent.as_ref().map(|parent| parent.peer);
        let spaced = self.rescued_at.map(|rescued| rescued + RESCUE_AFTER);
        peers
            .iter()
            .filter_map(|(peer, state)| {
                let due = state.follow.ask_at?;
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
    fn replace_slow_parent(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
    ) {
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
        let Some(replacement) = peers
            .iter()
            .filter(|(peer, state)| {
                **peer != parent.peer
                    && state.follow.firsts > 0
                    && state.is_usable()
                    && self.may_graft(peer.peer_id, now)
            })
            .max_by(|(a_peer, a), (b_peer, b)| {
                a.follow
                    .firsts
                    .cmp(&b.follow.firsts)
                    .then(b_peer.cmp(a_peer))
            })
            .map(|(peer, _)| *peer)
        else {
            return;
        };

        let replaced = parent.peer.peer_id;
        self.defer_graft(replaced, now);
        self.prune_parent(peers, outbox, now);
        self.graft(peers, outbox, replacement, now);
        for state in peers.values_mut() {
            state.follow.firsts = 0;
        }
        debug!(
            peer = %replacement.peer_id,
            %replaced,
            rescued,
            "replaced slow parent",
        );
        outbox.metrics.parent_changes.inc();
    }
    /// Releases live quarantines covered by a processed epoch boundary.
    fn release_quarantines(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        available: Epoch,
    ) {
        let mut releasable: Vec<(ReadyTicket, Session, Epoch)> = peers
            .iter()
            .filter_map(|(peer, state)| {
                let slot = state.follow.slot.as_ref()?;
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
            let ready_ticket = self.issue_ready_ticket();
            let slot = peers
                .get_mut(&peer)
                .and_then(|state| state.follow.slot.as_mut())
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
        update_slot_metrics(peers, &outbox.metrics);
        if released {
            self.try_dispatch(peers, outbox);
        }
    }

    /// Advances verified progress and removes slots that it makes stale.
    fn advance_latest_verified_round(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        round: Round,
    ) {
        if round <= self.latest_verified_round {
            return;
        }

        self.latest_verified_round = round;
        outbox.metrics.set_latest_verified(round);

        // Verified progress settles pending work from every peer at this round or below.
        let mut waited = Vec::new();
        for (peer, state) in peers.iter_mut() {
            if let Some(slot) = &state.follow.slot
                && slot.certificate.round() <= round
            {
                // No judgement will settle a certificate that waited for its
                // epoch, so the one that followed it is queued here. The one
                // that followed a certificate being judged waits for that
                // judgement.
                if matches!(slot.state, SlotState::NeedsScheme(_)) {
                    waited.push(*peer);
                }
                state.follow.slot = None;
            }
            // What the peer announced is verified.
            if state.seen_round.is_none_or(|seen| seen <= round) {
                state.follow.ask_at = None;
            }
        }
        for peer in waited {
            let successor = peers
                .get_mut(&peer)
                .and_then(|state| state.follow.successor.take());
            self.promote(peers, outbox, peer, successor);
        }
        update_slot_metrics(peers, &outbox.metrics);
    }

    /// Starts the next fair judgement if the budget allows it.
    ///
    /// This runs only when ready work changes or dispatch capacity becomes
    /// available, keeping the linear candidate scan off unrelated frame paths.
    ///
    /// A rate-limit miss leaves ready order unchanged. Since a waiting slot emits
    /// no event, a wakeup retries it when the budget replenishes.
    fn try_dispatch(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
    ) {
        if !self.pending.is_none() || !self.budget_wakeup.is_none() {
            return;
        }

        let Some(peer) = next_candidate(peers) else {
            return;
        };

        if let Err(not_until) = self.verify_limiter.check() {
            outbox.metrics.shed.inc();
            let wait = not_until.wait_time_from(self.context.current());
            self.budget_wakeup.replace(self.context.sleep(wait).boxed());
            return;
        }

        let (pending, certificate) = {
            let slot = peers
                .get_mut(&peer)
                .and_then(|state| state.follow.slot.as_mut())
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

        outbox.metrics.dispatched.inc();
    }

    fn on_judged(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        pending: Pending,
        result: Option<eyre::Result<(), CertificateError>>,
    ) {
        // Kept only if this judgement shows the session to deliver valid
        // certificates or leaves that open.
        let successor = peers
            .get_mut(&pending.peer)
            .and_then(|state| state.follow.successor.take());
        let Some(result) = result else {
            // No result will arrive. Settle the frame so the actor does not send
            // the same slot again on every loop and consume the full budget.
            debug!("no judgement for certificate; treating it as settled");
            outbox.metrics.unanswered.inc();
            let _peers = remove_certificate_slots(peers, &outbox.metrics, pending.id);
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
                outbox.metrics.verified(
                    pending.receipt,
                    pending.round,
                    self.parent
                        .as_ref()
                        .is_some_and(|parent| parent.peer == pending.peer),
                    now,
                );
                // A result from a retired session advances finality but doesn't
                // count for or against the current parent.
                if let Some(state) = peers.get_mut(&pending.peer) {
                    // The peer delivered, whatever it left unanswered before.
                    state.follow.misses = 0;
                    self.on_delivered(peers, outbox, pending.peer, pending.round);
                }
                self.advance_latest_verified_round(peers, outbox, pending.round);
                outbox.metrics.settled.inc();
                self.promote(peers, outbox, pending.peer, successor);
            }
            Err(CertificateError::Invalid) => {
                outbox.metrics.invalid.inc();
                let mut senders = remove_certificate_slots(peers, &outbox.metrics, pending.id);
                // Reputation belongs to the peer. If a new session submitted
                // the same invalid certificate, penalize the sender only once.
                if !senders
                    .iter()
                    .any(|peer| peer.peer_id == pending.peer.peer_id)
                {
                    senders.push(pending.peer);
                }
                for peer in senders {
                    outbox.penalize(peer);
                    // The peer sent this because it was asked to. Stop asking
                    // it.
                    if peers.contains_key(&peer) {
                        outbox.disconnect(peer);
                    }
                }
            }
            Err(CertificateError::Stale) => {
                // The driver verified this round another way and did not check
                // this certificate, so its sender delivered nothing.
                self.advance_latest_verified_round(peers, outbox, pending.round);
                outbox.metrics.dropped_stale.inc();
                self.promote(peers, outbox, pending.peer, successor);
            }
            Err(CertificateError::NeedsScheme { epoch }) => {
                // A missing scheme is provisional because the sender may be
                // honest after an identity rotation. A boundary update can race
                // with this judgement, so check the retained watermark after
                // quarantining instead of relying only on the update.
                outbox.metrics.needs_scheme.inc();
                if self.quarantine(peers, outbox, &pending, epoch) {
                    // The certificate that followed needs the same scheme or
                    // a later one, so it waits with this one.
                    if let Some(state) = peers.get_mut(&pending.peer) {
                        state.follow.successor = successor;
                    }
                } else {
                    // The round was verified another way during the judgement.
                    self.promote(peers, outbox, pending.peer, successor);
                }
                self.release_quarantines(peers, outbox, self.latest_processed_epoch);
                // Later certificates would wait for the same epoch, so stop
                // receiving them until this one is judged.
                if is_behind(peers) {
                    self.prune_parent(peers, outbox, self.context.current());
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
    fn promote(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        peer: Session,
        successor: Option<Successor>,
    ) {
        let Some(successor) = successor else {
            return;
        };
        if successor.certificate.round() <= self.latest_verified_round {
            outbox.metrics.dropped_stale.inc();
            return;
        }
        let Some(state) = peers.get_mut(&peer) else {
            return;
        };
        if state.follow.slot.is_some() {
            outbox.metrics.dropped_locked_replacement.inc();
            return;
        }
        state.follow.slot = Some(Slot {
            certificate: successor.certificate,
            id: successor.id,
            receipt: successor.receipt,
            state: SlotState::Ready,
            ready_ticket: self.issue_ready_ticket(),
        });
        update_slot_metrics(peers, &outbox.metrics);
    }
    /// Holds the judged certificate until its epoch is reached. Returns
    /// `false` if its slot was cleared or refilled during the judgement.
    fn quarantine(
        &mut self,
        peers: &mut BTreeMap<Session, Peer>,
        outbox: &mut Outbox<impl PeerControl>,
        pending: &Pending,
        required: Epoch,
    ) -> bool {
        let Some(slot) = peers
            .get_mut(&pending.peer)
            .and_then(|state| state.follow.slot.as_mut())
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
        update_slot_metrics(peers, &outbox.metrics);
        true
    }

    fn issue_ready_ticket(&mut self) -> ReadyTicket {
        let ticket = self.next_ready_ticket;
        self.next_ready_ticket = ticket.checked_add(1).expect("ready ticket space exhausted");
        ticket
    }
}

/// What a follower keeps about one peer.
#[derive(Default)]
pub(super) struct Following {
    /// Highest round of the certificates this peer sent.
    sent_round: Option<Round>,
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
}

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

impl Peer {
    /// Whether the peer left a request unanswered for longer than
    /// [`ANSWER_WITHIN`].
    fn is_silent(&self) -> bool {
        self.link.is_asked() && self.follow.answer_due.is_none()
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
        self.follow.ask_at.is_some_and(|at| at <= now)
    }

    /// Whether the peer claims a round that this node has not verified and
    /// that the peer has not sent. A peer sends a certificate once, so asking
    /// it for one it sent brings nothing.
    fn holds_newer(&self, verified: Round) -> bool {
        self.seen_round.is_some_and(|seen| {
            seen > verified && self.follow.sent_round.is_none_or(|sent| seen > sent)
        })
    }
}

/// Whether a certificate waits for the scheme of an epoch this node has not
/// reached. Certificates of later rounds would wait for it too.
fn is_behind(peers: &BTreeMap<Session, Peer>) -> bool {
    peers.values().any(|state| {
        state
            .follow
            .slot
            .as_ref()
            .is_some_and(|slot| matches!(slot.state, SlotState::NeedsScheme(_)))
    })
}

/// Picks the ready peer that has waited longest.
///
/// The actor does not select the highest round because the value is not yet
/// verified. A peer could claim a large round and starve all other peers.
fn next_candidate(peers: &BTreeMap<Session, Peer>) -> Option<Session> {
    peers
        .iter()
        .filter_map(|(peer, state)| {
            let slot = state.follow.slot.as_ref()?;
            (slot.state == SlotState::Ready).then_some((slot.ready_ticket, *peer))
        })
        .min()
        .map(|(_, peer)| peer)
}

/// Removes every slot that holds the same certificate and returns the owning peers.
///
/// A terminal judgement settles all identical copies. A missing scheme is
/// not terminal, so that outcome does not call this method.
fn remove_certificate_slots(
    peers: &mut BTreeMap<Session, Peer>,
    metrics: &Metrics,
    id: CertificateId,
) -> Vec<Session> {
    let mut removed = Vec::new();
    for (peer, state) in peers.iter_mut() {
        if state.follow.slot.as_ref().is_some_and(|slot| slot.id == id) {
            state.follow.slot = None;
            state.follow.successor = None;
            removed.push(*peer);
        }
    }
    update_slot_metrics(peers, metrics);
    removed
}

fn update_slot_metrics(peers: &BTreeMap<Session, Peer>, metrics: &Metrics) {
    let mut slots = 0;
    let mut quarantined = 0;
    for slot in peers
        .values()
        .filter_map(|state| state.follow.slot.as_ref())
    {
        slots += 1;
        if matches!(slot.state, SlotState::NeedsScheme(_)) {
            quarantined += 1;
        }
    }

    metrics.slots.set(slots);
    metrics.quarantined.set(quarantined);
}
