use std::{collections::VecDeque, time::SystemTime};

use alloy_primitives::B512;
use commonware_consensus::types::Round;
use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{
        Counter, CounterFamily, Gauge, Histogram, HistogramExt as _, MetricsExt as _,
    },
};

use super::link::Source;

/// Bound memory even if a peer announces arbitrary future rounds.
const TRACKED_ROUNDS: usize = 64;

type SourceLabels = [(&'static str, &'static str); 1];

impl Source {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Get => "get",
        }
    }

    fn labels(self) -> SourceLabels {
        [("source", self.as_str())]
    }
}

/// Attribution stays with the certificate across verification retries and peer churn.
#[derive(Clone, Copy)]
pub(super) struct Receipt {
    /// How the certificate reached this node.
    pub(super) source: Source,
    /// The graft count identifies the current subscription even across a reconnect to the same peer.
    graft: u64,
    /// The first eligible announcement of the round, if one came before the certificate.
    pub(super) announcement: Option<Announcement>,
}

/// The first eligible announcement of a round.
#[derive(Clone, Copy)]
pub(super) struct Announcement {
    round: Round,
    /// The peer that announced the round.
    pub(super) peer: B512,
    /// When this node handled the announcement.
    pub(super) at: SystemTime,
}

pub(super) struct Metrics {
    parent_present: Gauge,
    parent_last_verified_timestamp_seconds: Gauge,
    certificates_received: CounterFamily<SourceLabels>,
    certificates_verified: CounterFamily<SourceLabels>,
    announcement_to_verified_seconds: Histogram,
    announcements: VecDeque<Announcement>,
    pub(super) peers: Gauge,
    pub(super) slots: Gauge,
    pub(super) quarantined: Gauge,
    pub(super) latest_verified_epoch: Gauge,
    pub(super) latest_verified_view: Gauge,
    pub(super) dispatched: Counter,
    pub(super) settled: Counter,
    pub(super) invalid: Counter,
    pub(super) needs_scheme: Counter,
    pub(super) shed: Counter,
    pub(super) unanswered: Counter,
    pub(super) relayed: Counter,
    pub(super) relay_dropped: Counter,
    pub(super) penalties: Counter,
    pub(super) dropped_disconnected_peer: Counter,
    pub(super) dropped_replay: Counter,
    pub(super) dropped_malformed: Counter,
    pub(super) dropped_stale: Counter,
    pub(super) dropped_locked_replacement: Counter,
    pub(super) pushing: Gauge,
    pub(super) grafts: Counter,
    pub(super) grafts_refused: Counter,
    pub(super) prunes: Counter,
    pub(super) choked: Counter,
    pub(super) rescues: Counter,
    pub(super) parent_changes: Counter,
    pub(super) requests_answered: Counter,
    pub(super) requests_refused: Counter,
    pub(super) requests_unanswered: Counter,
    pub(super) unsolicited: Counter,
    pub(super) disconnects: Counter,
}

impl Metrics {
    pub(super) fn init(context: &impl RuntimeMetrics) -> Self {
        let received: CounterFamily<SourceLabels> = context.family(
            "certificates_received",
            "requested certificates before deduplication and verification",
        );
        let verified: CounterFamily<SourceLabels> = context.family(
            "certificates_verified",
            "certificates the driver verified by delivery path",
        );
        // Keep zero traffic distinguishable from an absent series during rollout.
        for source in [Source::Push, Source::Get] {
            drop(received.get_or_create(&source.labels()));
            drop(verified.get_or_create(&source.labels()));
        }
        Self {
            parent_present: context.gauge("parent_present", "whether this follower has a parent"),
            parent_last_verified_timestamp_seconds: context.gauge(
                "parent_last_verified_timestamp_seconds",
                "Unix time of the last verified push from the current parent, zero until its first",
            ),
            certificates_received: received,
            certificates_verified: verified,
            announcement_to_verified_seconds: context.histogram(
                "announcement_to_verified_seconds",
                "seconds from the first eligible announcement to driver verification of the same round",
                [0.005, 0.01, 0.025, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.5, 0.75, 1.0, 2.0, 5.0],
            ),
            announcements: VecDeque::new(),
            peers: context.gauge("peers", "peers using tempo/2"),
            slots: context.gauge("slots", "peers with a candidate or quarantined certificate"),
            quarantined: context.gauge(
                "quarantined",
                "peer certificates waiting for marshal to process their epoch",
            ),
            // A round is (epoch, view). View resets each epoch, so it is only
            // meaningful next to the epoch; exposing both keeps the pair
            // monotonic instead of jumping backward at an epoch boundary.
            latest_verified_epoch: context
                .gauge("latest_verified_epoch", "latest verified round epoch"),
            latest_verified_view: context.gauge(
                "latest_verified_view",
                "latest verified view within `latest_verified_epoch`",
            ),
            dispatched: context.counter("dispatched", "certificates sent for judgement"),
            settled: context.counter(
                "settled",
                "certificates accepted or already known by the driver",
            ),
            invalid: context.counter(
                "invalid",
                "certificates rejected by an installed epoch scheme",
            ),
            needs_scheme: context.counter(
                "needs_scheme",
                "certificates held back for want of a scheme; rising while settled stays flat \
                 may mean this node is behind an identity rotation",
            ),
            shed: context.counter("shed", "judgements delayed by the verify budget"),
            unanswered: context.counter(
                "unanswered",
                "certificates whose judgement channel closed without a result",
            ),
            relayed: context.counter(
                "relayed",
                "durable certificates and announcements offered to peers",
            ),
            relay_dropped: context.counter(
                "relay_dropped",
                "durable publications rejected because a peer's queue was full or closed",
            ),
            penalties: context.counter("penalties", "peer reputation penalties applied"),
            dropped_disconnected_peer: context.counter(
                "dropped_disconnected_peer",
                "frames received after their logical peer disconnected",
            ),
            dropped_replay: context.counter(
                "dropped_replay",
                "frames at or below the peer's highest seen round",
            ),
            dropped_malformed: context.counter("dropped_malformed", "frames that did not decode"),
            dropped_stale: context.counter(
                "dropped_stale",
                "certificates at or below the latest verified round",
            ),
            dropped_locked_replacement: context.counter(
                "dropped_locked_replacement",
                "certificates dropped because a newer one from the same peer took their place while the peer's slot was locked",
            ),
            pushing: context.gauge(
                "pushing",
                "peers this node pushes every certificate to",
            ),
            grafts: context.counter("grafts", "peers this node asked to push certificates"),
            grafts_refused: context.counter(
                "grafts_refused",
                "peers refused because this node already pushes to as many as it allows",
            ),
            prunes: context.counter("prunes", "peers this node asked to stop pushing"),
            choked: context.counter(
                "choked",
                "times a peer refused to push to this node or stopped pushing",
            ),
            rescues: context.counter(
                "rescues",
                "certificates requested because they trailed their announcement; rising \
                 without parent_changes may mean no peer delivers in time",
            ),
            parent_changes: context
                .counter("parent_changes", "slow parents replaced by another peer"),
            requests_answered: context.counter(
                "requests_answered",
                "peer requests answered with a certificate",
            ),
            requests_refused: context.counter(
                "requests_refused",
                "peer requests refused for want of a newer certificate or of budget",
            ),
            requests_unanswered: context.counter(
                "requests_unanswered",
                "requests of this node that a peer left unanswered",
            ),
            unsolicited: context.counter(
                "unsolicited",
                "certificates this node did not ask for",
            ),
            disconnects: context.counter(
                "disconnects",
                "connections this node closed over the rules of the protocol",
            ),
        }
    }

    pub(super) fn parent_changed(&self, present: bool) {
        self.parent_last_verified_timestamp_seconds.set(0);
        self.parent_present.set(i64::from(present));
    }

    pub(super) fn set_latest_verified(&self, round: Round) {
        self.latest_verified_epoch.set(round.epoch().get() as i64);
        self.latest_verified_view.set(round.view().get() as i64);
    }

    pub(super) fn announced(&mut self, round: Round, peer: B512, now: SystemTime) {
        if self.announcements.iter().any(|first| first.round == round) {
            return;
        }
        if self.announcements.len() == TRACKED_ROUNDS {
            self.announcements.pop_front();
        }
        self.announcements.push_back(Announcement {
            round,
            peer,
            at: now,
        });
    }

    pub(super) fn received(&self, source: Source, round: Round) -> Receipt {
        self.certificates_received
            .get_or_create(&source.labels())
            .inc();
        Receipt {
            source,
            graft: self.grafts.get(),
            announcement: self
                .announcements
                .iter()
                .find(|first| first.round == round)
                .copied(),
        }
    }

    pub(super) fn verified(
        &mut self,
        receipt: Receipt,
        round: Round,
        from_parent: bool,
        now: SystemTime,
    ) {
        self.certificates_verified
            .get_or_create(&receipt.source.labels())
            .inc();
        if from_parent && receipt.source == Source::Push && receipt.graft == self.grafts.get() {
            let seconds = now
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.parent_last_verified_timestamp_seconds
                .set(i64::try_from(seconds).unwrap_or(i64::MAX));
        }
        if let Some(first) = receipt.announcement {
            self.announcement_to_verified_seconds
                .observe_between(first.at, now);
        }
        self.announcements.retain(|first| first.round > round);
    }
}
